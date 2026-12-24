"""DNS over HTTPS lookups, and DNSSEC validation that Knight does itself.

The owner's record is read through public resolvers over HTTPS (RFC 8484:
DNS wire format in a POST body). Each query sets the DNSSEC OK bit, so the
resolver returns signatures, and the checking disabled bit, so it returns
them even when it would call the answer bogus. Knight then checks the
signatures itself, from the root trust anchor bundled in
`config/authorization/root-anchors.xml` down to the record. A resolver's
own "authenticated data" bit is never read.

Knight finds the zone holding a name by walking down from the root one
label at a time and asking for each name's DS record. A signed DS record
starts a signed child zone; a signed denial from the current zone says the
name is either inside it or an unsigned delegation (NS without DS). Every
step is signed by the zone above it, so no unsigned answer, such as an SOA
record, ever decides where a zone starts.

`Validator.txt` (the owner's record) and `Validator.addresses` (a target
name's A or AAAA records, decision 0023) answer one of three ways:

- the record is there and its signatures chain to the root (`validated`);
  `legacy` is true when a zone on that chain signed with SHA-1 (RSASHA1 or
  RSASHA1NSEC3SHA1) or its parent's DS records match its keys only through
  SHA-1 digests, both of which RFC 8624 still lets a validator accept and
  Knight's gate treats as a weak proof (decision 0030)
- the record is there and the walk proved its zone unsigned (`unsigned`)
- the record is not there (`found` is false); in a signed zone only with a
  signed denial (NSEC or NSEC3) that proves it, wildcard included

`txt` refuses any alias. A Validator built with `follow_aliases` lets
`addresses` follow a CNAME at the asked name for up to `MAX_ALIASES` hops,
each hop validated in its own zone and read from its own query, and the
weakest hop decides the verdict. Anything else raises `DnsError`: a broken
or missing signature, a missing proof, a wildcard answer or alias, a DNAME,
a CNAME beside other data, a loop, or a resolver that fails. A resolver
that cannot be reached, misses the request deadline or answers an HTTP
error status raises its subclass `DnsTransportError`. A record set
past `MAX_SIGNATURES`, keys past `MAX_KEYS_PER_TAG` and a validator past
`MAX_VERIFICATIONS` are refused before dnspython checks them, and an RSA key
over `MAX_RSA_BITS` is never tried. A delegation past `MAX_DS` usable DS
records is refused before its keys are asked for, and a key is digested
only against the DS records of its own key tag and algorithm, so a hostile
zone cannot keep the harness validating between two requests. Every query
asks the resolver to withhold the client's subnet. Only the harness calls
this module; the policy gate has no network.

`https` trusts the certificate authorities in the bundle Knight pins
(`trust.context`, TLS 1.2 or later), never the machine's store, so
`SSL_CERT_FILE` and `SSL_CERT_DIR` cannot add one (07 NET-03, threat T-102).
`https_resolver` is the same for a resolver Knight ships, with TLS 1.3
(`trust.chosen_context`); the caller chooses it (authorize.Prover, from the
pinned list it reads once), and no request reads that list.

`https_at` sends one request the same way to one address, never resolving
the name it asks for: it connects to the address, and the TLS handshake (the
server name and the certificate check) and the Host header carry the name,
so only a server holding a certificate valid for that name answers. The
owner's served file proof uses it (authorize.py, decision 0014, OQ2).

Acronyms: Domain Name System (DNS), DNS Security Extensions (DNSSEC),
Hypertext Transfer Protocol Secure (HTTPS), Request for Comments (RFC),
Delegation Signer (DS), name server (NS), start of authority (SOA), text
record (TXT), address record (A), IP version 6 address record (AAAA),
canonical name record (CNAME), delegation name record (DNAME), resource
record signature (RRSIG), DNS public key record (DNSKEY), Next Secure (NSEC,
NSEC3), Extension Mechanisms for DNS (EDNS), EDNS Client Subnet (ECS),
Rivest Shamir Adleman (RSA).
"""

from __future__ import annotations

import base64
import contextlib
import contextvars
import errno
import functools
import hashlib
import http.client
import ipaddress
import re
import socket
import ssl
import threading
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, NamedTuple

import defusedxml.ElementTree
import dns.dnssec
import dns.edns
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdata
import dns.rdataclass
import dns.rdataset
import dns.rdatatype
import dns.rrset

from knight import observe, trust

# Fetch(url, body, headers) -> (HTTP status, response headers, body). The default sends HTTPS only.
Fetch = Callable[[str, bytes | None, dict[str, str]], tuple[int, dict[str, str], bytes]]
# FetchAt(address, name, path, headers) -> the same, for a GET sent to one address in the name's place (https_at).
FetchAt = Callable[[str, str, str, dict[str, str]], tuple[int, dict[str, str], bytes]]
HTTPS_PORT = 443
# The name https_at asks for: DNS labels of letters, digits and hyphens, never an address and never anything a URL would
# read as a user, a port or a path.
HOST_NAME = re.compile(r"(?=.{1,253}\Z)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*", re.IGNORECASE)
# The path https_at asks for: printable ASCII from a slash, no space.
REQUEST_PATH = re.compile(r"/[!-~]*")

# RFC 9276: NSEC3 iteration counts above this are refused, as validators do.
NSEC3_MAX_ITERATIONS = 150
DOH_LIMIT = 65536
# Each socket operation may take this long, and the whole request, however slowly the server drips, this long.
TIMEOUT_SECONDS = 10
DEADLINE_SECONDS = 20
# The certificate authority file `https` trusts in place of the pinned bundle. Only a test sets it, for its own
# local server; Knight never reads it from the environment or a config file.
CA_FILE: Path | None = None
# RFC 8624 rules for which algorithms and digests a validator may use.
POLICY = dns.dnssec.rfc_8624_policy
ROOT = dns.name.root
WILD = dns.name.Name([b"*"])
# A target's zone controls these numbers, so each one is capped before Knight follows or checks anything.
MAX_ALIASES = 8          # CNAME hops a target name may take before Knight refuses it
MAX_SIGNATURES = 8       # RRSIGs one record set may carry
MAX_KEYS_PER_TAG = 2     # DNSKEYs that may share one (algorithm, key tag)
MAX_VERIFICATIONS = 256  # signature checks one Validator may try, across every lookup it serves
MAX_RSA_BITS = 4096      # RFC 3110's ceiling; a longer RSA key is never tried
MAX_DS = 8               # usable DS records one delegation may list; each is digested against at most MAX_KEYS_PER_TAG keys
ADDRESS_TYPES = (dns.rdatatype.A, dns.rdatatype.AAAA)


class DnsError(Exception):
    """A lookup failed or its answer cannot be trusted."""


class DnsTransportError(DnsError):
    """Knight could not ask: the resolver was unreachable, missed the request deadline or answered an HTTP error status.

    No zone's answer causes one, so a lookup refused only by these never counts against the run (decision 0023 item
    13). A DNS response code such as SERVFAIL is an answer, and stays a plain DnsError.
    """


def _failure(exc: BaseException) -> str:
    """What a DnsError may say about the failure under it: the type's name and the SHA-256 and length of its text.

    A server, a resolver or a zone may have written that text, and the owner's proof writes a DnsError whole into the
    audit chain, so the text itself is never quoted. Its hash and length tell two failures of one type apart. The name
    is held to `osint.EXCEPTION_NAME`, the form a parse fault's name is held to, or named as an exception alone. The
    numbers a failure carries stand beside it (_numbers), since they say what an operator can act on.
    """
    # osint imports authorize, which imports this module, so the pattern is read when a failure is named.
    from knight import osint

    name = type(exc).__name__
    named = name if osint.EXCEPTION_NAME.fullmatch(name) else "an exception"
    try:
        text = str(exc)
    except Exception:  # noqa: BLE001 - an exception whose text cannot be read is named by its type alone
        return f"{named}{_numbers(exc)}"
    return f"{named}{_numbers(exc)}, its text {len(text)} characters with SHA-256 {hashlib.sha256(text.encode('utf-8', 'surrogatepass')).hexdigest()}"


def _numbers(exc: BaseException) -> str:
    """The numbers of a failure, as words after its type name, or nothing: an OpenSSL verify code tells an expired
    certificate (10) from a self-signed one (18) and a wrong host name (62), and an operating system error is given by
    its name, such as ENOSPC. Only whole numbers are read, so nothing a server wrote is among them."""
    if isinstance(exc, ssl.SSLError):
        # An SSLError's errno is OpenSSL's own number and no name of the system's.
        code = f", verify code {int(exc.verify_code)}" if type(getattr(exc, "verify_code", None)) is int else ""
        return code + (f", number {int(exc.errno)}" if type(exc.errno) is int else "")
    if isinstance(exc, (socket.gaierror, socket.herror)):
        # A failed name lookup's number is the resolver library's own: 8 is an unknown name on macOS, and another fault as an errno.
        return f", number {int(exc.errno)}" if type(exc.errno) is int else ""
    if isinstance(exc, OSError) and type(exc.errno) is int:
        return f", {errno.errorcode.get(int(exc.errno), 'error number')} {int(exc.errno)}"
    return ""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001 - urllib's signature
        return None


class _Tracked(http.client.HTTPSConnection):
    """An HTTPS connection that hands its socket to the caller, so a request past its deadline can be cut off."""

    def __init__(self, *args: Any, holder: dict[str, Any], **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._holder = holder

    def connect(self) -> None:
        super().connect()
        self._holder["sock"] = self.sock


class _Dialled(_Tracked):
    """A tracked HTTPS connection to one address: the URL's host is never resolved, and still names the server in TLS.

    http.client opens its TCP connection through `_create_connection`, and then wraps it with the URL's host as the
    server name, which the context checks the certificate against. Only the address it dials changes here.
    """

    def __init__(self, *args: Any, address: str, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._address = address
        self._create_connection = self._dial

    def _dial(self, where: tuple[str, int], *args: Any, **kwargs: Any) -> socket.socket:
        return socket.create_connection((self._address, where[1]), *args, **kwargs)


class _TrackedHTTPS(urllib.request.HTTPSHandler):
    def __init__(self, holder: dict[str, Any], address: str | None = None, chosen: bool = False) -> None:
        # A resolver Knight ships is a host it chooses, so it needs TLS 1.3 (trust.chosen_context); every other far end
        # (an RDAP server, the owner's server at https_at) keeps TLS 1.2 or later.
        super().__init__(context=trust.chosen_context(CA_FILE) if chosen else trust.context(CA_FILE))
        self._holder = holder
        self._address = address

    def https_open(self, req):  # noqa: ANN001 - urllib's signature
        if self._address is None:
            connection = functools.partial(_Tracked, holder=self._holder)
        else:
            connection = functools.partial(_Dialled, holder=self._holder, address=self._address)
        return self.do_open(connection, req, context=self._context)


def _request(url: str, body: bytes | None, headers: dict[str, str], limit: int, holder: dict[str, Any], address: str | None = None,
             chosen: bool = False) -> tuple[int, dict[str, str], bytes]:
    request = urllib.request.Request(url, data=body, headers=headers, method="POST" if body is not None else "GET")
    # An empty ProxyHandler: a proxy named in the environment would carry every resolver, proof and registry request
    # through a host Knight never chose.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect, _TrackedHTTPS(holder, address, chosen))
    if address is not None:
        url = f"{url} from {address}"
    try:
        with opener.open(request, timeout=TIMEOUT_SECONDS) as resp:
            data = resp.read(limit + 1)
            status, got = resp.status, {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in (exc.headers or {}).items()}, b""
    # Only a host that cannot be reached, the request deadline and an HTTP status are transport. The
    # host picks a certificate that fails and a reply that breaks HTTP, so both stay plain DnsError and count.
    # Each names the failure's type and never its text (_failure); the URL is the one Knight asked for.
    except ssl.SSLError as exc:
        raise DnsError(f"{url} failed its certificate or TLS check: {_failure(exc)}") from exc
    except (http.client.HTTPException, ValueError) as exc:
        raise DnsError(f"{url} sent a reply that is not valid HTTP: {_failure(exc)}") from exc
    except urllib.error.URLError as exc:
        if isinstance(exc.reason, ssl.SSLError):
            raise DnsError(f"{url} failed its certificate or TLS check: {_failure(exc.reason)}") from exc
        raise DnsTransportError(f"cannot reach {url}: {_failure(exc.reason if isinstance(exc.reason, BaseException) else exc)}") from exc
    except OSError as exc:
        raise DnsTransportError(f"cannot reach {url}: {_failure(exc)}") from exc
    if len(data) > limit:
        raise DnsError(f"{url} sent more than {limit} bytes")
    return status, got, data


def https(url: str, body: bytes | None = None, headers: dict[str, str] | None = None, limit: int = DOH_LIMIT) -> tuple[int, dict[str, str], bytes]:
    """One HTTPS request with certificate checks, no proxy, no redirects followed, a size cap and a whole-request deadline. Failures raise DnsError."""
    if not url.startswith("https://"):
        raise DnsError(f"{url} is not an HTTPS address")
    return _bounded(url, lambda holder: _request(url, body, headers or {}, limit, holder))


def https_resolver(url: str, body: bytes | None = None, headers: dict[str, str] | None = None, limit: int = DOH_LIMIT) -> tuple[int, dict[str, str], bytes]:
    """`https` for a resolver Knight ships, a host it chooses: TLS 1.3 alone (trust.chosen_context). The caller
    (authorize.Prover) chooses it for a URL in the pinned list it read once; this reads no file."""
    if not url.startswith("https://"):
        raise DnsError(f"{url} is not an HTTPS address")
    return _bounded(url, lambda holder: _request(url, body, headers or {}, limit, holder, chosen=True))


def https_at(address: str, name: str, path: str, headers: dict[str, str] | None = None, limit: int = DOH_LIMIT, port: int = HTTPS_PORT) -> tuple[int, dict[str, str], bytes]:
    """A GET for `https://<name><path>` sent to `address` alone, as `https` sends one: the same trust, checks and deadline.

    The name is never resolved: Knight connects to the address it was given, and the certificate must be valid for the
    name, which the TLS server name and the Host header carry. `port` is for a test's local server; Knight dials 443.
    """
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        raise DnsError(f"{address!r} is not an IP address; https_at dials an address and never resolves a name") from None
    if not isinstance(name, str) or not HOST_NAME.fullmatch(name) or re.fullmatch(r"[0-9.]+", name):
        raise DnsError(f"{name!r} is not a host name https_at can ask for")
    if not isinstance(path, str) or not REQUEST_PATH.fullmatch(path):
        raise DnsError(f"the path {path!r} must start with / and hold printable characters and no space")
    url = f"https://{name}{'' if port == HTTPS_PORT else f':{port}'}{path}"
    # The Host header names the host alone, as a request to port 443 would, whatever port a test dials.
    sent = {k: v for k, v in (headers or {}).items() if k.lower() != "host"} | {"Host": name}
    return _bounded(f"{url} from {ip}", lambda holder: _request(url, None, sent, limit, holder, address=str(ip)))


def _bounded(shown: str, send: Callable[[dict[str, Any]], tuple[int, dict[str, str], bytes]]) -> tuple[int, dict[str, str], bytes]:
    """Run `send` in a worker the caller waits on for DEADLINE_SECONDS at most; every failure reaches the caller as a DnsError."""
    holder: dict[str, Any] = {}

    def work() -> None:
        try:
            holder["result"] = send(holder)
        except DnsError as exc:
            holder["error"] = exc
        # Anything else (a changed CA bundle is a TrustError) once ended the worker with no result and the caller with a
        # KeyError. It is a plain DnsError: Knight's own data failed, which no retry against another host would mend.
        except trust.TrustError as exc:
            holder["error"] = DnsError(f"{shown}: the certificate bundle Knight pins, {trust.CA_BUNDLE}, failed its check: {_failure(exc)}")
        except Exception as exc:  # noqa: BLE001 - every failure in the worker reaches the caller as a DnsError
            holder["error"] = DnsError(f"{shown}: {_failure(exc)}")

    worker = threading.Thread(target=work, daemon=True)
    # The request runs on its own worker, so the wait is named on the caller's thread: a call bound to it
    # (observe.bind, knightd's pump) shows the lookup in flight while it waits.
    with observe.in_flight("doh lookup"):
        worker.start()
        worker.join(DEADLINE_SECONDS)
    if worker.is_alive():
        sock = holder.get("sock")
        if sock is not None:
            # Wakes the worker out of a blocked read; it then ends on its own.
            with contextlib.suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)
        raise DnsTransportError(f"{shown} did not answer within {DEADLINE_SECONDS} seconds")
    if "error" in holder:
        raise holder["error"]
    return holder["result"]


def ask(fetch: Fetch, resolver: str, name: dns.name.Name, rdtype: dns.rdatatype.RdataType) -> dns.message.Message:
    """Send one query to a DNS over HTTPS resolver and return its answer."""
    # ECS with source prefix 0 asks the resolver to pass none of the client's address on to the zone's own servers
    # (RFC 7871 section 7.1.2), which see every name Knight asks about.
    query = dns.message.make_query(name, rdtype, want_dnssec=True, payload=4096, options=[dns.edns.ECSOption("0.0.0.0", 0)])
    query.flags |= dns.flags.CD
    # RFC 8484 asks for id 0 so answers cache well; the question is checked instead.
    query.id = 0
    status, _, body = fetch(resolver, query.to_wire(), {"content-type": "application/dns-message", "accept": "application/dns-message"})
    # In a lookup, an alias target is the zone's name and is named by its hash (_shown).
    shown = f"{_shown(name)} {dns.rdatatype.to_text(rdtype)}"
    if status != 200:
        raise DnsTransportError(f"{resolver} answered HTTP {status} for {shown}")
    try:
        answer = dns.message.from_wire(body)
    except dns.exception.DNSException as exc:
        raise DnsError(f"{resolver} sent an answer for {shown} that does not parse: {_failure(exc)}") from exc
    if not answer.flags & dns.flags.QR or answer.question != query.question:
        raise DnsError(f"{resolver} answered a different question than {shown}")
    if answer.rcode() not in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
        raise DnsError(f"{resolver} answered {dns.rcode.to_text(answer.rcode())} for {shown}")
    return answer


def load_anchors(path: Path, now: datetime, data: bytes | None = None) -> list[dns.rdata.Rdata]:
    """The root zone's DS trust anchors from IANA's root-anchors.xml that are valid at `now`.

    `data` is the file's bytes when the caller already read and checked them against their pin (`trust.verified`);
    `path` then only names the file in a message.
    """
    try:
        text = path.read_text(encoding="utf-8") if data is None else data.decode("utf-8")
        # IANA's file carries no doctype, so none is let through: an <!ATTLIST> default would write dates no KeyDigest
        # holds, and under a named external DTD the parser drops an undeclared reference without a word.
        tree = defusedxml.ElementTree.fromstring(text, forbid_dtd=True)
    except (OSError, UnicodeDecodeError, ET.ParseError, defusedxml.DefusedXmlException) as exc:
        raise DnsError(f"cannot read the root trust anchor {path}: {exc}") from exc
    anchors = []
    for kd in tree.findall("KeyDigest"):
        try:
            start = datetime.fromisoformat(kd.attrib["validFrom"])
            end = datetime.fromisoformat(kd.attrib["validUntil"]) if "validUntil" in kd.attrib else None
            if start <= now and (end is None or now < end):
                text = " ".join(kd.findtext(f, "") for f in ("KeyTag", "Algorithm", "DigestType", "Digest"))
                anchors.append(dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.DS, text))
        # A missing date, a date that does not parse, a date with no offset (compared with an aware `now`) and a bad
        # key tag or digest; the file is config, but a broken one must refuse like any other untrusted answer.
        except (KeyError, ValueError, TypeError, dns.exception.DNSException) as exc:
            raise DnsError(f"the root trust anchor {path} holds an entry that does not parse: {exc!r}") from exc
    if not anchors:
        raise DnsError(f"{path} holds no root trust anchor valid now")
    return anchors


@dataclass
class Answer:
    found: bool
    strings: list[str] = field(default_factory=list)
    dnssec: str = "not_applicable"
    legacy: bool = False    # validated, through a zone that signed with SHA-1 (RSASHA1 or RSASHA1NSEC3SHA1) or a SHA-1 DS link


@dataclass
class Addresses:
    """What one resolver's answers say about a name's addresses of one type, each hop validated in its own zone."""

    found: bool
    rdtype: str = "A"                                            # "A" or "AAAA"
    addresses: list[str] = field(default_factory=list)          # sorted by value, never as text; AAAA in RFC 5952 form
    dnssec: str = "not_applicable"                               # the weakest hop when found: "validated" or "unsigned"
    chain: list[dict[str, str]] = field(default_factory=list)   # [{"name", "dnssec"}]: the asked name, then each CNAME target


def _b32hex(data: bytes) -> str:
    return base64.b32hexencode(data).decode("ascii").rstrip("=").lower()


# The names a lookup under way was asked about, each mapped to Knight's own spelling, and every name above each. None
# outside a lookup: the caller named every name it passes. A resolver forwards a zone's records unchecked (queries set
# CD), so an alias target, a signer or the owner of a denial record is text the zone chose.
_ASKED: contextvars.ContextVar[dict[dns.name.Name, dns.name.Name] | None] = contextvars.ContextVar("doh_asked", default=None)


@contextlib.contextmanager
def _asking(name: dns.name.Name) -> Iterator[None]:
    """Mark `name` and every name above it as Knight's own in the messages of the lookup under way."""
    asked = dict(_ASKED.get() or {})
    for depth in range(len(name.labels)):
        above = dns.name.Name(name.labels[depth:])
        asked.setdefault(above, above)
    token = _ASKED.set(asked)
    try:
        yield
    finally:
        _ASKED.reset(token)


def _named(name: dns.name.Name) -> str:
    """A name a reply chose, by the length and SHA-256 of its canonical wire form; never its text."""
    wire = name.to_digestable()
    return f"a name of {len(wire)} octets with SHA-256 {hashlib.sha256(wire).hexdigest()}"


def _signers(names: Iterable[dns.name.Name]) -> str:
    """Signer names a reply chose, by count, total length and the SHA-256 of their sorted canonical wire forms."""
    wires = sorted({n.to_digestable() for n in names})
    return f"{len(wires)} other signer{'' if len(wires) == 1 else 's'}, their names {sum(map(len, wires))} octets with SHA-256 {hashlib.sha256(b''.join(wires)).hexdigest()}"


def _shown(name: dns.name.Name) -> str:
    """A name Knight asked about or one above it, in Knight's spelling; in a lookup, any other name by its hash (_named)."""
    asked = _ASKED.get()
    if asked is None:
        return name.to_text()
    own = asked.get(name)
    if own is not None:
        return own.to_text()
    # The wildcard a denial must rule out sits at "*" over a name above the one asked about (_negative).
    if name.labels[:1] == WILD.labels and name.parent() in asked:
        return WILD.concatenate(asked[name.parent()]).to_text()
    return _named(name)


# What one step of the walk found for a name: a signed child zone with its keys, an unsigned
# delegation, or a name inside the current zone. A name the zone says does not exist counts as
# inside it, and the walk still proves every label below it, so a flipped answer code cannot end it early.
SECURE, INSECURE, INSIDE = "secure", "insecure", "inside"


class Validator:
    """Validates answers from one resolver. `ask(name, type)` sends the query; what each step of the walk found is remembered.

    `follow_aliases` is for address lookups only: the walk then accepts a validated CNAME at the asked name. The
    owner's record keeps the default, so an alias anywhere on its path still refuses the proof (decision 0014).
    """

    def __init__(self, ask: Callable[[dns.name.Name, dns.rdatatype.RdataType], dns.message.Message], anchors: list[dns.rdata.Rdata], now: float, follow_aliases: bool = False) -> None:
        self._ask = ask
        self._anchors = anchors
        self._now = now
        self._follow = follow_aliases
        self._root: dns.rdataset.Rdataset | None = None
        # Signature checks tried so far, counted against MAX_VERIFICATIONS.
        self._verifications = 0
        # name -> (what the walk found there, the child zone's keys when secure)
        self._steps: dict[dns.name.Name, tuple[str, dns.rdataset.Rdataset | None]] = {}
        # name -> {address type: "alias" or "data"}, what each address walk found there, for the rule across types.
        self._held: dict[dns.name.Name, dict[dns.rdatatype.RdataType, str]] = {}
        # Zones that signed a record set Knight checked with a SHA-1 algorithm, with a key of their own, and zones whose
        # keys matched their parent's DS records only through SHA-1 digests.
        self._sha1: set[dns.name.Name] = set()

    @staticmethod
    def _find(section: list[dns.rrset.RRset], name: dns.name.Name, rdtype: dns.rdatatype.RdataType, covers: dns.rdatatype.RdataType = dns.rdatatype.NONE) -> dns.rrset.RRset | None:
        for rrset in section:
            if rrset.name == name and rrset.rdtype == rdtype and rrset.covers == covers:
                return rrset
        return None

    def _check(self, rrset: dns.rrset.RRset, sigs: dns.rrset.RRset | None, signer: dns.name.Name, keys: dns.rdataset.Rdataset, shown: str | None = None) -> None:
        """Validate `rrset` against `signer`'s keys. `shown` names a record set whose owner the reply chose (_denials)."""
        shown = shown or f"{_shown(rrset.name)} {dns.rdatatype.to_text(rrset.rdtype)}"
        if sigs is None:
            raise DnsError(f"{shown} carries no signature, but its zone {_shown(signer)} is signed")
        # dnspython tries every key matching a signature's tag and algorithm, for every signature, with no cap
        # (KeyTrap), so the work is bounded here before it starts, and before any signer name is read.
        if len(sigs) > MAX_SIGNATURES:
            raise DnsError(f"{shown} carries {len(sigs)} signatures, more than the {MAX_SIGNATURES} Knight checks")
        # Each signer name is the zone's own text, so the ones that differ are named by count and hash.
        bad = {s.signer for s in sigs} - {signer}
        if bad:
            raise DnsError(f"{shown} is signed by {_signers(bad)}, but the zone holding it is {_shown(signer)}")
        tried = [k for k in keys if not _too_long(k)]
        shared = Counter((k.algorithm, dns.dnssec.key_id(k)) for k in tried)
        for (_, tag), n in shared.items():
            if n > MAX_KEYS_PER_TAG:
                raise DnsError(f"{n} keys of {_shown(signer)} share key tag {tag}, more than the {MAX_KEYS_PER_TAG} Knight tries")
        self._verifications += sum(shared[(s.algorithm, s.key_tag)] for s in sigs)
        if self._verifications > MAX_VERIFICATIONS:
            raise DnsError(f"checking {shown} would take this validator past the {MAX_VERIFICATIONS} signature checks Knight tries")
        candidates = dns.rdataset.Rdataset(dns.rdataclass.IN, dns.rdatatype.DNSKEY)
        for key in tried:
            candidates.add(key)
        try:
            dns.dnssec.validate(rrset, sigs, {signer: candidates}, now=self._now, policy=POLICY)
        except (dns.dnssec.ValidationFailure, dns.dnssec.UnsupportedAlgorithm) as exc:
            raise DnsError(f"the signature on {shown} does not validate: {_failure(exc)}") from exc
        # A SHA-1 signature that a key of the zone could have made marks the zone, whichever signature validated: a
        # forged one would carry it. One no key of the zone matches was never tried, so a resolver cannot add one.
        if any(s.algorithm in _SHA1 and shared[(s.algorithm, s.key_tag)] for s in sigs):
            self._sha1.add(signer)

    def _legacy(self, zone: dns.name.Name) -> bool:
        """Whether a zone on the chain from the root to `zone`, `zone` included, signed with SHA-1."""
        return any(zone.is_subdomain(z) for z in self._sha1)

    def _root_keys(self) -> dns.rdataset.Rdataset:
        if self._root is None:
            msg = self._ask(ROOT, dns.rdatatype.DNSKEY)
            keys = self._find(msg.answer, ROOT, dns.rdatatype.DNSKEY)
            if keys is None:
                raise DnsError("the root zone answered with no DNSKEY records")
            anchored = _digested(ROOT, list(keys), self._anchors)
            if not anchored:
                raise DnsError("no root DNSKEY matches the bundled trust anchor")
            self._check(keys, self._find(msg.answer, ROOT, dns.rdatatype.RRSIG, dns.rdatatype.DNSKEY), ROOT, dns.rdataset.from_rdata_list(keys.ttl, anchored))
            self._root = keys.to_rdataset()
        return self._root

    def locate(self, name: dns.name.Name) -> tuple[dns.name.Name, dns.rdataset.Rdataset | None]:
        """The zone holding `name` and its validated keys, or None for keys when the walk proved the zone unsigned."""
        zone, keys = ROOT, self._root_keys()
        for depth in range(len(name) - 2, -1, -1):
            child = dns.name.Name(name.labels[depth:])
            if child not in self._steps:
                # An alias is accepted only at the asked name; remembered, it still says only that no zone starts there.
                self._steps[child] = self._step(child, zone, keys, alias_ok=self._follow and depth == 0)
            kind, child_keys = self._steps[child]
            if kind == SECURE:
                zone, keys = child, child_keys
            elif kind == INSECURE:
                return child, None
        return zone, keys

    def _step(self, child: dns.name.Name, zone: dns.name.Name, keys: dns.rdataset.Rdataset, alias_ok: bool = False) -> tuple[str, dns.rdataset.Rdataset | None]:
        msg = self._ask(child, dns.rdatatype.DS)
        _no_alias(msg, child, cname=not alias_ok)
        ds = self._find(msg.answer, child, dns.rdatatype.DS)
        cname = self._find(msg.answer, child, dns.rdatatype.CNAME) if alias_ok else None
        if cname is not None:
            # A server answers a DS query at an alias with the alias. Validated in the zone the walk is in, it says
            # the name is inside that zone; nothing in the authority section of this answer is read.
            if ds is not None:
                raise DnsError(_beside(child, dns.rdatatype.DS))
            self._target(cname, msg, child, zone, keys)
            return INSIDE, None
        if ds is None:
            nsec, nsec3 = self._denials(child, zone, keys, msg)
            return self._no_ds(child, zone, msg, nsec, nsec3, alias_ok), None
        self._check(ds, self._find(msg.answer, child, dns.rdatatype.RRSIG, dns.rdatatype.DS), zone, keys)
        # RFC 4035 section 5.2: a zone whose DS records all use unsupported algorithms is treated as unsigned.
        usable = [d for d in ds if d.digest_type in _DIGESTS and POLICY.ok_to_validate_ds(d.digest_type) and dns.dnssec.Algorithm.make(d.algorithm) in _SUPPORTED]
        if not usable:
            return INSECURE, None
        # The DS set is the parent's to sign, so a zone that controls one delegation sizes it; capped before the keys
        # are asked for, each record then costs at most MAX_KEYS_PER_TAG digests (_digested).
        if len(usable) > MAX_DS:
            raise DnsError(f"{_shown(child)} has {len(usable)} usable DS records at its parent, more than the {MAX_DS} Knight matches")
        kmsg = self._ask(child, dns.rdatatype.DNSKEY)
        child_keys = self._find(kmsg.answer, child, dns.rdatatype.DNSKEY)
        if child_keys is None:
            raise DnsError(f"{_shown(child)} has a DS record at its parent but answered with no DNSKEY records")
        matched = _digested(child, [k for k in child_keys if k.flags & dns.dnssec.Flag.ZONE], usable)
        if not matched:
            raise DnsError(f"no DNSKEY of {_shown(child)} matches its DS record at the parent")
        self._check(child_keys, self._find(kmsg.answer, child, dns.rdatatype.RRSIG, dns.rdatatype.DNSKEY), child, dns.rdataset.from_rdata_list(child_keys.ttl, matched))
        # A link the parent holds only by SHA-1 digests is a SHA-1 link, as a SHA-1 signature is. The DS set is signed
        # as a whole, so a resolver cannot drop a stronger digest from it to mark the zone, nor add one to clear it.
        stronger = [d for d in usable if d.digest_type != _SHA1_DIGEST]
        if not stronger or not _digested(child, matched, stronger):
            self._sha1.add(child)
        return SECURE, child_keys.to_rdataset()

    def _denials(self, name: dns.name.Name, zone: dns.name.Name, keys: dns.rdataset.Rdataset, msg: dns.message.Message) -> tuple[list[dns.rrset.RRset], list[dns.rrset.RRset]]:
        """The NSEC and NSEC3 records in a negative answer, each validated as signed by `zone` itself."""
        nsec, nsec3 = [], []
        for rrset in msg.authority:
            if rrset.rdtype not in (dns.rdatatype.NSEC, dns.rdatatype.NSEC3):
                continue
            sigs = self._find(msg.authority, rrset.name, dns.rdatatype.RRSIG, rrset.rdtype)
            # The owner of a denial record is the zone's to choose, so it is named by its hash.
            if sigs is None:
                raise DnsError(f"the denial record at {_named(rrset.name)} carries no signature")
            self._check(rrset, sigs, zone, keys, f"the {dns.rdatatype.to_text(rrset.rdtype)} record at {_named(rrset.name)}")
            (nsec if rrset.rdtype == dns.rdatatype.NSEC else nsec3).append(rrset)
        if not nsec and not nsec3:
            raise DnsError(f"nothing proves the answer for {_shown(name)}: its zone {_shown(zone)} is signed and sent no denial")
        return nsec, nsec3

    def _no_ds(self, child: dns.name.Name, zone: dns.name.Name, msg: dns.message.Message, nsec: list[dns.rrset.RRset], nsec3: list[dns.rrset.RRset], alias_ok: bool = False) -> str:
        """What a signed denial of `child`'s DS record says: an unsigned delegation, or a name inside `zone`."""
        if nsec:
            exact = next((r for r in nsec if r.name == child), None)
            if exact is not None:
                return _cut(child, _types(exact[0]), alias_ok)
            cover = next((r for r in nsec if _nsec_covers(r, child)), None)
            if cover is not None:
                _not_below_a_cut(cover.name, _types(cover[0]), child, zone)
                return INSIDE
        else:
            chain = _Chain(zone, nsec3)
            match = chain.match(child)
            if match is not None:
                return _cut(child, match.types, alias_ok)
            cover = chain.cover(child)
            if cover is not None:
                # Opt-out: the span may hold unsigned delegations, so a name the answer says exists may be one
                # (RFC 5155 section 6). A name it says does not exist is inside the zone.
                return INSECURE if cover.opt_out and msg.rcode() == dns.rcode.NOERROR else INSIDE
        raise DnsError(f"the denial from {_shown(zone)} does not say whether {_shown(child)} has a DS record")

    def txt(self, name: dns.name.Name) -> Answer:
        """The TXT strings at `name`, with the DNSSEC result. Raises DnsError on anything that cannot be trusted."""
        with _asking(name):
            return self._txt(name)

    def _txt(self, name: dns.name.Name) -> Answer:
        zone, keys = self.locate(name)
        msg = self._ask(name, dns.rdatatype.TXT)
        _no_alias(msg, name)
        txt = None if msg.rcode() == dns.rcode.NXDOMAIN else self._find(msg.answer, name, dns.rdatatype.TXT)
        if keys is None:
            if txt is None:
                return Answer(False)
            return Answer(True, _strings(txt), "unsigned")
        if txt is None:
            self._negative(name, zone, keys, msg, dns.rdatatype.TXT)
            return Answer(False)
        sigs = self._find(msg.answer, name, dns.rdatatype.RRSIG, dns.rdatatype.TXT)
        # A wildcard would answer for every token; the record must sit at its own name.
        _not_wild(name, sigs)
        self._check(txt, sigs, zone, keys)
        return Answer(True, _strings(txt), "validated", self._legacy(zone))

    def addresses(self, name: dns.name.Name, rdtype: dns.rdatatype.RdataType, hop_check: Callable[[dns.name.Name], str | None] | None = None) -> Addresses:
        """`name`'s A or AAAA records, with the DNSSEC result, following CNAMEs when the validator was built to.

        Only records at exactly the name asked are read, so a resolver that chases an alias inside one answer is
        read one hop at a time: each hop's records come from their own query, validated in their own zone.
        `hop_check(target)` sees every name an alias leads to before anything is asked about it, and a reason it
        returns refuses the lookup. Raises DnsError on anything that cannot be trusted.
        """
        if rdtype not in ADDRESS_TYPES:
            raise ValueError(f"{dns.rdatatype.to_text(rdtype)!r} is not an address type")
        # Only `name` is Knight's: every alias target is the zone's, and a message names it by its hash (_shown).
        with _asking(name):
            return self._addresses(name, rdtype, hop_check)

    def _addresses(self, name: dns.name.Name, rdtype: dns.rdatatype.RdataType, hop_check: Callable[[dns.name.Name], str | None] | None) -> Addresses:
        kind = dns.rdatatype.to_text(rdtype)
        chain: list[dict[str, str]] = []
        current, visited = name, {name}
        while True:
            zone, keys = self.locate(current)
            msg = self._ask(current, rdtype)
            _no_alias(msg, current, cname=False)
            held = self._find(msg.answer, current, rdtype)
            cname = self._find(msg.answer, current, dns.rdatatype.CNAME) if self._follow else None
            verdict = "unsigned" if keys is None else "validated"
            if cname is None:
                break
            if held is not None:
                raise DnsError(_beside(current, rdtype))
            target = self._target(cname, msg, current, zone, keys)
            self._hold(current, rdtype, "alias")
            why = hop_check(target) if hop_check is not None else None
            if why:
                raise DnsError(f"the alias {_named(target)} of {_shown(current)}: {why}")
            if target in visited:
                raise DnsError(f"the aliases of {_shown(name)} loop back to a name they already passed")
            if len(chain) == MAX_ALIASES:
                raise DnsError(f"{_shown(name)} takes more than {MAX_ALIASES} CNAME hops, more than Knight follows")
            # The screen matches each alias here by its spelling, so the chain holds each name as dnspython writes it;
            # the record a call keeps names each alias by its hash (authorize._chain_shown).
            chain.append({"name": current.to_text(), "dnssec": verdict})
            current = target
            visited.add(target)
        if not self._follow:
            # Without alias following, an alias at the name refuses here, as the owner's record does.
            _no_alias(msg, current)
        records = None if msg.rcode() == dns.rcode.NXDOMAIN else held
        if keys is not None and records is None:
            self._negative(current, zone, keys, msg, rdtype)
        elif keys is not None:
            sigs = self._find(msg.answer, current, dns.rdatatype.RRSIG, rdtype)
            _not_wild(current, sigs)
            self._check(records, sigs, zone, keys)
        chain.append({"name": current.to_text(), "dnssec": verdict})
        if records is None:
            return Addresses(False, kind, chain=chain)
        self._hold(current, rdtype, "data")
        weakest = "unsigned" if any(h["dnssec"] == "unsigned" for h in chain) else "validated"
        return Addresses(True, kind, sorted({str(ipaddress.ip_address(r.address)) for r in records}, key=ipaddress.ip_address), weakest, chain)

    def _target(self, cname: dns.rrset.RRset, msg: dns.message.Message, name: dns.name.Name, zone: dns.name.Name, keys: dns.rdataset.Rdataset | None) -> dns.name.Name:
        """Where the CNAME at `name` points, validated against its zone's keys when that zone is signed.

        dnspython keeps one record per CNAME set, the last one sent, so a set always names one target; a second
        record breaks the zone's signature over the set, and in an unsigned zone the answer is the zone's word anyway.
        """
        if keys is not None:
            sigs = self._find(msg.answer, name, dns.rdatatype.RRSIG, dns.rdatatype.CNAME)
            _not_wild(name, sigs)
            self._check(cname, sigs, zone, keys)
        return cname[0].target

    def _hold(self, name: dns.name.Name, rdtype: dns.rdatatype.RdataType, what: str) -> None:
        """Remember what an address walk found at `name`; an alias for one type and data for another refuses."""
        held = self._held.setdefault(name, {})
        for other, found in held.items():
            if other != rdtype and found != what:
                alias, data = (other, rdtype) if found == "alias" else (rdtype, other)
                raise DnsError(f"{_shown(name)} answers a CNAME for {dns.rdatatype.to_text(alias)} and {dns.rdatatype.to_text(data)} data, which one name may not hold (RFC 1034 section 3.6.2)")
        held[rdtype] = what

    def _negative(self, name: dns.name.Name, zone: dns.name.Name, keys: dns.rdataset.Rdataset, msg: dns.message.Message, rdtype: dns.rdatatype.RdataType) -> None:
        """Raise unless the signed denial proves `name` holds no `rdtype` record (RFC 4035 section 5.4, RFC 5155 section 8)."""
        nsec, nsec3 = self._denials(name, zone, keys, msg)
        nxdomain = msg.rcode() == dns.rcode.NXDOMAIN
        shown = _shown(name)
        kind = dns.rdatatype.to_text(rdtype)
        if nsec:
            if not nxdomain:
                exact = next((r for r in nsec if r.name == name), None)
                if exact is not None:
                    _not_a_delegation(name, _types(exact[0]))
                if exact is not None and not _types(exact[0]) & {rdtype, dns.rdatatype.CNAME}:
                    return
                # An empty non-terminal: the next name after the covering record sits below it.
                if exact is None and any(_nsec_covers(r, name) and r[0].next.is_subdomain(name) for r in nsec):
                    return
                raise DnsError(f"the denial from {_shown(zone)} does not prove {shown} has no {kind} record")
            cover = next((r for r in nsec if _nsec_covers(r, name)), None)
            if cover is None:
                raise DnsError(f"the denial from {_shown(zone)} does not prove {shown} does not exist")
            _not_below_a_cut(cover.name, _types(cover[0]), name, zone)
            depth = max(name.fullcompare(cover.name)[2], name.fullcompare(cover[0].next)[2])
            encloser = dns.name.Name(name.labels[-depth:])
            if not any(_nsec_covers(r, WILD.concatenate(encloser)) for r in nsec):
                raise DnsError(f"nothing proves there is no wildcard at {_shown(WILD.concatenate(encloser))}")
            return
        chain = _Chain(zone, nsec3)
        if not nxdomain:
            match = chain.match(name)
            if match is not None:
                _not_a_delegation(name, match.types)
            if match is None or match.types & {rdtype, dns.rdatatype.CNAME}:
                raise DnsError(f"the denial from {_shown(zone)} does not prove {shown} has no {kind} record")
            return
        closer, encloser = name, name.parent() if name != zone else None
        while encloser is None or chain.match(encloser) is None:
            # Never above the zone: a zone cannot deny names outside itself, its own apex included.
            if encloser is None or encloser == zone:
                raise DnsError(f"no closest encloser for {shown} in the denial from {_shown(zone)}")
            closer, encloser = encloser, encloser.parent()
        _not_below_a_cut(encloser, chain.match(encloser).types, name, zone)
        cover = chain.cover(closer)
        if cover is None:
            raise DnsError(f"nothing covers {_shown(closer)} in the denial from {_shown(zone)}")
        if cover.opt_out:
            raise DnsError(f"an opt-out NSEC3 record cannot prove {shown} does not exist")
        if chain.cover(WILD.concatenate(encloser)) is None:
            raise DnsError(f"nothing proves there is no wildcard at {_shown(WILD.concatenate(encloser))}")


# The signature algorithms that hash with SHA-1: still validated (RFC 8624), and marked legacy on an answer.
_SHA1 = {dns.dnssec.Algorithm.RSASHA1, dns.dnssec.Algorithm.RSASHA1NSEC3SHA1}

_SUPPORTED = {
    dns.dnssec.Algorithm.RSASHA1,
    dns.dnssec.Algorithm.RSASHA1NSEC3SHA1,
    dns.dnssec.Algorithm.RSASHA256,
    dns.dnssec.Algorithm.RSASHA512,
    dns.dnssec.Algorithm.ECDSAP256SHA256,
    dns.dnssec.Algorithm.ECDSAP384SHA384,
    dns.dnssec.Algorithm.ED25519,
    dns.dnssec.Algorithm.ED448,
}

# DS digests Knight can compute: SHA-1, SHA-256 and SHA-384. A zone its parent holds by SHA-1 digests alone is marked
# legacy, as a zone that signs with SHA-1 is.
_SHA1_DIGEST = 1
_DIGESTS = {_SHA1_DIGEST, 2, 4}

_RSA = {
    dns.dnssec.Algorithm.RSAMD5,
    dns.dnssec.Algorithm.RSASHA1,
    dns.dnssec.Algorithm.RSASHA1NSEC3SHA1,
    dns.dnssec.Algorithm.RSASHA256,
    dns.dnssec.Algorithm.RSASHA512,
}


def _too_long(key: dns.rdata.Rdata) -> bool:
    """An RSA key whose modulus is longer than MAX_RSA_BITS, read from the RFC 3110 layout: exponent length, exponent, modulus."""
    if key.algorithm not in _RSA:
        return False
    data = key.key
    start = 3 + int.from_bytes(data[1:3], "big") if data[:1] == b"\x00" else 1 + (data[0] if data else 0)
    return int.from_bytes(data[start:], "big").bit_length() > MAX_RSA_BITS


def _strings(txt: dns.rrset.RRset) -> list[str]:
    # A byte that is not UTF-8 is kept as a surrogate escape, so two answers that differ in it stay two answers.
    return sorted(b"".join(r.strings).decode("utf-8", "surrogateescape") for r in txt)


def _no_alias(msg: dns.message.Message, name: dns.name.Name, cname: bool = True) -> None:
    """Refuse a DNAME at or above `name`, and a CNAME at it unless the caller follows aliases (`cname` false)."""
    for rrset in msg.answer:
        if (cname and rrset.rdtype == dns.rdatatype.CNAME and rrset.name == name) or (rrset.rdtype == dns.rdatatype.DNAME and name.is_subdomain(rrset.name)):
            raise DnsError(f"{_shown(name)} is an alias ({dns.rdatatype.to_text(rrset.rdtype)}); the record must be published at that name itself")


def _beside(name: dns.name.Name, rdtype: dns.rdatatype.RdataType) -> str:
    # RFC 1034 section 3.6.2: a name with a CNAME holds no other data.
    return f"{_shown(name)} holds a CNAME beside its {dns.rdatatype.to_text(rdtype)} record, which one name may not hold"


def _not_wild(name: dns.name.Name, sigs: dns.rrset.RRset | None) -> None:
    """Refuse a record synthesized from a wildcard: its signature counts fewer labels than its owner name has."""
    if sigs is not None and any(s.labels < len(name) - 1 for s in sigs):
        raise DnsError(f"{_shown(name)} was answered from a wildcard, which Knight does not accept")


def _digested(zone: dns.name.Name, keys: list[dns.rdata.Rdata], ds_set: Iterable[dns.rdata.Rdata]) -> list[dns.rdata.Rdata]:
    """The keys of `zone` that some record of `ds_set` names, in their own order.

    A DS record names one key by its algorithm, key tag and digest, so a key is digested only against the records of
    its own algorithm and tag, and more than MAX_KEYS_PER_TAG keys under one record's tag refuse before any digest.
    The key set is matched before its own signature is checked, so its size is the zone's to pick (decision 0023
    item 7).
    """
    named: dict[tuple[int, int], list[dns.rdata.Rdata]] = {}
    for ds in ds_set:
        named.setdefault((ds.algorithm, ds.key_tag), []).append(ds)
    tagged = [(key, (key.algorithm, dns.dnssec.key_id(key))) for key in keys]
    shared = Counter(tag for _, tag in tagged if tag in named)
    for (_, tag), n in shared.items():
        if n > MAX_KEYS_PER_TAG:
            raise DnsError(f"{n} keys of {_shown(zone)} share key tag {tag}, more than the {MAX_KEYS_PER_TAG} Knight tries")
    return [key for key, tag in tagged if any(_ds_matches(zone, key, ds) for ds in named.get(tag, ()))]


def _ds_matches(zone: dns.name.Name, key: dns.rdata.Rdata, ds: dns.rdata.Rdata) -> bool:
    try:
        return dns.dnssec.make_ds(zone, key, ds.digest_type, policy=POLICY, validating=True) == ds
    except (dns.dnssec.UnsupportedAlgorithm, dns.dnssec.DeniedByPolicy, ValueError):
        return False


def _types(rdata: dns.rdata.Rdata) -> set[dns.rdatatype.RdataType]:
    found = set()
    for window, bitmap in rdata.windows:
        for i, byte in enumerate(bitmap):
            for bit in range(8):
                if byte & (0x80 >> bit):
                    found.add(dns.rdatatype.RdataType.make(window * 256 + i * 8 + bit))
    return found


def _cut(name: dns.name.Name, types: set[dns.rdatatype.RdataType], alias_ok: bool = False) -> str:
    """What a denial record at exactly `name` says about a cut there.

    With `alias_ok` (an address walk at the asked name), a record that lists CNAME with no NS, SOA or DS is a DS
    query at an alias answered as NODATA: it proves no zone starts there, so the name is inside the zone.
    """
    if dns.rdatatype.DS in types:
        raise DnsError(f"the denial for {_shown(name)} lists a DS record that the answer left out")
    alias = dns.rdatatype.CNAME in types and not (alias_ok and not types & {dns.rdatatype.NS, dns.rdatatype.SOA})
    if alias or dns.rdatatype.DNAME in types:
        raise DnsError(f"{_shown(name)} is an alias; the record must be published at that name itself")
    if dns.rdatatype.SOA in types:
        # A zone's own apex record answers for the child; a DS denial has to come from the parent.
        raise DnsError(f"the denial for {_shown(name)} came from the zone itself, not its parent")
    return INSECURE if dns.rdatatype.NS in types else INSIDE


def _not_a_delegation(name: dns.name.Name, types: set[dns.rdatatype.RdataType]) -> None:
    """A record at `name` with NS and no SOA is the parent's side of a delegation, and the parent cannot speak for the child's data."""
    if dns.rdatatype.NS in types and dns.rdatatype.SOA not in types:
        raise DnsError(f"the denial for {_shown(name)} comes from the parent's side of a delegation, which cannot speak for the child")


def _not_below_a_cut(owner: dns.name.Name, types: set[dns.rdatatype.RdataType], name: dns.name.Name, zone: dns.name.Name) -> None:
    """A denial resting on a delegation or a DNAME above `name` speaks for another zone (RFC 6840 section 4.1)."""
    if owner != zone and owner != name and name.is_subdomain(owner):
        if dns.rdatatype.DNAME in types or (dns.rdatatype.NS in types and dns.rdatatype.SOA not in types):
            # The owner sits above `name`, so it is shown as those labels of `name`, never in the reply's own spelling.
            above = dns.name.Name(name.labels[len(name) - len(owner):])
            raise DnsError(f"the denial for {_shown(name)} rests on {_shown(above)}, a delegation or alias, which cannot speak for names below it")


def _nsec_covers(rrset: dns.rrset.RRset, name: dns.name.Name) -> bool:
    owner, nxt = rrset.name, rrset[0].next
    return owner < name < nxt or (nxt <= owner and (name > owner or name < nxt))


class _Record(NamedTuple):
    owner: str
    next: str
    opt_out: bool
    types: set


class _Chain:
    """The NSEC3 records of one answer, all from `zone` and with one set of hash parameters."""

    def __init__(self, zone: dns.name.Name, rrsets: list[dns.rrset.RRset]) -> None:
        self.records: list[_Record] = []
        params = set()
        for rrset in rrsets:
            # The zone signed these records, but a hostile zone signs what it likes: an owner at the root has no
            # parent to compare, and a label that is not ASCII cannot be a hash.
            if rrset.name == ROOT:
                raise DnsError(f"the NSEC3 record at {_named(rrset.name)} has no parent zone")
            if rrset.name.parent() != zone:
                raise DnsError(f"the NSEC3 record at {_named(rrset.name)} is not from {_shown(zone)}")
            try:
                owner = rrset.name.labels[0].decode("ascii").lower()
            except UnicodeDecodeError as exc:
                raise DnsError(f"the NSEC3 record at {_named(rrset.name)} does not name a hash") from exc
            rd = rrset[0]
            params.add((rd.algorithm, rd.iterations, rd.salt))
            self.records.append(_Record(owner, _b32hex(rd.next), bool(rd.flags & 1), _types(rd)))
        if len(params) != 1:
            raise DnsError(f"the NSEC3 records from {_shown(zone)} disagree on their hash parameters")
        self.algorithm, self.iterations, self.salt = params.pop()
        if self.algorithm != 1:
            raise DnsError(f"NSEC3 hash algorithm {self.algorithm} is not SHA-1, the only one defined")
        if self.iterations > NSEC3_MAX_ITERATIONS:
            raise DnsError(f"NSEC3 records from {_shown(zone)} use {self.iterations} iterations, more than the {NSEC3_MAX_ITERATIONS} validators accept")

    def _hash(self, name: dns.name.Name) -> str:
        return dns.dnssec.nsec3_hash(name, self.salt, self.iterations, self.algorithm).lower()

    def match(self, name: dns.name.Name) -> _Record | None:
        hashed = self._hash(name)
        return next((r for r in self.records if r.owner == hashed), None)

    def cover(self, name: dns.name.Name) -> _Record | None:
        hashed = self._hash(name)
        return next((r for r in self.records if r.owner < hashed < r.next or (r.next <= r.owner and (hashed > r.owner or hashed < r.next))), None)
