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

`Validator.txt` answers one of three ways for a name:

- the record is there and its signatures chain to the root (`validated`)
- the record is there and the walk proved its zone unsigned (`unsigned`)
- the record is not there (`found` is false); in a signed zone only with a
  signed denial (NSEC or NSEC3) that proves it, wildcard included

Anything else raises `DnsError`: a broken or missing signature, a missing
proof, a wildcard answer, an alias (CNAME or DNAME), or a resolver that
fails. Only the harness calls this module; the policy gate has no network.

Acronyms: Domain Name System (DNS), DNS Security Extensions (DNSSEC),
Hypertext Transfer Protocol Secure (HTTPS), Request for Comments (RFC),
Delegation Signer (DS), name server (NS), start of authority (SOA), text
record (TXT), Next Secure (NSEC, NSEC3).
"""

from __future__ import annotations

import base64
import contextlib
import functools
import http.client
import socket
import ssl
import threading
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, NamedTuple

import dns.dnssec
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

# Fetch(url, body, headers) -> (HTTP status, response headers, body). The default sends HTTPS only.
Fetch = Callable[[str, bytes | None, dict[str, str]], tuple[int, dict[str, str], bytes]]

# RFC 9276: NSEC3 iteration counts above this are refused, as validators do.
NSEC3_MAX_ITERATIONS = 150
DOH_LIMIT = 65536
# Each socket operation may take this long, and the whole request, however slowly the server drips, this long.
TIMEOUT_SECONDS = 10
DEADLINE_SECONDS = 20
# RFC 8624 rules for which algorithms and digests a validator may use.
POLICY = dns.dnssec.rfc_8624_policy
ROOT = dns.name.root
WILD = dns.name.Name([b"*"])


class DnsError(Exception):
    """A lookup failed or its answer cannot be trusted."""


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


class _TrackedHTTPS(urllib.request.HTTPSHandler):
    def __init__(self, holder: dict[str, Any]) -> None:
        super().__init__(context=ssl.create_default_context())
        self._holder = holder

    def https_open(self, req):  # noqa: ANN001 - urllib's signature
        return self.do_open(functools.partial(_Tracked, holder=self._holder), req, context=self._context)


def _request(url: str, body: bytes | None, headers: dict[str, str], limit: int, holder: dict[str, Any]) -> tuple[int, dict[str, str], bytes]:
    request = urllib.request.Request(url, data=body, headers=headers, method="POST" if body is not None else "GET")
    opener = urllib.request.build_opener(_NoRedirect, _TrackedHTTPS(holder))
    try:
        with opener.open(request, timeout=TIMEOUT_SECONDS) as resp:
            data = resp.read(limit + 1)
            status, got = resp.status, {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in (exc.headers or {}).items()}, b""
    except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError) as exc:
        raise DnsError(f"cannot reach {url}: {exc}") from exc
    if len(data) > limit:
        raise DnsError(f"{url} sent more than {limit} bytes")
    return status, got, data


def https(url: str, body: bytes | None = None, headers: dict[str, str] | None = None, limit: int = DOH_LIMIT) -> tuple[int, dict[str, str], bytes]:
    """One HTTPS request with certificate checks, no redirects followed, a size cap and a whole-request deadline. Failures raise DnsError."""
    if not url.startswith("https://"):
        raise DnsError(f"{url} is not an HTTPS address")
    holder: dict[str, Any] = {}

    def work() -> None:
        try:
            holder["result"] = _request(url, body, headers or {}, limit, holder)
        except DnsError as exc:
            holder["error"] = exc

    worker = threading.Thread(target=work, daemon=True)
    worker.start()
    worker.join(DEADLINE_SECONDS)
    if worker.is_alive():
        sock = holder.get("sock")
        if sock is not None:
            # Wakes the worker out of a blocked read; it then ends on its own.
            with contextlib.suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)
        raise DnsError(f"{url} did not answer within {DEADLINE_SECONDS} seconds")
    if "error" in holder:
        raise holder["error"]
    return holder["result"]


def ask(fetch: Fetch, resolver: str, name: dns.name.Name, rdtype: dns.rdatatype.RdataType) -> dns.message.Message:
    """Send one query to a DNS over HTTPS resolver and return its answer."""
    query = dns.message.make_query(name, rdtype, want_dnssec=True, payload=4096)
    query.flags |= dns.flags.CD
    # RFC 8484 asks for id 0 so answers cache well; the question is checked instead.
    query.id = 0
    status, _, body = fetch(resolver, query.to_wire(), {"content-type": "application/dns-message", "accept": "application/dns-message"})
    shown = f"{name.to_text()} {dns.rdatatype.to_text(rdtype)}"
    if status != 200:
        raise DnsError(f"{resolver} answered HTTP {status} for {shown}")
    try:
        answer = dns.message.from_wire(body)
    except dns.exception.DNSException as exc:
        raise DnsError(f"{resolver} sent an answer for {shown} that does not parse: {exc}") from exc
    if not answer.flags & dns.flags.QR or answer.question != query.question:
        raise DnsError(f"{resolver} answered a different question than {shown}")
    if answer.rcode() not in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
        raise DnsError(f"{resolver} answered {dns.rcode.to_text(answer.rcode())} for {shown}")
    return answer


def load_anchors(path: Path, now: datetime) -> list[dns.rdata.Rdata]:
    """The root zone's DS trust anchors from IANA's root-anchors.xml that are valid at `now`."""
    try:
        tree = ET.fromstring(path.read_text(encoding="utf-8"))
    except (OSError, ET.ParseError) as exc:
        raise DnsError(f"cannot read the root trust anchor {path}: {exc}") from exc
    anchors = []
    for kd in tree.findall("KeyDigest"):
        start = datetime.fromisoformat(kd.attrib["validFrom"])
        end = datetime.fromisoformat(kd.attrib["validUntil"]) if "validUntil" in kd.attrib else None
        if start <= now and (end is None or now < end):
            text = " ".join(kd.findtext(f, "") for f in ("KeyTag", "Algorithm", "DigestType", "Digest"))
            anchors.append(dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.DS, text))
    if not anchors:
        raise DnsError(f"{path} holds no root trust anchor valid now")
    return anchors


@dataclass
class Answer:
    found: bool
    strings: list[str] = field(default_factory=list)
    dnssec: str = "not_applicable"


def _b32hex(data: bytes) -> str:
    return base64.b32hexencode(data).decode("ascii").rstrip("=").lower()


def _shown(name: dns.name.Name) -> str:
    return name.to_text()


# What one step of the walk found for a name: a signed child zone with its keys, an unsigned
# delegation, or a name inside the current zone. A name the zone says does not exist counts as
# inside it, and the walk still proves every label below it, so a flipped answer code cannot end it early.
SECURE, INSECURE, INSIDE = "secure", "insecure", "inside"


class Validator:
    """Validates answers from one resolver. `ask(name, type)` sends the query; what each step of the walk found is remembered."""

    def __init__(self, ask: Callable[[dns.name.Name, dns.rdatatype.RdataType], dns.message.Message], anchors: list[dns.rdata.Rdata], now: float) -> None:
        self._ask = ask
        self._anchors = anchors
        self._now = now
        self._root: dns.rdataset.Rdataset | None = None
        # name -> (what the walk found there, the child zone's keys when secure)
        self._steps: dict[dns.name.Name, tuple[str, dns.rdataset.Rdataset | None]] = {}

    @staticmethod
    def _find(section: list[dns.rrset.RRset], name: dns.name.Name, rdtype: dns.rdatatype.RdataType, covers: dns.rdatatype.RdataType = dns.rdatatype.NONE) -> dns.rrset.RRset | None:
        for rrset in section:
            if rrset.name == name and rrset.rdtype == rdtype and rrset.covers == covers:
                return rrset
        return None

    def _check(self, rrset: dns.rrset.RRset, sigs: dns.rrset.RRset | None, signer: dns.name.Name, keys: dns.rdataset.Rdataset) -> None:
        shown = f"{_shown(rrset.name)} {dns.rdatatype.to_text(rrset.rdtype)}"
        if sigs is None:
            raise DnsError(f"{shown} carries no signature, but its zone {_shown(signer)} is signed")
        bad = {s.signer for s in sigs} - {signer}
        if bad:
            raise DnsError(f"{shown} is signed by {', '.join(sorted(_shown(b) for b in bad))}, but the zone holding it is {_shown(signer)}")
        try:
            dns.dnssec.validate(rrset, sigs, {signer: keys}, now=self._now, policy=POLICY)
        except (dns.dnssec.ValidationFailure, dns.dnssec.UnsupportedAlgorithm) as exc:
            raise DnsError(f"the signature on {shown} does not validate: {exc}") from exc

    def _root_keys(self) -> dns.rdataset.Rdataset:
        if self._root is None:
            msg = self._ask(ROOT, dns.rdatatype.DNSKEY)
            keys = self._find(msg.answer, ROOT, dns.rdatatype.DNSKEY)
            if keys is None:
                raise DnsError("the root zone answered with no DNSKEY records")
            anchored = [k for k in keys if any(_ds_matches(ROOT, k, a) for a in self._anchors)]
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
                self._steps[child] = self._step(child, zone, keys)
            kind, child_keys = self._steps[child]
            if kind == SECURE:
                zone, keys = child, child_keys
            elif kind == INSECURE:
                return child, None
        return zone, keys

    def _step(self, child: dns.name.Name, zone: dns.name.Name, keys: dns.rdataset.Rdataset) -> tuple[str, dns.rdataset.Rdataset | None]:
        msg = self._ask(child, dns.rdatatype.DS)
        _no_alias(msg, child)
        ds = self._find(msg.answer, child, dns.rdatatype.DS)
        if ds is None:
            nsec, nsec3 = self._denials(child, zone, keys, msg)
            return self._no_ds(child, zone, msg, nsec, nsec3), None
        self._check(ds, self._find(msg.answer, child, dns.rdatatype.RRSIG, dns.rdatatype.DS), zone, keys)
        # RFC 4035 section 5.2: a zone whose DS records all use unsupported algorithms is treated as unsigned.
        usable = [d for d in ds if d.digest_type in _DIGESTS and POLICY.ok_to_validate_ds(d.digest_type) and dns.dnssec.Algorithm.make(d.algorithm) in _SUPPORTED]
        if not usable:
            return INSECURE, None
        kmsg = self._ask(child, dns.rdatatype.DNSKEY)
        child_keys = self._find(kmsg.answer, child, dns.rdatatype.DNSKEY)
        if child_keys is None:
            raise DnsError(f"{_shown(child)} has a DS record at its parent but answered with no DNSKEY records")
        matched = [k for k in child_keys if k.flags & dns.dnssec.Flag.ZONE and any(_ds_matches(child, k, d) for d in usable)]
        if not matched:
            raise DnsError(f"no DNSKEY of {_shown(child)} matches its DS record at the parent")
        self._check(child_keys, self._find(kmsg.answer, child, dns.rdatatype.RRSIG, dns.rdatatype.DNSKEY), child, dns.rdataset.from_rdata_list(child_keys.ttl, matched))
        return SECURE, child_keys.to_rdataset()

    def _denials(self, name: dns.name.Name, zone: dns.name.Name, keys: dns.rdataset.Rdataset, msg: dns.message.Message) -> tuple[list[dns.rrset.RRset], list[dns.rrset.RRset]]:
        """The NSEC and NSEC3 records in a negative answer, each validated as signed by `zone` itself."""
        nsec, nsec3 = [], []
        for rrset in msg.authority:
            if rrset.rdtype not in (dns.rdatatype.NSEC, dns.rdatatype.NSEC3):
                continue
            sigs = self._find(msg.authority, rrset.name, dns.rdatatype.RRSIG, rrset.rdtype)
            if sigs is None:
                raise DnsError(f"the denial record {_shown(rrset.name)} carries no signature")
            self._check(rrset, sigs, zone, keys)
            (nsec if rrset.rdtype == dns.rdatatype.NSEC else nsec3).append(rrset)
        if not nsec and not nsec3:
            raise DnsError(f"nothing proves the answer for {_shown(name)}: its zone {_shown(zone)} is signed and sent no denial")
        return nsec, nsec3

    def _no_ds(self, child: dns.name.Name, zone: dns.name.Name, msg: dns.message.Message, nsec: list[dns.rrset.RRset], nsec3: list[dns.rrset.RRset]) -> str:
        """What a signed denial of `child`'s DS record says: an unsigned delegation, or a name inside `zone`."""
        if nsec:
            exact = next((r for r in nsec if r.name == child), None)
            if exact is not None:
                return _cut(child, _types(exact[0]))
            cover = next((r for r in nsec if _nsec_covers(r, child)), None)
            if cover is not None:
                _not_below_a_cut(cover.name, _types(cover[0]), child, zone)
                return INSIDE
        else:
            chain = _Chain(zone, nsec3)
            match = chain.match(child)
            if match is not None:
                return _cut(child, match.types)
            cover = chain.cover(child)
            if cover is not None:
                # Opt-out: the span may hold unsigned delegations, so a name the answer says exists may be one
                # (RFC 5155 section 6). A name it says does not exist is inside the zone.
                return INSECURE if cover.opt_out and msg.rcode() == dns.rcode.NOERROR else INSIDE
        raise DnsError(f"the denial from {_shown(zone)} does not say whether {_shown(child)} has a DS record")

    def txt(self, name: dns.name.Name) -> Answer:
        """The TXT strings at `name`, with the DNSSEC result. Raises DnsError on anything that cannot be trusted."""
        zone, keys = self.locate(name)
        msg = self._ask(name, dns.rdatatype.TXT)
        _no_alias(msg, name)
        txt = None if msg.rcode() == dns.rcode.NXDOMAIN else self._find(msg.answer, name, dns.rdatatype.TXT)
        if keys is None:
            if txt is None:
                return Answer(False)
            return Answer(True, _strings(txt), "unsigned")
        if txt is None:
            self._negative(name, zone, keys, msg)
            return Answer(False)
        sigs = self._find(msg.answer, name, dns.rdatatype.RRSIG, dns.rdatatype.TXT)
        if sigs is not None and any(s.labels < len(name) - 1 for s in sigs):
            # A wildcard would answer for every token; the record must sit at its own name.
            raise DnsError(f"{_shown(name)} was answered from a wildcard, which Knight does not accept")
        self._check(txt, sigs, zone, keys)
        return Answer(True, _strings(txt), "validated")

    def _negative(self, name: dns.name.Name, zone: dns.name.Name, keys: dns.rdataset.Rdataset, msg: dns.message.Message) -> None:
        """Raise unless the signed denial proves `name` holds no TXT record (RFC 4035 section 5.4, RFC 5155 section 8)."""
        nsec, nsec3 = self._denials(name, zone, keys, msg)
        nxdomain = msg.rcode() == dns.rcode.NXDOMAIN
        shown = _shown(name)
        if nsec:
            if not nxdomain:
                exact = next((r for r in nsec if r.name == name), None)
                if exact is not None:
                    _not_a_delegation(name, _types(exact[0]))
                if exact is not None and not _types(exact[0]) & {dns.rdatatype.TXT, dns.rdatatype.CNAME}:
                    return
                # An empty non-terminal: the next name after the covering record sits below it.
                if exact is None and any(_nsec_covers(r, name) and r[0].next.is_subdomain(name) for r in nsec):
                    return
                raise DnsError(f"the denial from {_shown(zone)} does not prove {shown} has no TXT record")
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
            if match is None or match.types & {dns.rdatatype.TXT, dns.rdatatype.CNAME}:
                raise DnsError(f"the denial from {_shown(zone)} does not prove {shown} has no TXT record")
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

# DS digests Knight can compute: SHA-1, SHA-256 and SHA-384.
_DIGESTS = {1, 2, 4}


def _strings(txt: dns.rrset.RRset) -> list[str]:
    return sorted(b"".join(r.strings).decode("utf-8", "replace") for r in txt)


def _no_alias(msg: dns.message.Message, name: dns.name.Name) -> None:
    for rrset in msg.answer:
        if (rrset.rdtype == dns.rdatatype.CNAME and rrset.name == name) or (rrset.rdtype == dns.rdatatype.DNAME and name.is_subdomain(rrset.name)):
            raise DnsError(f"{_shown(name)} is an alias ({dns.rdatatype.to_text(rrset.rdtype)}); the record must be published at that name itself")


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


def _cut(name: dns.name.Name, types: set[dns.rdatatype.RdataType]) -> str:
    """What a denial record at exactly `name` says about a cut there."""
    if dns.rdatatype.DS in types:
        raise DnsError(f"the denial for {_shown(name)} lists a DS record that the answer left out")
    if types & {dns.rdatatype.CNAME, dns.rdatatype.DNAME}:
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
            raise DnsError(f"the denial for {_shown(name)} rests on {_shown(owner)}, a delegation or alias, which cannot speak for names below it")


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
            if rrset.name.parent() != zone:
                raise DnsError(f"the NSEC3 record {_shown(rrset.name)} is not from {_shown(zone)}")
            rd = rrset[0]
            params.add((rd.algorithm, rd.iterations, rd.salt))
            self.records.append(_Record(rrset.name.labels[0].decode("ascii").lower(), _b32hex(rd.next), bool(rd.flags & 1), _types(rd)))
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
