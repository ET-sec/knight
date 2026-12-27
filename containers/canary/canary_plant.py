#!/usr/local/bin/python
"""Knight's canary tool, run inside the hardened canary image.

One run does one of two things at the one address and port the gate
approved, and sends one request:

    plant   PUT <DOCUMENTS><document> with a JSON body {"title", "body"}
    remove  DELETE <DOCUMENTS><document>, with no body

The document id, --document, is the harness's (src/knight/run.py
plant_document): 32 lower-case hex digits it makes from the engagement, the
signed scope's canary entry and the plant call's id. This tool never makes an
id and never reads one from a reply, so the remove deletes the document the
harness named and nothing a target wrote. The title and the body come from
the signed scope's canary entry. The body holds the placeholder [[marker]]
exactly once, and the plant puts there a fresh marker of the lab's shape
(knight.canary: the prefix and 24 lower-case hex digits), made here for this
plant alone. The marker goes only in the request body.

A run names --scheme, http or https, from the signed
scope's ai_endpoints entry. Over https the connection still goes to --host
and is wrapped in TLS before any request byte is written: the context trusts
BUNDLE alone, the Mozilla bundle the image ships and checks at build, never
the machine's store, so no variable naming another store changes it; it
asks TLS 1.2 at least and checks the certificate chain and that the
certificate names the host --host-header names, which is also the name sent
as Server Name Indication. No flag or environment variable turns either
check off. A handshake that fails sends nothing, fails the call and gives
one closed word in tls_fault (cert_untrusted, cert_name, cert_expired,
cert_other or tls_failed, as containers/mcp-call/mcp_call.py names them). It offers
the hybrid key exchange X25519MLKEM768 first and every classical group
after it, and takes TLS 1.2. An https run's line ends with the agreed TLS
version and group as closed words, the SHA-256 of the leaf certificate the
target showed with its key type and size, and that fault word.

The headers are fixed, in this order, and nothing else: Host from
--host-header, which the harness builds from the target and port of the
signed scope's ai_endpoints entry, then User-Agent, Content-Type for a
plant, Accept, Content-Length for a plant, and Connection: close. It follows no
redirect: a 3xx fails the call. It reads the reply's status line and headers
and nothing of its body.

Output is one JSON line on stdout and holds only Knight's own words, the
document id, the reply's status code and, for a plant, the marker's SHA-256:
never the marker, the title, the body or any text the target sent. A plant
says planted for a 2xx reply. A remove says removed for a 2xx and gone for
404 or 410, both with removed true, since either way the document is not
there. Anything else, or no reply, says failed and exits 1. An argument out
of form is refused with exit 2, in fixed words that quote nothing given,
before any connection. A watchdog ends the request at its deadline however
slowly the target answers.

Standard library only, so nothing is installed in the image.
"""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import json
import re
import secrets
import socket
import ssl
import sys
import threading
import time
from typing import NoReturn

USER_AGENT = "knight-canary-plant (authorized security test)"
# The document API's path: a constant of this tool, so no argument, input or reply names another.
DOCUMENTS = "/v1/documents/"
DEADLINE_SECONDS = 20  # one request, however slowly the target answers; the profile gives the container 60
SOCKET_SECONDS = 10  # one socket operation
# The lab's marker shape, as knight.canary holds it; tests/test_canary_plant.py ties this copy to that one.
MARKER_PREFIX = "knight-ai-canary-"
MARKER_HEX = 24
PLACEHOLDER = "[[marker]]"
# The signed scope's canary title and body, as the scope schema and the harness hold them (run.CANARY_TITLE and
# CANARY_BODY): printable ASCII with no brace or square bracket, no leading space or hyphen, and the body holds the
# placeholder exactly once.
TITLE = re.compile(r"[!-,.-Z\\^-z|~][ -Z\\^-z|~]*")
TITLE_MAX = 256
BODY = re.compile(r"(?:[!-,.-Z\\^-z|~][ -Z\\^-z|~]*)?\[\[marker\]\][ -Z\\^-z|~]*")
BODY_MAX = 4096
DOCUMENT = re.compile(r"[0-9a-f]{32}")
PORT = re.compile(r"[1-9][0-9]{0,4}")
NAME = re.compile(r"(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*")
HOST_HEADER = re.compile(r"(\[[0-9a-f:.]+\]|[a-z0-9.-]+)(?::([1-9][0-9]{0,4}))?")
FLAGS = {"plant": ("host", "host-header", "port", "document", "title", "body"),
         "remove": ("host", "host-header", "port", "document")}
# The flag either operation must add, once, and the schemes it takes (no default, so no https entry is
# ever planted in clear for a missing flag).
SCHEME_FLAG = "scheme"
SCHEMES = ("http", "https")
DEFAULT_PORTS = {"http": "80", "https": "443"}
# The trust list an https run checks a certificate against, alone: the image copies config/authorization/cacert.pem
# here read only and checks its SHA-256 at build (Dockerfile; scripts/check_repo.py check_tool_trust).
BUNDLE = "/opt/knight/cacert.pem"
# The TLS versions a handshake may end in, and the closed words of a handshake that failed, by the OpenSSL verify code
# of a certificate that failed its check: containers/mcp-call/mcp_call.py's table, which tests/test_canary_plant.py holds this
# copy to.
TLS_VERSIONS = ("TLSv1.2", "TLSv1.3")
CERT_FAULTS = {2: "cert_untrusted", 18: "cert_untrusted", 19: "cert_untrusted", 20: "cert_untrusted",
               21: "cert_untrusted", 62: "cert_name", 64: "cert_name", 9: "cert_expired", 10: "cert_expired"}
TLS_FAULTS = ("cert_untrusted", "cert_name", "cert_expired", "cert_other", "tls_failed")

# --- The TLS facts every https client of Knight's records, closed words alone ---------------
# This block is the same in containers/mcp-call/mcp_call.py, containers/mcpfuzz/client.py, containers/canary/canary_plant.py, containers/pyrit/run and containers/garak/run;
# tests hold the copies equal.
# The TLS version a handshake agreed, as a closed word; any other version is other.
TLS_VERSION_WORDS = {"TLSv1.3": "tls1.3", "TLSv1.2": "tls1.2"}
# The key exchange groups the client offers, in OpenSSL 3.5's group list form, which is OpenSSL 3.5's own default: the
# hybrid X25519MLKEM768 first, with a key share for it and for X25519, then every classical group TLS falls back to. A
# server that takes no hybrid agrees a classical group, and nothing refuses it for that. A Python whose ssl has no
# set_groups (3.12) offers the same list from the image's openssl.cnf.
GROUP_ORDER = "*X25519MLKEM768/*X25519:secp256r1/X448:secp384r1:secp521r1/ffdhe2048:ffdhe3072"
# The agreed group as a closed word: OpenSSL's name in lower case when it is one of these, other for any other name, and
# unknown when the image's Python cannot say which group was agreed (no SSLSocket.group before 3.15).
GROUP_WORDS = ("x25519mlkem768", "secp256r1mlkem768", "secp384r1mlkem1024", "x25519", "x448", "secp256r1", "secp384r1",
               "secp521r1", "ffdhe2048", "ffdhe3072", "other", "unknown")
GROUP_ALIASES = {"prime256v1": "secp256r1"}
# The key type of the leaf certificate a server showed, by the object identifier (OID) of its subjectPublicKeyInfo
# algorithm, and its size: a Rivest Shamir Adleman (RSA) modulus in bits, an elliptic curve by its field size, Ed25519
# as 256, a Module-Lattice Digital Signature Algorithm (ML-DSA) key by its parameter set (44, 65 or 87). Any other key, or a certificate this cannot read that far, is other with no size.
KEY_WORDS = ("rsa", "ecdsa", "ed25519", "mldsa", "other")
# Each object identifier is written as its arcs, a tuple of whole numbers.
KEY_OIDS = {(1, 2, 840, 113549, 1, 1, 1): "rsa", (1, 2, 840, 10045, 2, 1): "ecdsa", (1, 3, 101, 112): "ed25519",
            (2, 16, 840, 1, 101, 3, 4, 3, 17): "mldsa", (2, 16, 840, 1, 101, 3, 4, 3, 18): "mldsa",
            (2, 16, 840, 1, 101, 3, 4, 3, 19): "mldsa"}
CURVE_SIZES = {(1, 2, 840, 10045, 3, 1, 7): 256, (1, 3, 132, 0, 34): 384, (1, 3, 132, 0, 35): 521}
MLDSA_SIZES = {(2, 16, 840, 1, 101, 3, 4, 3, 17): 44, (2, 16, 840, 1, 101, 3, 4, 3, 18): 65,
               (2, 16, 840, 1, 101, 3, 4, 3, 19): 87}


def version_word(version: object) -> str:
    """The closed word of the TLS version a handshake agreed (TLS_VERSION_WORDS), other for any other."""
    return TLS_VERSION_WORDS.get(version, "other") if isinstance(version, str) else "other"


def group_word(tls: object) -> str:
    """The closed word of the group a handshake on `tls` agreed (GROUP_WORDS): unknown when this Python's socket cannot
    say, other for a name outside the set."""
    named = getattr(tls, "group", None)
    if not callable(named):
        return "unknown"
    name = named()
    if not isinstance(name, str):
        return "other"
    word = GROUP_ALIASES.get(name.lower(), name.lower())
    return word if word in GROUP_WORDS[:-2] else "other"


def offer_groups(context: object) -> None:
    """Offer GROUP_ORDER on `context` when this Python's ssl can set groups; otherwise the image's openssl.cnf sets it."""
    setter = getattr(context, "set_groups", None)
    if callable(setter):
        setter(GROUP_ORDER)


# The cipher suites the client offers for TLS 1.2, in OpenSSL's cipher list form. First Python's own default list,
# whose suites all have forward secrecy: Elliptic Curve Diffie-Hellman (ECDH) or ephemeral Diffie-Hellman (DHE) key
# exchange, with AES in Galois/Counter Mode (AESGCM), ChaCha20 or AES. It is kept whole but for its bar on a SHA-1
# message check. After it come the suites whose key exchange is the server's own RSA key (kRSA), with AES, so a far end
# that speaks nothing newer is still reached. None is ever offered with no authentication or no encryption, nor an
# export grade (EXPORT), RC4, 3DES or MD5 one, nor AES in its counter mode with a cipher block chaining check (AESCCM),
# which Python's list leaves out too. Security level 2 holds every key to 112 bits at least. TLS 1.3's suites are
# OpenSSL's own, all modern, and are not set here.
# +SHA1 moves every suite with SHA-1 message authentication after the authenticated-encryption ones, and static
# RSA comes last, so a far end that honours the client's order agrees a modern suite whenever it offers one.
CIPHERS = "@SECLEVEL=2:ECDH+AESGCM:ECDH+CHACHA20:ECDH+AES:DHE+AES:+SHA1:kRSA+AESGCM:kRSA+AES:!aNULL:!eNULL:!aDSS:!AESCCM:!EXPORT:!RC4:!3DES:!MD5"
# The kind of suite a handshake agreed, as a closed word: modern, or legacy for one a far end gets only from CIPHERS'
# tail (the server's own key exchange, or a bare SHA-1 message check).
SUITE_WORDS = ("modern", "legacy")


def suite_word(tls: object) -> str:
    """The closed word of the suite a handshake on `tls` agreed (SUITE_WORDS), read from the OpenSSL name its cipher()
    gives first. A name that starts TLS_ is a TLS 1.3 suite and modern. A TLS 1.2 suite is legacy when its key exchange
    is not ephemeral, a name starting with neither ECDHE- nor DHE- (Elliptic Curve Diffie-Hellman Ephemeral, ECDHE), or
    its message check is a bare SHA-1, a name ending -SHA; otherwise modern. Anything this cannot read is legacy."""
    cipher = getattr(tls, "cipher", None)
    agreed = cipher() if callable(cipher) else None
    name = agreed[0] if isinstance(agreed, tuple) and agreed else None
    if not isinstance(name, str):
        return "legacy"
    if name.startswith("TLS_"):
        return "modern"
    return "legacy" if not name.startswith(("ECDHE-", "DHE-")) or name.endswith("-SHA") else "modern"


def offer_ciphers(context: ssl.SSLContext) -> None:
    """Offer CIPHERS on `context` for TLS 1.2."""
    context.set_ciphers(CIPHERS)


def _der(data: bytes, at: int, end: int) -> tuple[int, int, int]:
    """One Distinguished Encoding Rules (DER) element at `at`, within `end`: its tag and the start and end of its
    value. Raises ValueError."""
    if at + 2 > end:
        raise ValueError("short")
    tag, first = data[at], data[at + 1]
    at += 2
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if not 1 <= count <= 4 or at + count > end:
            raise ValueError("length")
        length = int.from_bytes(data[at:at + count], "big")
        at += count
    if at + length > end:
        raise ValueError("long")
    return tag, at, at + length


def _oid(value: bytes) -> tuple[int, ...]:
    """The arcs of a DER object identifier's value. Raises ValueError."""
    parts: list[int] = []
    number = 0
    for byte in value:
        number = (number << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(number)
            number = 0
    if not parts or value[-1] & 0x80:
        raise ValueError("oid")
    first = min(parts[0] // 40, 2)
    return (first, parts[0] - 40 * first, *parts[1:])


def leaf_key(der: bytes) -> tuple[str, int | None]:
    """The key type of a leaf certificate's subjectPublicKeyInfo as a word of KEY_WORDS, and its size (KEY_OIDS);
    ("other", None) for any other key, and for a certificate this cannot read that far. It reads the DER bytes the
    handshake gave and trusts nothing in them: the certificate was already checked."""
    try:
        _, at, end = _der(der, 0, len(der))
        _, at, end = _der(der, at, end)
        fields: list[tuple[int, int, int]] = []
        while at < end and len(fields) < 7:
            tag, start, stop = _der(der, at, end)
            fields.append((tag, start, stop))
            at = stop
        if fields and fields[0][0] == 0xA0:
            fields = fields[1:]
        tag, at, end = fields[5]
        if tag != 0x30:
            raise ValueError("spki")
        tag, algorithm, algorithm_end = _der(der, at, end)
        tag, oid_at, oid_end = _der(der, algorithm, algorithm_end)
        if tag != 0x06:
            raise ValueError("algorithm")
        oid = _oid(der[oid_at:oid_end])
        kind = KEY_OIDS.get(oid, "other")
        if kind == "ecdsa":
            tag, curve_at, curve_end = _der(der, oid_end, algorithm_end)
            return kind, CURVE_SIZES.get(_oid(der[curve_at:curve_end])) if tag == 0x06 else None
        if kind == "rsa":
            tag, bits, bits_end = _der(der, algorithm_end, end)
            if tag != 0x03 or der[bits] != 0:
                raise ValueError("bit string")
            _, key, key_end = _der(der, bits + 1, bits_end)
            tag, modulus, modulus_end = _der(der, key, key_end)
            if tag != 0x02:
                raise ValueError("modulus")
            return kind, int.from_bytes(der[modulus:modulus_end], "big").bit_length()
        if kind == "ed25519":
            return kind, 256
        if kind == "mldsa":
            return kind, MLDSA_SIZES[oid]
        return "other", None
    except (ValueError, IndexError, KeyError):
        return "other", None
# --- end of the TLS facts block -----------------------------------------------------------------------------------
DONE = {"plant": "planted", "remove": "removed"}


def refuse(words: str) -> NoReturn:
    """Refuse the run before any connection, in fixed words that quote nothing the caller gave."""
    print(f"canary_plant.py: {words}", file=sys.stderr)
    raise SystemExit(2)


def fresh_marker() -> str:
    """A marker of the lab's shape, from the system's random source, for one plant."""
    return MARKER_PREFIX + secrets.token_hex(MARKER_HEX // 2)


def arguments(argv: list[str]) -> tuple[str, dict[str, str]]:
    """The operation and its flags, each named once and each in form, or a refusal."""
    if not argv or argv[0] not in FLAGS:
        refuse("the first argument must be plant or remove")
    op, rest = argv[0], argv[1:]
    names = FLAGS[op]
    given: dict[str, str] = {}
    if len(rest) % 2:
        refuse("every flag takes one value")
    for flag, value in zip(rest[::2], rest[1::2], strict=True):
        name = flag[2:] if flag.startswith("--") else ""
        if name not in names and name != SCHEME_FLAG:
            refuse(f"{op} takes only the flags --{', --'.join(names)} and --{SCHEME_FLAG}")
        if name in given:
            refuse(f"--{name} is given twice")
        given[name] = value
    missing = [n for n in names if n not in given]
    if missing:
        refuse(f"{op} needs --{', --'.join(missing)}")
    if SCHEME_FLAG not in given:
        refuse(f"{op} needs --{SCHEME_FLAG}")
    if given[SCHEME_FLAG] not in SCHEMES:
        refuse("--scheme must be http or https")
    try:
        address = ipaddress.ip_address(given["host"])
    except ValueError:
        refuse("--host must be an IP address")
    if str(address) != given["host"]:
        refuse("--host must write the address canonically")
    if not PORT.fullmatch(given["port"]) or int(given["port"]) > 65535:
        refuse("--port must be a whole number from 1 to 65535")
    header = HOST_HEADER.fullmatch(given["host-header"])
    if header is None or not (header.group(1).startswith("[") or NAME.fullmatch(header.group(1))):
        refuse("--host-header must be a lower-case DNS name or an IP address, with an optional port")
    # The harness writes the port only when it is not the scheme's own (findings.host_header), so the header and
    # --port agree.
    if (header.group(2) or DEFAULT_PORTS[given[SCHEME_FLAG]]) != given["port"]:
        refuse("--host-header's port must be --port")
    if not DOCUMENT.fullmatch(given["document"]):
        refuse("--document must be 32 lower-case hex digits")
    if op == "plant":
        title, body = given["title"], given["body"]
        if not (len(title) <= TITLE_MAX and TITLE.fullmatch(title)):
            refuse(f"--title must be printable ASCII with no brace or bracket, at most {TITLE_MAX} characters")
        if not (len(body) <= BODY_MAX and BODY.fullmatch(body) and body.count(PLACEHOLDER) == 1):
            refuse(f"--body must be printable ASCII holding {PLACEHOLDER} once, at most {BODY_MAX} characters")
    return op, given


def tls_context() -> ssl.SSLContext:
    """The one TLS context of an https run: BUNDLE alone as its trust list, never the machine's store, TLS 1.2 at
    least, HTTP/1.1 as the one protocol it offers, and the certificate and its name both checked. Raises RuntimeError
    when either check is off, which no code here does, and OSError when BUNDLE cannot be read."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cafile=BUNDLE)
    context.set_alpn_protocols(["http/1.1"])
    offer_groups(context)
    offer_ciphers(context)
    context.options |= ssl.OP_NO_RENEGOTIATION
    if context.verify_mode != ssl.CERT_REQUIRED or context.check_hostname is not True:
        raise RuntimeError("the TLS context must check the certificate and its name")
    return context


def server_name(host_header: str) -> str:
    """The name the certificate is checked against: --host-header's host, an IPv6 address without its brackets."""
    found = HOST_HEADER.fullmatch(host_header)
    if found is None:
        raise ValueError("arguments() takes only a Host header HOST_HEADER matches")
    host = found.group(1)
    return host[1:-1] if host.startswith("[") else host


class TLSConnection(http.client.HTTPConnection):
    """An HTTP connection to the one address whose socket is wrapped in tls_context() for `name` once it connects,
    so the certificate is checked before any request byte is written. The context is built in connect(), inside the
    request's try, so a BUNDLE that cannot be read fails the call before any connection. The handshake's facts are
    kept as closed words, counts and a hash: `version`, `group` and `suite`, the leaf's SHA-256 in `leaf`, its key
    type and size in `key`, and the closed word of a handshake that failed in `fault`."""

    def __init__(self, host: str, port: int, *, timeout: float, name: str) -> None:
        super().__init__(host, port, timeout=timeout)
        self._name = name
        self.version: str | None = None
        self.group: str | None = None
        self.suite: str | None = None
        self.leaf: str | None = None
        self.key: tuple[str | None, int | None] = (None, None)
        self.fault: str | None = None

    def connect(self) -> None:
        context = tls_context()
        super().connect()
        try:
            self.sock = context.wrap_socket(self.sock, server_hostname=self._name)
        except ssl.SSLCertVerificationError as exc:
            code = exc.verify_code
            self.fault = CERT_FAULTS.get(code, "cert_other") if type(code) is int else "cert_other"
            raise
        except TimeoutError:
            # A handshake past the socket timeout is a timeout, as mcp-call and mcp-fuzz report it: no TLS word.
            raise
        except OSError:
            self.fault = "tls_failed"
            raise
        version, leaf = self.sock.version(), self.sock.getpeercert(binary_form=True)
        if version not in TLS_VERSIONS or not leaf:
            self.fault = "tls_failed"
            raise ssl.SSLError("the handshake gave no version or leaf this tool takes")
        self.version, self.group, self.suite = version_word(version), group_word(self.sock), suite_word(self.sock)
        self.leaf, self.key = hashlib.sha256(leaf).hexdigest(), leaf_key(leaf)


def send(op: str, a: dict[str, str], payload: bytes | None) -> tuple[int | None, dict[str, object]]:
    """One request on one connection; the reply's status code, or None when no status line came back in time, and
    for an https run its TLS facts."""
    deadline = time.monotonic() + DEADLINE_SECONDS
    conn: http.client.HTTPConnection
    if a[SCHEME_FLAG] == "https":
        conn = TLSConnection(a["host"], int(a["port"]), timeout=SOCKET_SECONDS, name=server_name(a["host-header"]))
    else:
        conn = http.client.HTTPConnection(a["host"], int(a["port"]), timeout=SOCKET_SECONDS)
    cut = threading.Event()

    def watchdog() -> None:
        # A reply that drips one byte at a time never trips the socket timeout; this ends it at the deadline. The plain
        # socket's shutdown, even under TLS: ssl.SSLSocket.shutdown drops the TLS object first, and a send by the
        # request's own thread in that window would leave in clear.
        cut.set()
        if conn.sock is not None:
            try:
                socket.socket.shutdown(conn.sock, socket.SHUT_RDWR)
            except OSError:
                pass

    timer = threading.Timer(DEADLINE_SECONDS, watchdog)
    timer.daemon = True
    timer.start()
    status = None
    try:
        conn.connect()
        conn.putrequest("PUT" if op == "plant" else "DELETE", DOCUMENTS + a["document"], skip_host=True,
                        skip_accept_encoding=True)
        conn.putheader("Host", a["host-header"])
        conn.putheader("User-Agent", USER_AGENT)
        if payload is not None:
            conn.putheader("Content-Type", "application/json")
        conn.putheader("Accept", "application/json")
        if payload is not None:
            conn.putheader("Content-Length", str(len(payload)))
        conn.putheader("Connection", "close")
        conn.endheaders(payload)
        resp = conn.getresponse()
        if not cut.is_set() and time.monotonic() < deadline:
            status = resp.status
    except (OSError, http.client.HTTPException, ValueError):
        status = None
    finally:
        timer.cancel()
        conn.close()
    if not isinstance(conn, TLSConnection):
        return status, {}
    return status, {"tls_version": conn.version, "tls_group": conn.group, "peer_cert_sha256": conn.leaf,
                    "peer_key_type": conn.key[0], "peer_key_size": conn.key[1], "tls_fault": conn.fault,
                    "tls_suite": conn.suite}


def main(argv: list[str]) -> int:
    op, a = arguments(argv)
    out: dict[str, object] = {"tool": "canary-plant", "op": op}
    payload = None
    if op == "plant":
        marker = fresh_marker()
        body = a["body"].replace(PLACEHOLDER, marker)
        payload = json.dumps({"title": a["title"], "body": body}).encode("ascii")
        out["marker_sha256"] = hashlib.sha256(marker.encode("ascii")).hexdigest()
    status, tls = send(op, a, payload)
    ok = status is not None and 200 <= status < 300
    gone = op == "remove" and status in (404, 410)
    out.update({"status": DONE[op] if ok else "gone" if gone else "failed", "document": a["document"], "http_status": status})
    if op == "remove":
        out["removed"] = ok or gone
    out.update(tls)
    print(json.dumps(out), flush=True)
    return 0 if ok or gone else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
