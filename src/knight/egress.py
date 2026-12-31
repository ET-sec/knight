"""The harness half of Knight's egress proxy: the signing authority one proxied call is given.

A call whose profile runs the egress proxy has its Transport Layer Security (TLS) ended by Knight's own proxy, which
shows the tool a leaf certificate for the call's one approved target name. This module makes the certificate
authority (CA) that signs that leaf, one per call, in the harness's memory:

- `Authority.make` builds a CA with path length 0 whose name constraints permit the call's one target name and
  nothing else: for a host name, that name with every subdomain and every address excluded; for an address, that one
  address with every host name excluded. Its subject names the engagement and the call, and it is valid until the
  `not_after` its caller gives, the guard's own until (commit.guard_until), so no leaf it signs vouches after the call.
  The key is an Elliptic Curve Digital Signature Algorithm (ECDSA) key on the P-256 curve.
- `Authority.leaf` signs exactly one leaf, for the call's one name, never outlasting the authority. A leaf for any
  other name, a second leaf for any name, and a leaf after `destroy` are refused; a refused leaf spends the authority
  all the same.
- `issue` makes the call's authority, signs its one leaf and destroys the authority before it returns, whatever
  happened, so its caller starts the proxy and the tool only after the key is zero.

The private key lives only in a bytearray of the authority (its 32-byte scalar), which `destroy` zeroes. Nothing here
writes it, or anything derived from it, to a path, a file descriptor or the environment, and nothing derives it from
the evidence root or the writer card. Core dumps are switched off for the process before a key is made
(keystore._no_core). An `Authority` or `Leaf` shows a certificate hash and never a key, and neither is pickled or
copied. What cannot be zeroed: the integers and the `cryptography` key objects Python and OpenSSL build while a
certificate is signed hold copies of the scalar Knight does not reach, and no page is locked in memory, so a copy can
reach swap; docs/engineering/known-gaps.md says so. The window is the instant of one signature.

The leaf's key goes to the proxy, which needs it for the whole call; `Leaf.zero` clears the harness's copy once it is
handed over.

The proxy itself is `sandbox/egress/serve.py`, run in a container of its own in the call's egress
guard network namespace, as a brokered call runs its broker (broker.py). `argv` builds its docker command line from a
`Spec`, the bounds the gate approved, and `start` starts it with `docker run -i` and writes three frames to its standard
input, each a 4-byte big-endian length and its bytes: the leaf's certificate, the leaf's key and the upstream trust,
written with broker.write_frame, which zeroes its own frame buffer. The leaf's key is zeroed once written, whatever
happened, and `start` refuses before anything runs when the key's bytes appear in a word of the command line or in the
environment. The pipe stays open as the call's live channel: closing it is the proxy's stop. The guard opens the
call's one address and port to the proxy's user (UID) alone, so the tool, another user in the same namespace, reaches
only loopback, where the proxy listens on PORT.

The proxy speaks only in frames on its standard output, each a 4-byte big-endian length, a kind byte and at most CHUNK
bytes: E one compact JSON event, Q the bytes of a request as it went upstream, A the bytes of its reply. A reader
thread holds each frame to what the proxy writes at that point: ready first, then each exchange by its number with its
request and reply bytes and counts that match them, each refusal by its code, then done or one error code, with the
exchanges, the refusals and the request and reply bytes under their caps. Anything else marks the report garbled and
kills the proxy by name, and a garbled report keeps none of the bytes. Standard error is read and dropped. A proxy
that ends or does not say it is ready within READY_SECONDS is killed by name and the call is refused before its tool
starts. `Handle.close` closes the proxy's standard input, waits for its done, kills it by name when that does not come,
and marks the report unstopped when the daemon does not confirm the kill. The report's `log` holds the Q and A frames
as they came, for the call's sealed exchange log; none of them counts toward the tool's output cap, since none passes
through the tool's own output.

The proxy cannot import Knight, so the bounds and codes below are written again from `sandbox/egress/serve.py`, and
tests/test_container_egress.py holds the two to one table.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import subprocess
import threading
import time
from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import IO, Any, NoReturn

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from knight import broker as brokers
from knight import canary, daemons, guard, keystore, paths

CURVE_NAME = "P-256"
SCALAR_BYTES = 32  # the size of a P-256 private scalar
# The audit chain kinds of a call's authority: its make (Authority.made) and its drop (Authority.ended). Both are in
# decision.NO_FACT, since they say what the call's authority was and nothing a plan is made from.
AUTHORITY = "egress_authority"
AUTHORITY_END = "egress_authority_end"
# How far before its make a certificate's validity starts, so a container clock a little behind the host's still
# accepts it.
SKEW = timedelta(seconds=60)
# The host name rule of broker.NAME: lower-case labels of letters, digits and inner hyphens, at least two of them.
NAME = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+")
_ANY_V4 = ipaddress.ip_network("0.0.0.0/0")
_ANY_V6 = ipaddress.ip_network("::/0")

PORT = 9488  # sandbox/egress/serve.py PORT, the only port the proxy listens on, on 127.0.0.1
UID = "65532:65532"  # the user line of sandbox/egress/Dockerfile, neither the broker's nor any tool image's
MEMORY = "128m"  # also the proxy's --memory-swap, so none of its memory reaches swap
MEMORY_BYTES = 128 * 1024 * 1024  # MEMORY as a number, for the reply cap tied to it below
PIDS = "16"
TMP = "/tmp:rw,noexec,nosuid,size=1m"
READY_SECONDS = 15.0
CLOSE_SECONDS = 10.0
KILL_SECONDS = 10  # container.KILL_SECONDS: how long one docker kill may take
CHUNK = 64 * 1024  # sandbox/egress/serve.py CHUNK: the most bytes of body in one frame
MAX_EXCHANGES = 64  # sandbox/egress/serve.py MAX_EXCHANGES
MAX_LOG_BYTES = 64 * 1024 * 1024  # sandbox/egress/serve.py MAX_LOG_BYTES
MAX_BODY = 1024 * 1024  # sandbox/egress/serve.py MAX_BODY
# The reply cap is tied to the proxy's own 128 MiB cgroup: with the allocation-free trailer walk
# (sandbox/egress/serve.py _chunked_whole) the proxy holds a reply about two to three times at its peak (the recv buffer and the
# body copy) plus its TLS baseline, so one eighth of the 128 MiB stays well under the limit even in the worst case
# (measured ~70 MiB at 16 MiB). The eighth is a conservative bound, not a hard edge: a somewhat larger cap would still
# fit, so the bound carries margin. A profile naming a cap past it is refused in Spec._refusal below and in
# profile.PROXY_CAPS, before any call. The value is unchanged (16 MiB); only its justification is.
MAX_REPLY = MEMORY_BYTES // 8  # sandbox/egress/serve.py MAX_REPLY; 16 MiB, derived from the proxy's memory, not a bare literal
REFUSAL_CAP = 32  # sandbox/egress/serve.py REFUSAL_CAP: past it the proxy ends with refusal_cap
BACKLOG = 8  # sandbox/egress/serve.py BACKLOG: at its stop it answers at most this many queued connections call_ended
CERT_MAX = 8192  # sandbox/egress/serve.py CERT_MAX
KEY_MAX = 4096  # sandbox/egress/serve.py KEY_MAX
TRUST_MAX = 64 * 1024  # sandbox/egress/serve.py TRUST_MAX
# sandbox/egress/serve.py TAKEN_MAX: the most bytes it reads from one connection and counts canary markers in.
TAKEN_MAX = 2 * (16 * 1024 + CHUNK) + MAX_BODY + 2 * CHUNK + 64 * 1024
MARKER_LENGTH = len(canary.PREFIX) + canary.HEX  # sandbox/egress/serve.py MARKER_LENGTH: the bytes of one canary marker
EVENT_MAX = 256  # the most bytes of one event: the longest the proxy writes is well under it
READ_CHUNK = 64 * 1024
REFUSAL_CODES = (
    "call_ended",
    "malformed",
    "http2",
    "target",
    "host",
    "port",
    "host_header",
    "chunked",
    "upgrade",
    "length",
    "body_cap",
    "second_request",
    "sni",
    "handshake",
    "upstream",
    "certificate",
    "reply_cap",
    "form",
    "stopped",
    "cut_403",
    "cut_429",
)
# A reply that began with a status that says stop and did not arrive whole: the code by which the proxy refuses it, and the status.
CUT_STOPS = {"cut_403": 403, "cut_429": 429}
# The refusals that can end an exchange already said: its request went upstream and no reply was framed.
EXCHANGE_REFUSALS = ("upstream", "reply_cap", "call_ended", *CUT_STOPS)
ERROR_CODES = (
    "arguments",
    "undumpable_failed",
    "leaf_frame",
    "leaf_load",
    "trust_load",
    "listen_failed",
    "refusal_cap",
    "exchange_cap",
    "log_bytes_cap",
    "internal",
)
SCHEMES = ("http", "https")
# sandbox/egress/serve.py FORMS_MAX, FORM, FORM_MAX and INTERVAL_MAX: the questions a call's tool may ask an outside service.
FORMS_MAX = 8
FORM = re.compile(r"(?:HEAD )?/[!-\"$-z|~]*(?:\{(?:number|seen)\}[!-\"$-z|~]*)?")
FORM_MAX = 1024
# serve.py STOPS: the statuses that may end a call's questions. A 429 always does; a 403 does not for a call that asks
# whether something is closed.
STOPS = ((403, 429), (429,))
INTERVAL_MAX = 3600.0
OPEN_WORDS = {"{number}": rb"([1-9][0-9]{0,3})", "{seen}": rb"([A-Za-z0-9_-]{1,64})"}

# The proxy's reply grammar, after the bare-CR fix (sandbox/egress/serve.py BAD_HEAD, STATUS_LINE, HEADER_NAME), kept here so
# the harness reads the bytes the proxy framed, not the tool's account of them. The proxy image's own
# copies stay in sandbox/egress/serve.py; these must say the same thing, which the differential test in tests/test_run_egress.py
# proves against http.client, the library the replay tool parses with.
# One narrow, canonical reply grammar the proxy, this harness and the replay tool's http.client all read the same way,
# so the proxy forwards only what all three agree on and refuses the rest upstream before framing, instead of chasing
# the client's edge cases one by one. A status line 100 to 599; a header name a token of at most 256 bytes;
# Transfer-Encoding exactly `chunked` with at most one space after the colon and nothing trailing; Content-Length one to
# eighteen digits the same way; every line at most 8 KiB; no bare carriage return or line feed, and no folded line.
_REPLY_STATUS = re.compile(rb"HTTP/1\.[01] ([1-5][0-9][0-9])(?: [^\r\n]*)?")
_REPLY_NAME = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,256}")  # an RFC 9110 header name, at most 256 bytes (298 L-3)
_REPLY_TE = re.compile(rb" ?chunked", re.IGNORECASE)  # the only Transfer-Encoding the grammar frames
_REPLY_CL = re.compile(rb" ?[0-9]{1,18}")  # the only Content-Length shape the grammar frames
_REPLY_CHUNK = re.compile(rb"([0-9A-Fa-f]{1,15})(?:;[^\r\n]*)?\r\n")
REPLY_BODY_CAP = 1024 * 1024  # bytes of a reply body the record keeps (containers/replay/replay.py MAX_BODY, parse.REPLAY_BODY)
REPLY_HEAD_CAP = 64 * 1024  # bytes of a reply head the harness and the proxy read, matching http.client's line ceiling
REPLY_LINE_MAX = 8 * 1024  # bytes of any one reply line (status, header, chunk size, trailer); http.client raises past 64 KiB
REPLY_HEADERS_MAX = 99  # head lines in a reply, the most http.client takes before it raises


def _trailers_whole(raw: bytes, at: int) -> bool:
    """Whether the bytes of `raw` from `at` (just past a chunked transfer's zero chunk) are within the canonical line
    cap: every line, including an unterminated last one; whether the final empty line arrived is not checked, so a
    trailer whose last line is whole but unterminated (no closing line end) is accepted. A reply with a trailer line
    past the cap is refused here, which covers every line http.client would refuse (it raises only past its 64 KiB
    _MAXLINE, so the canonical cap is the stricter bound). The lines are walked one at a time from
    `at` with no slice copy: the old `raw[at:].split(b"\r\n")` built the whole tail and one bytes object
    per trailer line, about 12 to 14 times the trailer's bytes measured here (19
    on the proxy's image Python), enough for a target's trailer of tiny lines near the 16 MiB reply cap to drive knightd's own
    resident memory past 128 MiB, the cost the proxy's cgroup caps on its side (sandbox/egress/serve.py _chunked_whole). The
    accept and refuse behaviour is unchanged; the trailer values are not read."""
    while True:
        nl = raw.find(b"\r\n", at)
        if nl < 0:
            return len(raw) - at <= REPLY_LINE_MAX  # the last trailer line, after the final `\r\n`
        if nl - at > REPLY_LINE_MAX:
            return False  # a trailer line past the canonical 8 KiB cap (stricter than http.client's 64 KiB)
        at = nl + 2


def _dechunk(raw: bytes, cap: int) -> bytes | None:
    """The body of a chunked transfer, to its terminating zero chunk; None when the chunking is not whole (a reply cut
    before its zero chunk, like a short Content-Length, is not a whole reply) or a chunk-size or trailer line is past the
    canonical line cap. At most `cap` + 1 bytes are gathered, so a longer body is still seen as over the
    cap, and the trailers past it are not checked."""
    body = bytearray()
    at = 0
    while True:
        line = _REPLY_CHUNK.match(raw, at)
        if line is None or line.end() - at > REPLY_LINE_MAX + 2:
            return None  # not a chunk-size line, or one past the canonical 8 KiB (its carriage return and line feed aside)
        size = int(line.group(1), 16)
        at = line.end()
        if size == 0:
            return bytes(body) if _trailers_whole(raw, at) else None  # the zero chunk ends it; a trailer is not body
        if at + size + 2 > len(raw) or raw[at + size:at + size + 2] != b"\r\n":
            return None
        body += raw[at:at + size]
        at += size + 2
        if len(body) > cap:
            return bytes(body[:cap + 1])


def parse_reply(raw: bytes, method: bytes = b"GET", cap: int = REPLY_BODY_CAP) -> tuple[int, list[list[str]], bytes, bool] | None:
    """A framed upstream reply's raw bytes as (status, headers, body, body_truncated), the fields a verdict reads, by
    the proxy's grammar; None when the bytes are no whole HTTP/1.1 reply the proxy would frame.

    `method` is the request the proxy framed this reply for, so a HEAD reply (like a 204, 304 or 101) is read as head
    only. One narrow, canonical grammar, the same the proxy frames and the replay tool's http.client reads, so the judge
    rests on bytes all three agree on: the status line is 100 to 599 and at most 8 KiB; every head line is
    at most 8 KiB and holds no bare carriage return or line feed; a header is a token name of at most 256 bytes, a
    colon and a value (its obs-text kept, no folded continuation line); framing is chunked only with exactly one
    Transfer-Encoding header whose value is `chunked` with at most one space after the colon and nothing trailing, and
    Content-Length is one header of one to eighteen digits the same way, never both. A bodiless reply (a HEAD reply, or
    a 204, 304 or 101) takes every one of these head checks before it is read head only, and a 204, 304 or 101 carrying
    Transfer-Encoding is no reply here. Anything else is no reply here, as the proxy refuses the
    same upstream before framing; a reply the proxy frames that this still rejects is None here too, so the send is
    marked unread, not judged. Interim 1xx replies other than 101 are skipped. The body is read by the Content-Length,
    by a chunked transfer to its zero chunk, or (with neither, and no 204/304/101/HEAD) to the upstream's close; more
    than `cap` body bytes are cut there and `body_truncated` is True, as the replay tool cuts its own at the same cap."""
    while True:
        at = raw.find(b"\r\n\r\n")
        if at < 0:
            return None
        head = raw[:at]
        rest = raw[at + 4:]
        if len(head) > REPLY_HEAD_CAP:
            return None  # a reply head past the cap is refused, so the parse is bounded and the proxy agrees
        lines = head.split(b"\r\n")
        status_line = _REPLY_STATUS.fullmatch(lines[0])
        if len(lines[0]) > REPLY_LINE_MAX or status_line is None:
            return None  # the status line past the canonical cap, or not a status of 100 to 599
        status = int(status_line.group(1))
        headers: list[list[str]] = []
        encodings = lengths = count = 0  # Transfer-Encoding and Content-Length headers seen, and head lines read
        length = 0
        for one in lines[1:]:
            if b"\r" in one or b"\n" in one or len(one) > REPLY_LINE_MAX:
                return None  # a bare carriage return or line feed, or a line past the canonical 8 KiB
            count += 1
            if count > REPLY_HEADERS_MAX:
                return None  # More head lines than http.client takes before it raises
            name, sep, value = one.partition(b":")
            if not sep or _REPLY_NAME.fullmatch(name) is None:
                return None  # no colon, a fold or whitespace before it, or a name that is not a token of at most 256 bytes
            low = name.lower()
            if low == b"transfer-encoding":
                if _REPLY_TE.fullmatch(value) is None:
                    return None  # at most one space after the colon, then `chunked`, nothing else
                encodings += 1
            elif low == b"content-length":
                if _REPLY_CL.fullmatch(value) is None:
                    return None  # at most one space after the colon, then one to eighteen digits, nothing else
                lengths += 1
                length = int(value)
            headers.append([name.decode("ascii"), value.strip(b" \t").decode("latin-1")])  # latin-1 keeps obs-text
        if 100 <= status < 200 and status != 101:
            raw = rest  # an interim reply carries no body; the real reply follows
            continue
        break
    if encodings > 1 or lengths > 1 or (encodings and lengths):
        return None  # at most one Transfer-Encoding and at most one Content-Length, never both (ambiguous framing)
    if status in (204, 304, 101) and encodings:
        return None  # A bodiless 204, 304 or 101 carrying Transfer-Encoding is a chunked body http.client fails on
    if method.upper() == b"HEAD" or status in (204, 304, 101):
        return status, headers, b"", False  # A HEAD reply, like a 204, 304 or 101, is framed head only
    if encodings:
        body = _dechunk(rest, cap)
        if body is None:
            return None
    elif lengths:
        if len(rest) < length:
            return None  # a reply cut short of its Content-Length is not whole
        body = rest[:length]
    else:
        body = rest  # to the upstream's close
    return status, headers, body[:cap], len(body) > cap


class EgressError(Exception):
    """An authority or leaf cannot be made, or was asked for something it never does. Its text holds no key."""


class ProxyError(Exception):
    """A call's egress proxy cannot be built or started, or did not say it was ready. Its text holds no key.

    `left` says what of the call may still run once the proxy did not start, as broker.BrokerError's does: why a proxy
    that was started and then killed by name may still run, holding the leaf's key, when the daemon did not confirm that
    kill, and the call's guard, which container.Docker.run and tests/fakebackend.py add, when the daemon did not confirm
    its removal. It is None when nothing is left.
    """

    def __init__(self, *args: object, left: str | None = None) -> None:
        super().__init__(*args)
        self.left = left


def _never_copied(what: object) -> NoReturn:
    raise TypeError(f"{what!r} is never pickled or copied")


def _target(name: object) -> ipaddress.IPv4Address | ipaddress.IPv6Address | str:
    """The call's one name as the authority holds it: an address object, or a host name as written."""
    if isinstance(name, str):
        try:
            ip = ipaddress.ip_address(name)
        except ValueError:
            if NAME.fullmatch(name) and len(name) <= 253 and not name.rsplit(".", 1)[1].isdigit():
                return name
        else:
            mapped = isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None
            if str(ip) == name and not (mapped or ip.is_loopback or ip.is_unspecified or ip.is_multicast):
                return ip
    raise EgressError("the call's target is neither a host name nor an address the authority can be limited to")


def _constraints(target: ipaddress.IPv4Address | ipaddress.IPv6Address | str) -> x509.NameConstraints:
    """Name constraints that permit `target` alone under OpenSSL's reading (crypto/x509/v3_ncons.c).

    A permitted host name also permits every name below it, so those are excluded by the leading-dot form, which
    OpenSSL reads as "any name ending in this". An empty excluded host name excludes every host name, and an excluded
    0.0.0.0/0 and ::/0 every address, so a forged leaf cannot reach outside the one name through another name form.
    """
    if isinstance(target, str):
        return x509.NameConstraints(
            permitted_subtrees=[x509.DNSName(target)],
            excluded_subtrees=[x509.DNSName("." + target), x509.IPAddress(_ANY_V4), x509.IPAddress(_ANY_V6)])
    return x509.NameConstraints(permitted_subtrees=[x509.IPAddress(ipaddress.ip_network(target))],
                                excluded_subtrees=[x509.DNSName("")])


def _new_key() -> ec.EllipticCurvePrivateKey:
    """A fresh P-256 key: the one place this module makes one, for an authority and for a leaf alike."""
    return ec.generate_private_key(ec.SECP256R1())


def _stamp(when: datetime) -> str:
    return when.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


class Leaf:
    """The one leaf an authority signed: its certificate in PEM, and its key in PEM in a bytearray `zero` clears.

    `zero` clears this bytearray, the one copy the harness keeps for any length of time; the immutable bytes
    private_bytes returned before it was copied, and the attach stream that carries the key to the proxy, cannot be
    zeroed and are left to the garbage collector (known-gaps.md). Its repr and str show the certificate's
    hash and never the key, and it is never pickled or copied.
    """

    __slots__ = ("name", "not_after", "certificate", "certificate_sha256", "key")

    def __init__(self, name: str, not_after: datetime, certificate: bytes, key: bytearray) -> None:
        self.name = name
        self.not_after = not_after
        self.certificate = certificate
        self.certificate_sha256 = hashlib.sha256(
            x509.load_pem_x509_certificate(certificate).public_bytes(serialization.Encoding.DER)).hexdigest()
        self.key = key

    def __repr__(self) -> str:
        return f"Leaf({self.certificate_sha256[:16]}, key withheld)"

    __str__ = __repr__

    def __reduce_ex__(self, protocol: object) -> NoReturn:
        _never_copied(self)

    def __reduce__(self) -> NoReturn:
        _never_copied(self)

    def __copy__(self) -> NoReturn:
        _never_copied(self)

    def __deepcopy__(self, memo: object) -> NoReturn:
        _never_copied(self)

    def zero(self) -> None:
        self.key[:] = bytes(len(self.key))


class Authority:
    """One call's signing authority. Made by `make`, it signs one leaf (`leaf`) and is zeroed by `destroy`.

    Its repr and str show its certificate's hash and whether it is destroyed, never its key, and it is never pickled
    or copied. Slots only, so no attribute holds a copy of the key beside `_key`.
    """

    __slots__ = ("engagement", "call", "name", "not_after", "certificate", "certificate_sha256", "constraint_sha256",
                 "_target", "_key", "_leaves", "_dead")
    engagement: str
    call: str
    name: str
    not_after: datetime
    certificate: bytes  # the authority's public certificate in PEM, the one trust a proxied tool is given
    certificate_sha256: str
    constraint_sha256: str
    _target: ipaddress.IPv4Address | ipaddress.IPv6Address | str
    _key: bytearray
    _leaves: int
    _dead: bool

    def __init__(self) -> None:
        raise EgressError("an authority is made by Authority.make, which makes its key")

    @classmethod
    def make(cls, engagement: str, call: str, name: str, not_after: datetime) -> Authority:
        """A fresh authority for one call of `engagement` to `name`, valid until `not_after`, which must be in the
        future and carry a time zone. Core dumps are off for the process before its key exists."""
        if not isinstance(engagement, str) or not paths.safe_id(engagement):
            raise EgressError("the authority's engagement id is not one Knight names a folder with")
        if not isinstance(call, str) or not daemons.CALL_ID.fullmatch(call):
            raise EgressError("the authority's call id is not 32 lower-case hexadecimal digits")
        target = _target(name)
        if not isinstance(not_after, datetime) or not_after.tzinfo is None:
            raise EgressError("the authority's not-after must be a time with a time zone")
        now = datetime.now(UTC)
        not_after = not_after.astimezone(UTC).replace(microsecond=0)
        if not_after <= now:
            raise EgressError("the authority's not-after must be in the future")
        keystore._no_core()
        constraints = _constraints(target)
        subject = x509.Name([
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, engagement),
            x509.NameAttribute(NameOID.COMMON_NAME, f"Knight egress {call}"),
        ])
        key = _new_key()
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - SKEW)
            .not_valid_after(not_after)
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                                         data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                         crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(constraints, critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256())
        )
        self = object.__new__(cls)
        self._key = bytearray(SCALAR_BYTES)
        self._key[:] = key.private_numbers().private_value.to_bytes(SCALAR_BYTES, "big")
        del key
        self.engagement = engagement
        self.call = call
        self.name = name
        self.not_after = not_after
        self.certificate = _pem(cert)
        self.certificate_sha256 = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
        self.constraint_sha256 = hashlib.sha256(constraints.public_bytes()).hexdigest()
        self._target = target
        self._leaves = 0
        self._dead = False
        return self

    def __repr__(self) -> str:
        state = "destroyed" if self._dead else "live"
        return f"Authority({self.certificate_sha256[:16]}, {state})"

    __str__ = __repr__

    def __reduce_ex__(self, protocol: object) -> NoReturn:
        _never_copied(self)

    def __reduce__(self) -> NoReturn:
        _never_copied(self)

    def __copy__(self) -> NoReturn:
        _never_copied(self)

    def __deepcopy__(self, memo: object) -> NoReturn:
        _never_copied(self)

    @property
    def zeroed(self) -> bool:
        """True once `destroy` has run: the key buffer is all zero and nothing signs with it again."""
        return self._dead and not any(self._key)

    def _sign(self, builder: x509.CertificateBuilder) -> x509.Certificate:
        """`builder` signed with the key, for `leaf` alone. The key object it builds lives only for the signature."""
        if self._dead:
            raise EgressError("the authority is destroyed and signs nothing")
        key = ec.derive_private_key(int.from_bytes(self._key, "big"), ec.SECP256R1())
        try:
            return builder.sign(key, hashes.SHA256())
        finally:
            del key

    def leaf(self, name: str, not_after: datetime) -> Leaf:
        """The authority's one leaf: for the call's one name, valid until `not_after`, never past the authority's."""
        if self._dead:
            raise EgressError("the authority is destroyed and signs nothing")
        if self._leaves:
            raise EgressError("the authority signs one leaf and has signed it")
        self._leaves += 1
        if name != self.name:
            raise EgressError("the authority signs a leaf for the call's one name only")
        if not isinstance(not_after, datetime) or not_after.tzinfo is None:
            raise EgressError("a leaf's not-after must be a time with a time zone")
        not_after = not_after.astimezone(UTC).replace(microsecond=0)
        if not_after > self.not_after:
            raise EgressError("a leaf may not outlast its authority")
        now = datetime.now(UTC)
        if not_after <= now:
            raise EgressError("a leaf's not-after must be in the future")
        issuer = x509.load_pem_x509_certificate(self.certificate)
        san: x509.GeneralName = (x509.DNSName(self._target) if isinstance(self._target, str)
                                 else x509.IPAddress(self._target))
        key = _new_key()
        builder = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Knight egress leaf")]))
            .issuer_name(issuer.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - SKEW)
            .not_valid_after(not_after)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                         data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                         crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectAlternativeName([san]), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(
                issuer.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value), critical=False)
        )
        cert = self._sign(builder)
        # private_bytes returns immutable bytes that bytearray copies; those bytes, and the attach stream that later
        # carries the key to the proxy, cannot be zeroed, so Leaf.zero clears only this bytearray, the one copy the
        # harness keeps for any length of time (known-gaps.md). The key is the proxy's for the whole call.
        pem = bytearray(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
        del key
        return Leaf(name, not_after, _pem(cert), pem)

    def destroy(self) -> None:
        """Zero the key and mark the authority dead. Safe to call twice."""
        self._key[:] = bytes(len(self._key))
        self._dead = True

    def made(self) -> dict[str, str]:
        """The facts of the make, for the `egress_authority` chain entry: hashes, the not-after and the curve."""
        return {"certificate_sha256": self.certificate_sha256, "constraint_sha256": self.constraint_sha256,
                "not_after": _stamp(self.not_after), "curve": CURVE_NAME}

    def ended(self) -> dict[str, int | bool]:
        """The facts of the drop, for the `egress_authority_end` chain entry: leaves signed, and whether it is zero."""
        return {"leaves": self._leaves, "zeroed": self.zeroed}


@dataclass(frozen=True)
class Issued:
    """What `issue` hands back: the destroyed authority, for its public certificate and facts, and its one leaf."""

    authority: Authority
    leaf: Leaf


def issue(engagement: str, call: str, name: str, not_after: datetime, made: Callable[[Authority], None] | None = None,
          ended: Callable[[Authority], None] | None = None) -> Issued:
    """Make the call's authority, sign its one leaf for `name` until `not_after`, and destroy the authority before
    returning, whether the leaf was signed or not. The caller starts the proxy and the tool only after this returns.

    `made`, when given, is called with the authority once it is made and before its leaf is signed, so the make's
    chain entry lands first; whatever it raises still destroys the authority, and no leaf is signed. `ended`, when
    given, is called with the authority in a finally once `made` has run, so the make's end entry lands even when
    signing the leaf raises, never a make entry with no end entry; if `ended` itself raises, the
    signed leaf's key is cleared first, since no proxy will use it."""
    authority = Authority.make(engagement, call, name, not_after)
    leaf: Leaf | None = None
    marked = False
    try:
        if made is not None:
            made(authority)
        marked = True
        leaf = authority.leaf(name, authority.not_after)
    finally:
        authority.destroy()
        # The end entry is written after the authority is destroyed, so it records a spent, zeroed authority, and in the
        # finally once `made` ran, so it lands even when signing the leaf raised. If it cannot be
        # written, the signed leaf's key is cleared, since no proxy will use it.
        if marked and ended is not None:
            try:
                ended(authority)
            except Exception:
                if leaf is not None:
                    leaf.zero()
                raise
    return Issued(authority, leaf)


# --- the proxy: its spec, its docker command line, its start and what it said ----------------------------------------


def _whole(value: object, low: int, high: int) -> bool:
    return type(value) is int and low <= value <= high


def _proxy_address(text: object) -> bool:
    """An address as sandbox/egress/serve.py takes --address: written as Python writes it, and no loopback, unspecified,
    multicast or IPv4-mapped one."""
    if not isinstance(text, str):
        return False
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return False
    mapped = isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None
    return str(ip) == text and not (mapped or ip.is_loopback or ip.is_unspecified or ip.is_multicast)


@dataclass(frozen=True)
class Spec:
    """What one call's proxy serves and dials, as the gate approved it: the one name its leaf is for (`host`), the one
    address and port it forwards to, its caps, and the epoch second (`until`) past which it refuses every request.

    Held at its make to the rules sandbox/egress/serve.py holds its arguments to, so a spec the proxy would refuse never starts.
    """

    host: str
    address: str
    port: int
    max_exchanges: int
    max_log_bytes: int
    max_body: int
    max_reply: int
    until: int
    # The call's typed scheme: the proxy takes the one request form it names and refuses the other (target), and the
    # harness refuses an exchange event that names another.
    scheme: str
    # For a call whose tool asks an outside service about the client's name: each question it may ask, letter for letter, and
    # the seconds between two of them. With none, the tool's requests are held to the name, the address and the port alone.
    forms: tuple[str, ...] = ()
    interval: float = 0.0
    stops: tuple[int, ...] = STOPS[0]

    def __post_init__(self) -> None:
        why = self._refusal()
        if why is not None:
            raise ProxyError(f"the egress proxy's spec is refused: {why}")

    def _refusal(self) -> str | None:
        try:
            target = _target(self.host)
        except EgressError:
            return "its host is neither a host name nor an address the proxy serves"
        if not _proxy_address(self.address):
            return "its address is not one the proxy dials"
        if not isinstance(target, str) and self.host != self.address:
            return "an address target is the address the proxy dials, and nothing else"
        if not _whole(self.port, 1, 65535):
            return "its port is not a whole number from 1 to 65535"
        if not _whole(self.max_exchanges, 1, MAX_EXCHANGES):
            return f"its exchange cap is not a whole number from 1 to {MAX_EXCHANGES}"
        if not _whole(self.max_log_bytes, 1, MAX_LOG_BYTES):
            return f"its log cap is not a whole number of bytes from 1 to {MAX_LOG_BYTES}"
        if not _whole(self.max_body, 0, MAX_BODY):
            return f"its body cap is not a whole number of bytes from 0 to {MAX_BODY}"
        if not _whole(self.max_reply, 1, MAX_REPLY):
            return f"its reply cap is not a whole number of bytes from 1 to {MAX_REPLY}"
        if not _whole(self.until, 1, 999_999_999_999):
            return "its until is not a whole number of seconds since the epoch"
        if self.scheme not in SCHEMES:
            return "its scheme is neither http nor https"
        if (not isinstance(self.forms, tuple) or len(self.forms) > FORMS_MAX or not all(isinstance(f, str) and len(f) <= FORM_MAX and FORM.fullmatch(f) for f in self.forms)
                or len(set(self.forms)) != len(self.forms)):
            return f"its forms are not at most {FORMS_MAX} paths, each once, with at most one word left open"
        if self.stops not in STOPS or (not self.forms and self.stops != STOPS[0]):
            return "the statuses that end its questions are neither 403 and 429 nor 429 alone"
        if self.forms and not self.interval:
            return "it names a form and no interval"
        if isinstance(self.interval, bool) or not isinstance(self.interval, (int, float)) or not 0 <= self.interval <= INTERVAL_MAX:
            return f"its interval is not a number of seconds from 0 to {INTERVAL_MAX:g}"
        if self.interval and not self.forms:
            return "it names an interval and no form"
        if self.forms and self.max_body:
            return "a question of a given form carries no body, and its body cap is not 0"
        return None


@dataclass(frozen=True)
class Launch:
    """What a caller hands container.Docker.run to have the call's proxy started: its spec, the call's issued authority
    and leaf, the upstream trust in Privacy-Enhanced Mail (PEM) form (empty for the image's own store), and its image.

    The backend starts it after the guard and before the tool, and `start` zeroes the leaf's key once the proxy has it;
    a backend that refuses the launch or starts no proxy zeroes it itself.
    """

    spec: Spec
    issued: Issued
    trust: bytes
    image: str


@dataclass(frozen=True)
class Report:
    """What a call's proxy said it did: the exchanges it sent upstream, its refusals by code, and how it ended.

    `complete` is True only when it said done and nothing else went wrong; `unstopped` when it was killed and the
    daemon did not confirm the kill; `garbled` when it said something the proxy never writes; `error` the proxy's
    fixed code when it ended with one. `request_bytes` and `response_bytes` count the Q and A bytes it framed, and
    `log` holds those frames as they came, for the call's sealed exchange log: empty for a garbled report, whose
    frames are not believed. The log is left out of the repr.

    `hashes` holds one outcome per upstream connection in order: for a framed exchange, the SHA-256 of its request
    bytes and of its reply bytes (the reply None when none was framed); for a connection refused before it framed an
    exchange, `(None, None)`, so a send pairs with its own outcome and no refusal shifts a later send onto another's
    reply. `statuses` counts the exchanges that ended, by status class (`2xx`).
    Both are empty for a garbled report, as its log is.

    `markers_sent` and `markers_refused` are the counts of the AI lab's canary markers its done event gave: in the
    requests it sent upstream, and in the bytes of the connections it refused. Both are None unless the report is
    complete.
    """

    exchanges: int
    refused: dict[str, int]
    complete: bool
    unstopped: bool
    garbled: bool = False
    error: str | None = None
    request_bytes: int = 0
    response_bytes: int = 0
    log: bytes = field(default=b"", repr=False)
    hashes: tuple[tuple[str | None, str | None], ...] = ()
    # Each connection's framed reply bytes in send order (parse_reply reads them for the verdict), None
    # where none was framed or the connection was refused; parallel to `hashes`. Empty for a garbled report, left out of
    # the repr as the log is.
    replies: tuple[bytes | None, ...] = field(default=(), repr=False)
    statuses: dict[str, int] = field(default_factory=dict)
    markers_sent: int | None = None
    markers_refused: int | None = None


def question_patterns(spec: Spec) -> list[re.Pattern[bytes]]:
    """The whole request the proxy writes for each form of `spec` (serve.py question_head), its open word left open."""
    if not spec.forms:
        return []
    host = spec.host if spec.port == (443 if spec.scheme == "https" else 80) else f"{spec.host}:{spec.port}"
    out = []
    for form in spec.forms:
        method, form = ("HEAD", form[5:]) if form.startswith("HEAD ") else ("GET", form)
        words = [w for w in OPEN_WORDS if w in form]
        before, _, after = form.partition(words[0]) if words else (form, "", "")
        asked = re.escape(before.encode("ascii")) + (OPEN_WORDS[words[0]] if words else b"") + re.escape(after.encode("ascii"))
        rest = f" HTTP/1.1\r\nHost: {host}\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
        out.append(re.compile(method.encode("ascii") + b" " + asked + re.escape(rest.encode("ascii"))))
    return out


def proxy_args(spec: Spec) -> list[str]:
    """The words after the image: each of sandbox/egress/serve.py's options once, in its order, each value its own word."""
    return [
        "--listen-port", str(PORT),
        "--host", spec.host,
        "--address", spec.address,
        "--port", str(spec.port),
        "--scheme", spec.scheme,
        "--max-exchanges", str(spec.max_exchanges),
        "--max-log-bytes", str(spec.max_log_bytes),
        "--max-body", str(spec.max_body),
        "--max-reply", str(spec.max_reply),
        "--until", str(spec.until),
        *(["--forms", json.dumps(list(spec.forms), separators=(",", ":")), "--interval", str(spec.interval), "--stops", ",".join(map(str, spec.stops))] if spec.forms else []),
    ]


def argv(
    spec: Spec,
    *,
    daemon: daemons.Daemon,
    name: str,
    image: str,
    guard_name: str,
    run_id: str,
    engagement: str,
    lane: str,
    call_id: str | None,
    attempt: int | None,
    deadline: datetime | None,
) -> list[str]:
    """The docker command line of the proxy of the call whose tool container is `name`, in the network of `guard_name`.

    The broker's flags (broker.argv) with the proxy's own user and memory: every hardening flag the tool gets but a
    seccomp file the tool's profile names (the proxy runs under Docker's default profile), small limits, no core dump
    and no swap beyond its memory, `-i` and no `-d`. The labels are the tool's with
    `knight.role=egress`, so a halt or a sweep by engagement or by call finds it beside the tool and the guard.
    """
    return daemon.argv(
        "run", "-i", "--rm", "--log-driver", "none", "--name", f"{name}-egress",
        "--label", f"knight.run={run_id}",
        "--label", f"knight.engagement={engagement}",
        "--label", "knight.role=egress",
        "--label", f"knight.lane={lane}",
        *guard.call_labels(call_id, attempt, deadline),
        "--network", f"container:{guard_name}",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges:true",
        "--read-only",
        "--tmpfs", TMP,
        "--user", UID,
        "--memory", MEMORY,
        "--memory-swap", MEMORY,
        "--pids-limit", PIDS,
        "--cpus", "1",
        "--ulimit", "core=0",
        image,
        *proxy_args(spec),
    )


def _kill(daemon: daemons.Daemon, name: str) -> str | None:
    """Kill the proxy container `name`: None once the daemon confirms it does not run, else why Knight cannot say so.

    As broker._kill: bounded, its reply never read, and a kill that fails is checked with one docker ps for the name,
    since a proxy that ended on its own is gone and its kill fails for that alone.
    """
    try:
        code = subprocess.run(daemon.argv("kill", name), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              timeout=KILL_SECONDS, check=False, env=daemon.env()).returncode
        why = None if code == 0 else f"docker kill exited with {code}"
    except subprocess.TimeoutExpired:
        why = f"docker kill did not finish in {KILL_SECONDS} seconds"
    except (OSError, daemons.DaemonError) as exc:
        why = f"docker kill could not run: {exc}"
    if why is None:
        return None
    try:
        listed = daemons.running(daemon, "--filter", f"name=^/?{name}$")
    except daemons.DaemonError as exc:
        return f"{why}, and {exc}"
    return f"{why}, and docker ps still lists it" if listed or listed.more else None


_NOT_KILLED = object()


def _event(body: bytes) -> dict[str, Any] | None:
    """One E frame's event, when it is a JSON object written as the proxy writes one, compact and in ASCII."""
    try:
        said = json.loads(body.decode("ascii"))
    except ValueError:
        return None
    if not isinstance(said, dict) or json.dumps(said, separators=(",", ":")).encode("ascii") != body:
        return None
    return said


class Handle:
    """One running proxy: its docker command line, the thread that reads its frames, and what they said."""

    def __init__(self, proc: subprocess.Popen[bytes], name: str, daemon: daemons.Daemon, spec: Spec) -> None:
        self._proc = proc
        self.name = name
        self.host = spec.host
        self._daemon = daemon
        self._spec = spec
        # The most refusals a proxy can say: its cap and the one past it that ends it, or its cap and its drain.
        self._refusal_cap = REFUSAL_CAP + BACKLOG + 1
        self._lock = threading.Lock()
        self._settled = threading.Event()
        # Set by _finish once its joins are done: each reader then stops within one slice and closes its own pipe.
        # No other thread closes a pipe a reader may still read.
        self._stop = threading.Event()
        self._ready = self._done = self._garbled = self._eof = False
        self._error: str | None = None
        self._exchanges = 0
        self._open = False  # an exchange said and not yet ended
        self._q = self._a = 0  # request and reply bytes of the open exchange
        # For a call with forms: what each request must be, and the open exchange's request as its frames said it.
        self._questions = question_patterns(spec)
        self._asked = bytearray()
        self._request_bytes = self._response_bytes = 0
        self._refused: Counter[str] = Counter()
        self._log = bytearray()
        # Each exchange's request hash and reply hash as its frames arrive, and the status classes of those that ended.
        self._hashes: list[tuple[Any, Any | None]] = []
        self._replies: list[bytearray | None] = []  # each connection's framed reply bytes, parallel to _hashes
        self._statuses: Counter[str] = Counter()
        self._markers: tuple[int, int] | None = None  # the done event's markers sent and refused
        self._killed: object = _NOT_KILLED
        self._report: Report | None = None
        self._out = threading.Thread(target=self._read_out, name="knight-egress-out", daemon=True)
        self._err = threading.Thread(target=self._drop_err, name="knight-egress-err", daemon=True)

    def __repr__(self) -> str:
        return f"Handle({self.name}, for {self.host})"

    def _begin(self) -> None:
        try:
            self._out.start()
            self._err.start()
        except RuntimeError as exc:
            # The host gave no thread: a reader that started is told to stop and closes its own
            # pipe, and the process and its container are killed before the error goes up.
            self._stop.set()
            # A pipe whose reader never started is read by no thread, so it is closed here.
            for reader, pipe in ((self._out, self._proc.stdout), (self._err, self._proc.stderr)):
                if reader.ident is None and pipe is not None:
                    pipe.close()
            self._proc.kill()
            # The kill's answer is kept, so a container the daemon did not confirm gone keeps the call's start open, as on
            # every other way start fails.
            left = self._kill_once()
            raise ProxyError(f"the egress proxy for {self.host} could not start a reader thread ({exc}), so it was killed{_still(left, self.name)}", left=left) from exc

    @property
    def ready(self) -> bool:
        """Whether the proxy said it was ready. Whatever it says after that is the call's and its report's."""
        with self._lock:
            return self._ready

    def _read_out(self) -> None:
        assert self._proc.stdout is not None
        pipe = daemons.OwnedPipe(self._proc.stdout, self._stop)
        partial = bytearray()
        try:
            while chunk := pipe.read(READ_CHUNK):
                if self._garbled:
                    continue  # read to the end and dropped, so the docker command line never blocks on its output
                partial += chunk
                while not self._garbled and len(partial) >= 4:
                    length = int.from_bytes(partial[:4], "big")
                    if not 1 <= length <= 1 + CHUNK:
                        self._garble()
                        break
                    if len(partial) < 4 + length:
                        break
                    frame = bytes(partial[: 4 + length])
                    del partial[: 4 + length]
                    self._take(frame)
                if self._garbled:
                    partial.clear()
        except OSError:
            pass
        finally:
            pipe.close()
            if partial and not self._garbled:
                self._garble()  # a frame cut short by the end of the output is no frame the proxy writes
            with self._lock:
                self._eof = True
            self._settled.set()

    def _take(self, frame: bytes) -> None:
        """Count one frame, or mark the report garbled when it is no frame the proxy writes at this point."""
        with self._lock:
            ok = self._count(frame[4:5], frame[5:], frame)
        if not ok:
            self._garble()
        elif self._ready or self._error is not None:
            self._settled.set()

    def _data(self, kind: bytes, body: bytes, frame: bytes) -> bool:
        """A Q or A frame: inside an exchange, the request before its reply, and under the log's cap."""
        if not self._open or not body:
            return False
        if kind == b"Q":
            if self._a:
                return False
            self._q += len(body)
            self._request_bytes += len(body)
            if self._questions:
                self._asked += body
        else:
            if not self._q or not self._as_listed():
                return False
            self._a += len(body)
            self._response_bytes += len(body)
        if self._request_bytes + self._response_bytes > self._spec.max_log_bytes:
            return False
        self._log += frame
        request, reply = self._hashes[-1]
        if kind == b"Q":
            request.update(body)
        else:
            if reply is None:
                reply = hashlib.sha256()
                self._hashes[-1] = (request, reply)
                self._replies[-1] = bytearray()
            reply.update(body)
            # The reply bytes are kept for the verdict's parse, bounded by the same max_reply as the hash and the
            # log above, so a reply past the cap is already refused reply_cap and never reaches here.
            self._replies[-1] += body  # type: ignore[operator]
        return True

    def _as_listed(self) -> bool:
        """Whether the open exchange's request is one of the call's questions, letter for letter; true for a call with no forms."""
        return not self._questions or any(q.fullmatch(self._asked) for q in self._questions)

    def _count(self, kind: bytes, body: bytes, frame: bytes) -> bool:
        if self._done or self._error is not None:
            return False
        if kind in (b"Q", b"A"):
            return self._data(kind, body, frame)
        if kind != b"E" or len(body) > EVENT_MAX:
            return False
        said = _event(body)
        if said is None:
            return False
        keys = list(said)
        if keys == ["error"] and said["error"] in ERROR_CODES:
            self._error = said["error"]
            return True
        if not self._ready:
            if keys == ["ready"] and said["ready"] is True:
                self._ready = True
                return True
            return False
        if keys == ["exchange", "scheme"]:
            n = self._exchanges + 1
            # An exchange of the scheme the call did not name is the proxy's word against its own launch: refused.
            if self._open or not _whole(said["exchange"], n, min(n, self._spec.max_exchanges)) or said["scheme"] != self._spec.scheme:
                return False
            self._exchanges, self._open, self._q, self._a = n, True, 0, 0
            self._asked.clear()
            self._hashes.append((hashlib.sha256(), None))
            self._replies.append(None)
            return True
        if keys == ["exchanged", "request_bytes", "response_bytes", "status"]:
            if not (self._open and self._a and _whole(said["exchanged"], self._exchanges, self._exchanges)
                    and _whole(said["request_bytes"], self._q, self._q) and _whole(said["response_bytes"], self._a, self._a)
                    and _whole(said["status"], 100, 999)):
                return False
            self._open = False
            self._statuses[f"{said['status'] // 100}xx"] += 1
            return True
        if keys == ["refused"]:
            code = said["refused"]
            if code not in REFUSAL_CODES or sum(self._refused.values()) >= self._refusal_cap:
                return False
            if self._open:
                if self._a or code not in EXCHANGE_REFUSALS or self._q and not self._as_listed():
                    return False
                self._open = False
            else:
                # A connection refused before it framed an exchange holds its send's place in the ordered outcomes, so
                # the harness pairs each send with its own outcome and never shifts a later send onto another's reply.
                # An in-exchange refusal (above) keeps the slot the exchange event already appended.
                self._hashes.append((None, None))
                self._replies.append(None)
            self._refused[code] += 1
            return True
        if keys == ["done", "markers_refused", "markers_sent"] and said["done"] is True and not self._open:
            # No more markers than the framed requests' bytes hold, nor than the refused connections could be read.
            sent, refused = said["markers_sent"], said["markers_refused"]
            if not (_whole(sent, 0, self._request_bytes // MARKER_LENGTH)
                    and _whole(refused, 0, sum(self._refused.values()) * (TAKEN_MAX // MARKER_LENGTH))):
                return False
            self._done = True
            self._markers = (sent, refused)
            return True
        return False

    def _garble(self) -> None:
        """The proxy said something it never writes: kill it by name and mark its report."""
        with self._lock:
            self._garbled = True
        self._settled.set()
        self._kill_once()
        self._proc.kill()

    def _drop_err(self) -> None:
        """Read standard error to its end and keep none of it: it is the docker command line's or the container's."""
        assert self._proc.stderr is not None
        pipe = daemons.OwnedPipe(self._proc.stderr, self._stop)
        try:
            while pipe.read(READ_CHUNK):
                pass
        except OSError:
            pass
        finally:
            pipe.close()

    def _kill_once(self) -> str | None:
        """Kill the proxy by name once, and give the same answer to every later ask."""
        with self._lock:
            if self._killed is not _NOT_KILLED:
                return self._killed  # type: ignore[return-value]
        left = _kill(self._daemon, self.name)
        with self._lock:
            if self._killed is _NOT_KILLED:
                self._killed = left
            return self._killed  # type: ignore[return-value]

    def _finish(self, seconds: float) -> str | None:
        """Close standard input, give the proxy `seconds` to end on its own, kill it by name when it does not, and end
        the docker command line and both reader threads. Returns why the proxy may still run, or None."""
        end = time.monotonic() + seconds
        stdin = self._proc.stdin
        try:
            if stdin is not None:
                stdin.close()
        except OSError:
            pass
        self._out.join(max(0.0, end - time.monotonic()))
        with self._lock:
            ended = (self._done or self._error is not None) and self._eof and not self._garbled
        left = None if ended and self._killed is _NOT_KILLED else self._kill_once()
        try:
            self._proc.wait(max(0.0, end - time.monotonic()))
        except subprocess.TimeoutExpired:
            self._proc.kill()
            try:
                self._proc.wait(KILL_SECONDS)
            except subprocess.TimeoutExpired:
                pass
        self._out.join(KILL_SECONDS)
        self._err.join(KILL_SECONDS)
        # A reader still on its pipe (one a process the docker command line left still holds) is told to stop and closes
        # its own pipe within one slice; one busy past that is left, holding only its own pipe.
        self._stop.set()
        self._out.join(2 * daemons.READ_SLICE_SECONDS)
        self._err.join(2 * daemons.READ_SLICE_SECONDS)
        return left

    def close(self, seconds: float = CLOSE_SECONDS) -> Report:
        """End the call's proxy and return what it said it did: the same report however often it is asked."""
        if self._report is not None:
            return self._report
        left = self._finish(seconds)
        with self._lock:
            complete = self._done and not self._garbled and self._error is None
            markers = self._markers if complete and self._markers is not None else (None, None)
            self._report = Report(
                exchanges=self._exchanges,
                refused=dict(self._refused),
                complete=self._done and not self._garbled and self._error is None,
                unstopped=left is not None,
                garbled=self._garbled,
                error=self._error,
                request_bytes=self._request_bytes,
                response_bytes=self._response_bytes,
                log=b"" if self._garbled else bytes(self._log),
                hashes=() if self._garbled else tuple(
                    (None if request is None else request.hexdigest(), None if reply is None else reply.hexdigest())
                    for request, reply in self._hashes),
                replies=() if self._garbled else tuple(None if r is None else bytes(r) for r in self._replies),
                statuses={} if self._garbled else dict(self._statuses),
                markers_sent=markers[0],
                markers_refused=markers[1],
            )
            self._log.clear()
        return self._report


def _shows(key: bytearray, cmd: list[str], env: Mapping[str, str]) -> bool:
    """Whether the key's bytes appear in any word of `cmd` or any name or value of `env`."""
    return any(key in os.fsencode(word) for word in [*cmd, *env.keys(), *env.values()])


def _write_frames(stdin: IO[bytes], launch: Launch) -> None:
    """The three frames, in sandbox/egress/serve.py's order: the leaf's certificate, the leaf's key, the upstream trust."""
    for data in (bytearray(launch.issued.leaf.certificate), launch.issued.leaf.key, bytearray(launch.trust)):
        brokers.write_frame(stdin, data)


def start(
    launch: Launch,
    *,
    daemon: daemons.Daemon,
    name: str,
    guard_name: str,
    run_id: str,
    engagement: str,
    lane: str,
    call_id: str | None = None,
    attempt: int | None = None,
    deadline: datetime | None = None,
) -> Handle:
    """Start the proxy of the call whose tool container is `name` and hand it the leaf, its key and the trust.

    Returns once the proxy says it is ready. Raises ProxyError, with nothing started, when a frame is past the proxy's
    cap, the key would show in its command line or environment, or the command cannot run; and, with the proxy killed
    by name, when it ends or says something else before it is ready or does not say it within READY_SECONDS, with its
    `left` set when the daemon did not confirm that kill. The leaf's key is zeroed before this returns or raises.
    """
    spec, leaf = launch.spec, launch.issued.leaf
    shown = f"the egress proxy for {spec.host}"
    try:
        if not (1 <= len(leaf.certificate) <= CERT_MAX and 1 <= len(leaf.key) <= KEY_MAX and len(launch.trust) <= TRUST_MAX):
            raise ProxyError(f"{shown} was not started: its leaf, its key or its trust is past the proxy's frame caps")
        try:
            cmd = argv(spec, daemon=daemon, name=name, image=launch.image, guard_name=guard_name, run_id=run_id,
                       engagement=engagement, lane=lane, call_id=call_id, attempt=attempt, deadline=deadline)
            env = daemon.env()
        except daemons.DaemonError as exc:
            raise ProxyError(f"{shown} could not start: {exc}") from exc
        if _shows(leaf.key, cmd, env):
            raise ProxyError(f"{shown} was not started: its command line or environment would hold the leaf's key")
        try:
            proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, bufsize=0)
        except OSError as exc:
            raise ProxyError(f"{shown} could not start: {exc.strerror or type(exc).__name__}") from None
        handle = Handle(proc, f"{name}-egress", daemon, spec)
        handle._begin()
        try:
            assert proc.stdin is not None
            _write_frames(proc.stdin, launch)
        except OSError:
            left = handle._finish(0)
            raise ProxyError(f"{shown} closed its standard input before it took its leaf{_still(left, handle.name)}", left=left) from None
        if not handle._settled.wait(READY_SECONDS) or not handle.ready:
            with handle._lock:
                said, garbled, eof = handle._error, handle._garbled, handle._eof
            left = handle._finish(0 if said is None else CLOSE_SECONDS)
            if said is not None:
                raise ProxyError(f"{shown} ended before it was ready: {said}{_still(left, handle.name)}", left=left)
            if garbled:
                raise ProxyError(f"{shown} said something a proxy never writes before it was ready and was killed{_still(left, handle.name)}", left=left)
            if eof:
                raise ProxyError(f"{shown} ended before it was ready{_still(left, handle.name)}", left=left)
            raise ProxyError(f"{shown} did not say it was ready within {READY_SECONDS:g} seconds and was killed{_still(left, handle.name)}", left=left)
        return handle
    finally:
        leaf.zero()


def _still(left: str | None, name: str) -> str:
    return "" if left is None else f"; {left}, so its container {name} may still run"
