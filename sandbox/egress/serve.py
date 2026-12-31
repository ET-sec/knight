#!/usr/local/bin/python
"""Knight's egress proxy, run in a container of its own inside one proxied call's egress guard.

The harness starts it with `docker run -i` and writes three frames to its standard input, each a 4-byte big-endian
length and then that many bytes: the call's leaf certificate, the leaf's private key, and the upstream trust, all in
Privacy-Enhanced Mail (PEM) form. A trust of length 0 means the image's own store. Each length is checked against its
cap before any buffer is made for it, and each frame is read once into a bytearray of its own. The certificate and the
key reach the Transport Layer Security (TLS) library through two pipes, never a file, and all three buffers are zeroed
once loaded. The pipe stays open as the call's live channel: end of file on it stops the proxy, as it stops the broker.

It serves on 127.0.0.1 port 9488, in the guard's network namespace, which the tool shares, one connection at a time and
one request per connection. It serves one name (--host) and forwards to one address and port (--address, --port), and
it resolves no name. A tool reaches it in one of two forms. A tunnel request for the name and the port gets the answer
"200 Connection established", and the proxy then ends the tool's TLS under the leaf: TLS 1.3 alone, the Server Name
Indication (SNI) the call's name (none for an address), and Application-Layer Protocol Negotiation (ALPN) offering
http/1.1 alone. The one request inside must be in origin form. A plain HTTP request to the approved port comes in
absolute form, http://name[:port]/path, and is sent upstream in origin form. Upstream the proxy speaks plain HTTP for
the second form and TLS 1.2 or later for the first, offering http/1.1 alone, the certificate checked against --host and
the trust the third frame gave. It never relays raw bytes: every request is read whole, checked and written again.

A request needs exactly one Host that names the call's name and port (the bare name on the scheme's default port), no
Transfer-Encoding and no Upgrade. Its Content-Length, at most --max-body, is required for the methods that carry a body
(NEEDS_LENGTH), and nothing may follow the body it gives. Its bytes are sent as they came when it carries one
`Connection: close` and nothing of Keep-Alive or Proxy-Connection; otherwise those three headers are dropped and
`Connection: close` goes last. The reply is read whole, at most --max-reply bytes in
REPLY_SECONDS, before any of it is logged or sent on; a call that ends while it is still arriving ends the exchange
call_ended.

Every refusal is answered HTTP 421 (502 for upstream and certificate) with header `X-Knight-Egress: <code>`, and
sends nothing upstream, except upstream, reply_cap, call_ended, cut_403 and cut_429, which can end an exchange whose request was
already sent (egress.EXCHANGE_REFUSALS). The codes: call_ended (standard input closed or --until passed), malformed (bytes that are no
HTTP/1 head, or a head that does not arrive), http2 (the HTTP/2 preface or version), target (a form other than the two
above, or the form of the scheme the call's --scheme does not name: a tunnel when it is http, an absolute http target
when it is https, so a tool whose handshake failed cannot send the request again in clear), host and port (the tunnel
or absolute target names another), host_header, chunked, upgrade, length, body_cap,
second_request (bytes past the one request), sni and handshake (the tool's handshake failed; nothing can be answered),
upstream, certificate (the upstream certificate did not verify for the name), reply_cap, and, for a call with forms
alone, form, stopped, and cut_403 and cut_429: the reply began with a status --stops names and did not arrive whole, whatever
broke it off, so whoever reads the report knows that the service said stop.

A call whose tool asks an outside service about the client's name brings three options more, --forms, --interval and
--stops. Each form is the whole path and query of a question the tool may ask, letter for letter, with `HEAD ` before it
for one asked by HEAD, and with at most one word left open:
{number}, a whole number from 1 to 9999, or {seen}, 1 to 64 letters, digits, `_` and `-` that stood as a word of their
own in the last reply, so the tool cannot put one of its own there. A question goes upstream only as a GET, or the HEAD
its form names, of one of the forms with no body, and with no header but ASKED_HEADERS, each once: anything else is refused form. What goes upstream is
the proxy's own request with the question in it (question_head) and no other byte of the tool's, since any could tell the
service more than the call was signed for. No question opens a connection sooner than --interval
seconds after the last one did, and none follows a reply of a status --stops names, 429 or either of
403 and 429 (stopped), whole or not. Each asks for no
compression, since {seen} is looked for in the reply's bytes as they came; for the same reason a word that a chunk's border
cuts in two is not found, and the question is refused.

Standard output carries frames alone, each a 4-byte big-endian length, a kind byte and at most CHUNK bytes of body:
kind E holds one JSON event, Q the bytes of a request as sent upstream and A the bytes of its reply. The events:
{"ready": true} once listening, {"exchange": n, "scheme": s} before the nth request is sent, {"exchanged": n,
"request_bytes": x, "response_bytes": y, "status": z} once its reply is sent on, {"refused": "<code>"}, {"done": true,
"markers_refused": r, "markers_sent": s} at the stop, and {"error": "<code>"} when the proxy ends early: arguments,
undumpable_failed, leaf_frame, leaf_load,
trust_load, listen_failed, refusal_cap (more than 32 refusals), exchange_cap (a request past --max-exchanges),
log_bytes_cap (a request or reply that would take the Q and A bytes past --max-log-bytes) or internal. A request or
reply past a cap is never framed. No event, error or exception text holds a request line, a header or a body.

The done event's two whole numbers count the AI lab's canary markers (MARKER, the shape of src/knight/canary.py):
markers_sent in the requests framed as Q, the decrypted bytes the proxy sends upstream, and markers_refused in every
byte read from a connection whose request was not sent, kept up to TAKEN_MAX bytes of each connection. A marker is
counted and never written anywhere. The count is of the literal marker bytes only: a
marker a request percent-encodes, or splits across a chunk boundary, reaches the approved target with markers_sent 0,
so the count is a lower bound; no marker can reach another name, which the one-address rule holds regardless.
Standard library only: the image cannot import Knight.
"""

from __future__ import annotations

import argparse
import ctypes
import ipaddress
import json
import math
import os
import re
import resource
import selectors
import socket
import ssl
import struct
import sys
import threading
import time
from collections.abc import Callable
from typing import Any, BinaryIO

PORT = 9488  # the only port --listen-port accepts
LOOPBACK = "127.0.0.1"
BACKLOG = 8
HEAD_MAX = 16 * 1024  # bytes of a request line and its headers
READ_SECONDS = 10.0  # for a request, or the tool's handshake, to arrive
UPSTREAM_SECONDS = 30.0  # one socket operation upstream, or toward the tool with the reply
OPEN_SECONDS = 8.0  # the upstream dial and its TLS handshake together, kept well under the parent's CLOSE_SECONDS (10,
# src/knight/egress.py) so an unreachable or stalling target is refused upstream and the proxy says done before the
# parent kills it with no done event; a target that is slow to open past this is treated as unreachable
REPLY_SECONDS = 60.0  # for the whole reply
POLL_SECONDS = 1.0  # longest wait before the stop and the deadline are read again
LINGER_SECONDS = 1.0  # for the tool to close its side once answered
LINGER_MAX = 64 * 1024  # bytes read and dropped while lingering
UPSTREAM_CLOSE_SECONDS = 1.0  # for the upstream target to end its side once the proxy has ended its own
TCP_CLOSE = 7  # the TCP_INFO state of a connection that has ended (include/net/tcp_states.h)
ACK_POLL_SECONDS = 0.005  # between two reads of that state while the close waits for its last acknowledgement
CHUNK = 64 * 1024  # bytes of body in one frame, and of one read
# The ceilings of the per-call arguments; a profile names its own numbers at or below them.
MAX_EXCHANGES = 64
MAX_LOG_BYTES = 64 * 1024 * 1024
MAX_BODY = 1024 * 1024
MAX_REPLY = 16 * 1024 * 1024
REFUSAL_CAP = 32
CERT_MAX = 8192  # bytes of the leaf certificate frame
KEY_MAX = 4096  # bytes of the leaf key frame
TRUST_MAX = 64 * 1024  # bytes of the upstream trust frame
PR_SET_DUMPABLE = 4
NAME = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+")
# Any byte a request head may not hold: outside printable ASCII and tab, a carriage return followed by anything but a
# line feed, and a line feed with no carriage return before it.
BAD_HEAD = re.compile(rb"[^\t\r\n\x20-\x7e]|\r(?!\n)|(?<!\r)\n")
PREFACE = b"PRI * HTTP/2.0"
REQUEST_LINE = re.compile(rb"([A-Z]+) ([\x21-\x7e]+) HTTP/([0-9])\.([0-9])")
HEADER_NAME = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,256}")  # a header name (request or reply), at most 256 bytes
REPLY_HEAD_MAX = 64 * 1024  # bytes of a reply head the proxy reads, the same ceiling the harness parser holds
REPLY_HEADERS_MAX = 99  # head lines in a reply, the same ceiling the harness holds
REPLY_LINE_MAX = 8 * 1024  # bytes of any one reply line (status, header, chunk size, trailer), the harness's ceiling too
CHUNKS_PER_STOP = 4096  # chunk lines scanned before the whole-reply check reads the stop again, so a huge body does not block it
# One narrow, canonical reply grammar the proxy frames and the harness and the replay tool's http.client read the same
# way, so the proxy forwards only what all three agree on and refuses the rest upstream before framing.
REPLY_TE = re.compile(rb" ?chunked", re.IGNORECASE)  # the only Transfer-Encoding the proxy frames (298 M1)
REPLY_CL = re.compile(rb" ?[0-9]{1,18}")  # the only Content-Length shape the proxy frames
ABSOLUTE = re.compile(rb"[Hh][Tt][Tt][Pp]://([^/?#]*)(/[^#]*)")
DIGITS = re.compile(rb"[0-9]{1,10}")
STATUS_LINE = re.compile(rb"HTTP/1\.[01] ([1-5][0-9][0-9])(?: [^\r\n]*)?")  # a reply status of 100 to 599
PORT_TEXT = re.compile(r"[0-9]{1,5}")
NEEDS_LENGTH = (b"POST", b"PUT", b"PATCH")
HOP = (b"connection", b"keep-alive", b"proxy-connection")
ESTABLISHED = b"HTTP/1.1 200 Connection established\r\n\r\n"
OPTIONS = ("--listen-port", "--host", "--address", "--port", "--scheme", "--max-exchanges", "--max-log-bytes",
           "--max-body", "--max-reply", "--until")
# The three options a call with forms brings after the others, all or none.
ASK_OPTIONS = ("--forms", "--interval", "--stops")
FORMS_MAX = 8
FORM = re.compile(r"(?:HEAD )?/[!-\"$-z|~]*(?:\{(?:number|seen)\}[!-\"$-z|~]*)?")  # printable ASCII but a space, # and other braces
FORM_MAX = 1024
INTERVAL_MAX = 3600.0
OPEN_WORDS = {"{number}": rb"([1-9][0-9]{0,3})", "{seen}": rb"([A-Za-z0-9_-]{1,64})"}
# The headers a question of a call with forms may carry: the ones an HTTP library writes by itself. None of them goes on.
ASKED_HEADERS = (b"host", b"user-agent", b"accept", b"accept-language", b"accept-encoding", *HOP)
# What the library of a storage service's clients adds, for a call whose 403 is an answer alone (--stops 429): a number of its
# own for the try, how often it tried, and the hash of a body that is empty. None of them goes on either.
STORE_HEADERS = (b"amz-sdk-invocation-id", b"amz-sdk-request", b"x-amz-content-sha256")
# The statuses that may end a call's questions, as --stops spells them: a 429 always does.
STOPS = ("403,429", "429")
# The schemes a call may name: the proxy takes a tunnel for https and an absolute target for http, and no other form.
SCHEMES = ("http", "https")
# The AI lab's canary marker, the shape of src/knight/canary.py PATTERN; tests/test_egress_proxy.py ties the two.
MARKER = re.compile(re.escape(b"knight-ai-canary-") + rb"[0-9a-f]{24}")
MARKER_LENGTH = 41
# The most bytes the proxy reads from one connection, and so keeps for its marker count: a tunnel request and the head
# inside it, each at most HEAD_MAX and one read past it, a body at most MAX_BODY and one read past it, and what is
# dropped while lingering.
TAKEN_MAX = 2 * (HEAD_MAX + CHUNK) + MAX_BODY + 2 * CHUNK + LINGER_MAX

Connect = Callable[[str, int, float], socket.socket]


def _chunked_whole(body: bytes, ended: Callable[[], bool] | None = None) -> bool:
    """Whether a chunked transfer body reaches its terminating zero chunk within the canonical grammar:
    a body the upstream cut before the zero chunk is not whole, and a chunk-size or trailer line past 8 KiB, a chunk
    size over 15 hex digits, or a bare carriage return or line feed in a chunk-size or extension line is refused by the
    canonical grammar, the proxy's own, stricter bounds than http.client, which raises only past its 64 KiB _MAXLINE and
    takes the other shapes. A trailer after the zero chunk is bounded, every line including
    an unterminated last one within the cap; the final empty line is not required and the trailer values are not read. The one
    whole-reply check at the close reads `ended` every CHUNKS_PER_STOP chunks, so a body near the reply cap does not
    block the stop for the seconds a single pass takes."""
    at = 0
    seen = 0
    while True:
        if ended is not None:
            seen += 1
            if seen % CHUNKS_PER_STOP == 0 and ended():
                raise Refused("call_ended")  # the stop landed while a huge chunked body was being checked
        nl = body.find(b"\r\n", at)
        if nl < 0 or nl - at > REPLY_LINE_MAX or b"\r" in body[at:nl] or b"\n" in body[at:nl]:
            return False  # no line end, a chunk-size line past the cap, or a bare carriage return or line feed in it
        size_line = body[at:nl].split(b";", 1)[0]
        if not size_line or len(size_line) > 15 or any(c not in b"0123456789abcdefABCDEF" for c in size_line):
            return False  # no size, a size over 15 hex digits, or a non-hex size
        size = int(size_line, 16)
        at = nl + 2
        if size == 0:
            # The trailer lines after the zero chunk, each at most REPLY_LINE_MAX, walked one at a time with no copy:
            # a `.split(b"\r\n")` here materialised one bytes object and one list slot per trailer line,
            # about 19 times the trailer's bytes on the proxy's image Python (12 to 14 in the harness), enough for a
            # target's trailer of tiny lines near the 16 MiB reply cap to drive the proxy's resident memory past its
            # 128 MiB cgroup. The accept and refuse behaviour is the same, and `ended` is read on the same
            # CHUNKS_PER_STOP cadence as the chunk loop, since a trailer near the reply cap is many lines.
            while True:
                if ended is not None:
                    seen += 1
                    if seen % CHUNKS_PER_STOP == 0 and ended():
                        raise Refused("call_ended")
                nl = body.find(b"\r\n", at)
                if nl < 0:
                    return len(body) - at <= REPLY_LINE_MAX  # the last trailer line, after the final `\r\n`
                if nl - at > REPLY_LINE_MAX:
                    return False  # a trailer line past the canonical 8 KiB cap (stricter than http.client's 64 KiB)
                at = nl + 2
        if at + size + 2 > len(body) or body[at + size:at + size + 2] != b"\r\n":
            return False
        at += size + 2


def _chunked_end(body: bytes | bytearray, at: int, trailer_at: int) -> tuple[int, int, int | None]:
    """Resume scanning a canonical chunked body to learn whether the whole message (its terminating zero chunk and the
    trailer's final empty line) is already in `body`. `at` is a chunk-size line boundary; `trailer_at` is 0 until the
    zero chunk is seen, then the start of the trailer line still to come. Returns (at, trailer_at, end): `end` is the
    index just past the trailer's final empty line once the whole message is in, else None; `at` and `trailer_at` are
    how far the whole data chunks and the whole trailer lines before the first unfinished one reach, to pass back next
    time so each chunk and each trailer line is walked once and a body near the reply cap costs no more than it holds.
    A line not yet whole, or one that breaks the grammar, returns end None and leaves the close
    and `_chunked_whole` to settle it; nothing before `at` or `trailer_at` is read again."""
    if not trailer_at:
        while True:
            nl = body.find(b"\r\n", at)
            if nl < 0 or nl - at > REPLY_LINE_MAX or b"\r" in body[at:nl] or b"\n" in body[at:nl]:
                return at, 0, None  # the chunk-size line has not arrived whole yet, or breaks the grammar
            size_line = body[at:nl].split(b";", 1)[0]
            if not size_line or len(size_line) > 15 or any(c not in b"0123456789abcdefABCDEF" for c in size_line):
                return at, 0, None
            size = int(size_line, 16)
            if size == 0:
                trailer_at = nl + 2  # past the zero chunk's size line: the trailer begins here
                break
            data_end = nl + 2 + size
            if data_end + 2 > len(body) or body[data_end:data_end + 2] != b"\r\n":
                return at, 0, None  # the data chunk and its trailing carriage return and line feed have not all arrived
            at = data_end + 2  # a whole data chunk: advanced past, never read again
    while True:  # the trailer: resume at the line still to come, so no trailer line is re-read on a later recv
        nl = body.find(b"\r\n", trailer_at)
        if nl < 0:
            return at, trailer_at, None  # the next trailer line has not arrived whole; resume here, not at the zero chunk
        if nl == trailer_at:
            return at, trailer_at, nl + 2  # the empty line ends the trailer: the whole message ends just past it
        trailer_at = nl + 2


def now() -> float:
    """The clock --until is read against, in seconds since the epoch."""
    return time.time()


class Fatal(Exception):
    """Ends the proxy with one fixed code."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class Refused(Exception):
    """Refuses one request with one fixed code."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class _Parser(argparse.ArgumentParser):
    # The message may repeat an argument, so it is dropped.
    def error(self, message: str) -> Any:
        raise Fatal("arguments")


def _whole(low: int, high: int) -> Callable[[str], int]:
    def parse(text: str) -> int:
        if not re.fullmatch(r"[0-9]{1,9}", text) or not low <= int(text) <= high:
            raise ValueError(text)
        return int(text)

    return parse


def _address(text: str) -> str:
    ip = ipaddress.ip_address(text)
    mapped = isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None
    if str(ip) != text or mapped or ip.is_loopback or ip.is_unspecified or ip.is_multicast:
        raise ValueError(text)
    return text


def _is_address(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def _host(text: str) -> str:
    """A lower-case DNS name of two labels or more, or an address written as `_address` takes it."""
    if _is_address(text):
        return _address(text)
    if not NAME.fullmatch(text) or len(text) > 253 or text.rsplit(".", 1)[1].isdigit():
        raise ValueError(text)
    return text


def _until(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise ValueError(text)
    return value


def _forms(text: str) -> list[str]:
    forms = json.loads(text)
    if (not isinstance(forms, list) or not 1 <= len(forms) <= FORMS_MAX
            or not all(isinstance(f, str) and len(f) <= FORM_MAX and FORM.fullmatch(f) for f in forms) or len(set(forms)) != len(forms)):
        raise ValueError(text)
    return forms


def _interval(text: str) -> float:
    value = float(text)
    if not 0 < value <= INTERVAL_MAX:  # a value that is no number fails this too, and so does no pace at all
        raise ValueError(text)
    return value


def _question(form: str) -> tuple[bytes, re.Pattern[bytes], bool]:
    """The method of one form's questions, their pattern, and whether its open word must have stood in the last reply."""
    method, form = (b"HEAD", form[5:]) if form.startswith("HEAD ") else (b"GET", form)
    for word, pattern in OPEN_WORDS.items():
        if word in form:
            before, after = form.split(word)
            return method, re.compile(re.escape(before.encode("ascii")) + pattern + re.escape(after.encode("ascii"))), word == "{seen}"
    return method, re.compile(re.escape(form.encode("ascii"))), False


def question_head(asked: bytes, host: str, port: int, scheme: str, method: bytes = b"GET") -> bytes:
    """The whole request for one question. src/knight/egress.py holds each request frame of such a call to these bytes."""
    named = host if port == (443 if scheme == "https" else 80) else f"{host}:{port}"
    return b"%s %s HTTP/1.1\r\nHost: %s\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n" % (method, asked, named.encode("ascii"))


def arguments(argv: list[str]) -> argparse.Namespace:
    # Each option once, as its own word with its value after it: no `--name=value`, no repeat that would win.
    if len(argv) % 2 or sorted(argv[0::2]) not in (sorted(OPTIONS), sorted((*OPTIONS, *ASK_OPTIONS))):
        raise Fatal("arguments")
    ap = _Parser(prog="serve.py", add_help=False, allow_abbrev=False)
    ap.add_argument("--listen-port", required=True, type=_whole(PORT, PORT))
    ap.add_argument("--host", required=True, type=_host)
    ap.add_argument("--address", required=True, type=_address)
    ap.add_argument("--port", required=True, type=_whole(1, 65535))
    ap.add_argument("--scheme", required=True, choices=SCHEMES)
    ap.add_argument("--max-exchanges", required=True, type=_whole(1, MAX_EXCHANGES))
    ap.add_argument("--max-log-bytes", required=True, type=_whole(1, MAX_LOG_BYTES))
    ap.add_argument("--max-body", required=True, type=_whole(0, MAX_BODY))
    ap.add_argument("--max-reply", required=True, type=_whole(1, MAX_REPLY))
    ap.add_argument("--until", required=True, type=_until)
    ap.add_argument("--forms", type=_forms, default=[])
    ap.add_argument("--interval", type=_interval, default=0.0)
    ap.add_argument("--stops", choices=STOPS, default=STOPS[0])
    a = ap.parse_args(argv)
    # An address target is the address the gate approved, and nothing else.
    if _is_address(a.host) and a.host != a.address:
        raise Fatal("arguments")
    return a


def harden() -> None:
    """No core dump, and no dumpable process another process of the same user could read through /proc."""
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    libc = ctypes.CDLL(None, use_errno=True)
    prctl = getattr(libc, "prctl", None)
    if prctl is None or prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0:
        raise OSError("prctl(PR_SET_DUMPABLE) failed")


def zero(buf: bytearray) -> None:
    buf[:] = bytes(len(buf))


def _buffer(size: int) -> bytearray:
    """The one buffer a frame is read into, made once its length has passed its cap."""
    return bytearray(size)


def _fill(stdin: BinaryIO, buf: bytearray) -> None:
    view = memoryview(buf)
    try:
        got = 0
        while got < len(buf):
            n = stdin.readinto(view[got:])
            if not n:
                raise Fatal("leaf_frame")
            got += n
    finally:
        view.release()


def read_frame(stdin: BinaryIO, low: int, high: int) -> bytearray:
    head = bytearray(4)
    _fill(stdin, head)
    length = int.from_bytes(head, "big")
    if not low <= length <= high:
        raise Fatal("leaf_frame")
    buf = _buffer(length)
    try:
        _fill(stdin, buf)
    except Fatal:
        zero(buf)
        raise
    return buf


def read_frames(stdin: BinaryIO) -> list[bytearray]:
    """The leaf certificate, the leaf key and the upstream trust, in that order."""
    frames: list[bytearray] = []
    try:
        for low, high in ((1, CERT_MAX), (1, KEY_MAX), (0, TRUST_MAX)):
            frames.append(read_frame(stdin, low, high))
    except Fatal:
        for buf in frames:
            zero(buf)
        raise
    return frames


def _pipe() -> tuple[int, int]:
    return os.pipe()


def _through_pipe(data: bytearray) -> int:
    """A pipe holding `data`, its write end closed; the read end is returned. Every frame fits a pipe's buffer."""
    r, w = _pipe()
    try:
        view = memoryview(data)
        try:
            sent = 0
            while sent < len(data):
                sent += os.write(w, view[sent:])
        finally:
            view.release()
    except OSError:
        os.close(r)
        raise
    finally:
        os.close(w)
    return r


def _no_password() -> bytes:
    # A key that asks for a password is refused here, where the library would otherwise prompt on a terminal.
    raise ValueError("encrypted")


def server_context(cert: bytearray, key: bytearray) -> ssl.SSLContext:
    """The tool's side: the leaf, TLS 1.3 alone, http/1.1 alone, no renegotiation. `cert` and `key` are zeroed.

    Knight is both ends of this link (the leaf is the call's own), so its floor is TLS 1.3 (the post-quantum floor);
    the upstream side talks to a target and stays at TLS 1.2 or later."""
    fds: list[int] = []
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.options |= ssl.OP_NO_RENEGOTIATION
        context.set_alpn_protocols(["http/1.1"])
        fds.append(_through_pipe(cert))
        fds.append(_through_pipe(key))
        context.load_cert_chain(f"/dev/fd/{fds[0]}", f"/dev/fd/{fds[1]}", password=_no_password)
        return context
    except (OSError, ValueError):
        raise Fatal("leaf_load") from None
    finally:
        for fd in fds:
            os.close(fd)
        zero(cert)
        zero(key)


def upstream_context(trust: bytearray) -> ssl.SSLContext:
    """The upstream side: the trust given, or the image's store when it is empty; the name checked; TLS 1.2 or later;
    http/1.1 alone. `trust` is zeroed."""
    try:
        if trust:
            context = ssl.create_default_context(cadata=trust.decode("ascii"))
        else:
            context = ssl.create_default_context()
    except (OSError, ValueError):
        raise Fatal("trust_load") from None
    finally:
        zero(trust)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.set_alpn_protocols(["http/1.1"])
    return context


def listen() -> socket.socket:
    return socket.create_server((LOOPBACK, PORT), backlog=BACKLOG)


def dial(address: str, port: int, timeout: float) -> socket.socket:
    return socket.create_connection((address, port), timeout)


def close_upstream(raw: socket.socket, tls: ssl.SSLSocket | None, cap: int,
                   seconds: float = UPSTREAM_CLOSE_SECONDS) -> bool:
    """End an upstream socket in order, so every packet of a normal close leaves while the socket is still open and
    so still the proxy's own: the guard lets out only those. Every end of a dialled socket comes here:
    the normal end, a cap, a refusal, an error, a timeout and the stop.

    `tls` is the TLS layer over a duplicate of `raw`, or None. Its closing alert is sent and the target's awaited, and
    its duplicate closed, which leaves the socket open on `raw`. Then the write side is shut, so the proxy's end of
    stream leaves now, and `raw` is read to the end of the stream, so the acknowledgement of the target's end of
    stream leaves while the socket is open, and then held until its own end of stream is acknowledged (the
    connection's state is TCP_CLOSE), so a resend of it would leave while the socket is open too. All of that has one
    bound, `seconds` (UPSTREAM_CLOSE_SECONDS unless the caller has less left), and the read at most `cap` bytes; the
    bytes read are dropped, never handed on. Only then is `raw` closed. When the bound or the cap runs out first,
    or the shutdown or a read fails, the close is the reset form (SO_LINGER on, zero seconds), whose reset leaves at
    once, while the socket is still open; a failed closing alert alone does not change the form. Returns whether the
    close was the orderly one."""
    deadline = time.monotonic() + seconds
    whole = False
    buf = bytearray(CHUNK)
    try:
        if tls is not None:
            try:
                tls.settimeout(max(0.001, deadline - time.monotonic()))
                tls.unwrap()
            except (OSError, ValueError):
                pass
            finally:
                tls.close()
        raw.shutdown(socket.SHUT_WR)
        view = memoryview(buf)
        try:
            read = 0
            while read <= cap and (left := deadline - time.monotonic()) > 0:
                raw.settimeout(left)
                got = raw.recv_into(view, min(CHUNK, cap + 1 - read))
                if not got:
                    whole = _acknowledged(raw, deadline)
                    break
                read += got
        finally:
            view.release()
    except (OSError, ValueError):
        pass
    finally:
        zero(buf)
        if not whole:
            try:
                raw.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            except OSError:
                pass
        raw.close()
    return whole


def _acknowledged(sock: socket.socket, deadline: float) -> bool:
    """Whether the connection reaches TCP_CLOSE by `deadline`: the proxy's own end of stream acknowledged, after the
    target's was read. Read from the kernel's TCP_INFO, whose first byte is the state."""
    while sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 1)[0] != TCP_CLOSE:
        if time.monotonic() >= deadline:
            return False
        time.sleep(ACK_POLL_SECONDS)
    return True


class _Out:
    """Standard output: whole frames, each written in one call."""

    def __init__(self, stream: BinaryIO) -> None:
        self._stream = stream

    def _frame(self, kind: bytes, body: bytes) -> None:
        self._stream.write(struct.pack(">I", 1 + len(body)) + kind + body)

    def event(self, **fields: object) -> None:
        self._frame(b"E", json.dumps(fields, separators=(",", ":")).encode("ascii"))
        self._stream.flush()

    def data(self, kind: bytes, data: bytes) -> None:
        for at in range(0, len(data), CHUNK):
            self._frame(kind, data[at : at + CHUNK])
        self._stream.flush()


def _watch(stdin: BinaryIO, stop: threading.Event, wake: socket.socket) -> None:
    """Read standard input to end of file, dropping what comes after the frames, then stop the proxy."""
    buf = bytearray(4096)
    try:
        while stdin.readinto(buf):
            zero(buf)
    except (OSError, ValueError):
        pass
    finally:
        stop.set()
        try:
            wake.send(b"\0")
        except OSError:
            pass
        wake.close()


def _split(text: str) -> tuple[str, int | None]:
    """An authority's host and port: None when no port is written, and -1 when the port is out of shape."""
    if text.startswith("["):
        end = text.find("]")
        host, after = (text, "") if end < 0 else (text[: end + 1], text[end + 1 :])
    else:
        host, colon, port = text.partition(":")
        after = colon + port
    if not after:
        return host, None
    if after[0] != ":" or not PORT_TEXT.fullmatch(after[1:]):
        return host, -1
    return host, int(after[1:])


class Proxy:
    def __init__(
        self,
        a: argparse.Namespace,
        out: _Out,
        listener: socket.socket,
        connect: Connect,
        server: ssl.SSLContext,
        upstream: ssl.SSLContext,
        stop: threading.Event,
        wake: socket.socket,
    ) -> None:
        self.a = a
        self.out = out
        self.listener = listener
        self.connect = connect
        self.server = server
        self.upstream = upstream
        self.stop = stop
        self.wake = wake
        self.address_target = _is_address(a.host)
        self.authority = f"[{a.host}]" if ":" in a.host else a.host
        self.exchanges = 0
        self.logged = 0
        self.refusals = 0
        self.client: socket.socket | None = None
        self.misnamed = False
        # The bytes read from the tool on the connection being served, and whether its request was framed and sent.
        self.taken = bytearray()
        self.forwarded = False
        self.markers_sent = 0
        self.markers_refused = 0
        # A call with forms: its questions' patterns, when the last one opened its connection, the last reply while a form
        # takes a word of it, and the status by which a reply said stop.
        self.questions = [_question(f) for f in a.forms]
        self.asked_headers = {*ASKED_HEADERS, *(STORE_HEADERS if a.stops == "429" else ())}
        self.stop_reply = re.compile(b"HTTP/1\\.[01] (%s)(?![0-9])" % a.stops.replace(",", "|").encode("ascii"))
        self.dialled: float | None = None
        self.last_reply = b""
        self.told_to_stop: int | None = None
        server.sni_callback = self._sni

    def _sni(self, sock: ssl.SSLSocket, name: str | None, context: ssl.SSLContext) -> int | None:
        expected = None if self.address_target else self.a.host
        if (name.lower() if name is not None else None) != expected:
            self.misnamed = True
            return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
        return None

    def ended(self) -> bool:
        return self.stop.is_set() or now() >= self.a.until

    def serve(self) -> None:
        self.listener.setblocking(False)
        with selectors.DefaultSelector() as sel:
            sel.register(self.listener, selectors.EVENT_READ)
            sel.register(self.wake, selectors.EVENT_READ)
            while not self.ended():
                sel.select(min(POLL_SECONDS, max(0.0, self.a.until - now())))
                if self.ended():
                    break
                try:
                    conn, _ = self.listener.accept()
                except (BlockingIOError, InterruptedError):
                    continue
                self.handle(conn)
                if self.refusals > REFUSAL_CAP:
                    raise Fatal("refusal_cap")
        self.drain()

    def drain(self) -> None:
        """Answer call_ended to every connection queued on the listener, then close it."""
        for _ in range(BACKLOG):
            try:
                conn, _ = self.listener.accept()
            except OSError:
                break
            self.client = conn
            try:
                conn.setblocking(False)
                try:
                    self.keep(conn.recv(HEAD_MAX))
                except OSError:
                    pass
                self.refuse("call_ended")
            finally:
                self.finish(conn)
        self.listener.close()

    def handle(self, conn: socket.socket) -> None:
        self.client = conn
        try:
            try:
                self.take(conn)
            except Refused as exc:
                self.refuse(exc.code)
            except Fatal as exc:
                # Every cap ends the proxy before a byte of the reply goes to the tool, so the tool is told why.
                self.tell(exc.code)
                raise
        finally:
            self.finish(self.client)

    def take(self, conn: socket.socket) -> None:
        head, rest = self.read_head(conn)
        method, target, lines, headers = self.parse(head)
        sock = conn
        if method == b"CONNECT":
            self.check_tunnel(target, headers, rest)
            # The request form must be the call's scheme: a tunnel is https alone.
            if self.a.scheme != "https":
                raise Refused("target")
            sock = self.open_tunnel(conn)
            head, rest = self.read_head(sock)
            method, target, lines, headers = self.parse(head)
            if not target.startswith(b"/"):
                raise Refused("target")
            scheme, default, line = "https", 443, lines[0]
        else:
            found = ABSOLUTE.fullmatch(target)
            if found is None:
                raise Refused("target")
            self.check_authority(found.group(1), 80)
            # An absolute http target is http alone, so an https call's request whose handshake failed
            # never goes upstream in clear.
            if self.a.scheme != "http":
                raise Refused("target")
            scheme, default = "http", 80
            line = b"%s %s %s" % (method, found.group(2), lines[0].rsplit(b" ", 1)[1])
        body = self.check_request(sock, method, headers, rest, default)
        if self.questions:
            asked = line.split(b" ")[1]
            self.check_question(method, asked, headers)
            request = question_head(asked, self.a.host, self.a.port, scheme, method)
        else:
            request = self.outbound(line, lines[1:], headers, body)
        self.forward(sock, method, request, scheme)

    def check_question(self, method: bytes, asked: bytes, headers: list[tuple[bytes, bytes]]) -> None:
        """Refuse a question of no given form, and any after a reply that said stop. It has no body: Content-Length is none of
        ASKED_HEADERS, and bytes with no length were refused before (second_request)."""
        names = [name for name, _ in headers]
        if (len(set(names)) != len(names) or not set(names) <= self.asked_headers
                or not any(method == asks and self.fits(q, seen, asked) for asks, q, seen in self.questions)):
            raise Refused("form")
        if self.told_to_stop is not None:
            raise Refused("stopped")

    def fits(self, question: re.Pattern[bytes], seen: bool, asked: bytes) -> bool:
        found = question.fullmatch(asked)
        if found is None:
            return False
        return not seen or re.search(rb"(?<![A-Za-z0-9_-])" + re.escape(found.group(1)) + rb"(?![A-Za-z0-9_-])", self.last_reply) is not None

    def keep_pace(self) -> None:
        """Wait until --interval seconds have passed since the last question opened its connection. The stop and the
        deadline end the wait with call_ended."""
        while self.dialled is not None and (left := self.dialled + self.a.interval - time.monotonic()) > 0:
            if self.ended():
                raise Refused("call_ended")
            self.stop.wait(min(left, POLL_SECONDS, max(0.0, self.a.until - now())))

    def check_tunnel(self, target: bytes, headers: list[tuple[bytes, bytes]], rest: bytes) -> None:
        host, port = _split(target.decode("ascii").lower())
        if host != self.authority:
            raise Refused("host")
        if port != self.a.port:
            raise Refused("port")
        hosts = [value for name, value in headers if name == b"host"]
        if len(hosts) > 1 or (hosts and not self.names_us(hosts[0], 443)):
            raise Refused("host_header")
        if rest:
            # The tool spoke before it was answered.
            raise Refused("malformed")

    def open_tunnel(self, conn: socket.socket) -> ssl.SSLSocket:
        try:
            conn.settimeout(UPSTREAM_SECONDS)
            conn.sendall(ESTABLISHED)
        except OSError:
            raise Refused("handshake") from None
        tls = self.server.wrap_socket(conn, server_side=True, do_handshake_on_connect=False)
        self.client = tls
        self.misnamed = False
        try:
            tls.settimeout(READ_SECONDS)
            tls.do_handshake()
        except (OSError, ValueError):
            if self.misnamed:
                raise Refused("sni") from None
            raise Refused("handshake") from None
        return tls

    def check_authority(self, authority: bytes, default: int) -> None:
        host, port = _split(authority.decode("ascii").lower())
        if host != self.authority:
            raise Refused("host")
        if (default if port is None else port) != self.a.port:
            raise Refused("port")

    def names_us(self, value: bytes, default: int) -> bool:
        host, port = _split(value.decode("ascii").lower())
        return host == self.authority and (default if port is None else port) == self.a.port

    def check_request(
        self, sock: socket.socket, method: bytes, headers: list[tuple[bytes, bytes]], rest: bytes, default: int
    ) -> bytes:
        hosts = [value for name, value in headers if name == b"host"]
        if len(hosts) != 1 or not self.names_us(hosts[0], default):
            raise Refused("host_header")
        if any(name == b"transfer-encoding" for name, _ in headers):
            raise Refused("chunked")
        tokens = {t.strip().lower() for name, value in headers if name == b"connection" for t in value.split(b",")}
        if b"upgrade" in tokens or any(name == b"upgrade" for name, _ in headers):
            raise Refused("upgrade")
        lengths = [value for name, value in headers if name == b"content-length"]
        if len(lengths) > 1 or (lengths and not DIGITS.fullmatch(lengths[0])):
            raise Refused("length")
        if not lengths and method in NEEDS_LENGTH:
            raise Refused("length")
        size = int(lengths[0]) if lengths else 0
        if size > self.a.max_body:
            raise Refused("body_cap")
        return self.read_body(sock, rest, size)

    def read_body(self, sock: socket.socket, rest: bytes, size: int) -> bytes:
        body = bytearray(rest)
        deadline = time.monotonic() + READ_SECONDS
        while len(body) < size:
            chunk = self.recv(sock, deadline)
            if not chunk:
                raise Refused("malformed")
            body += chunk
        if len(body) > size:
            raise Refused("second_request")
        return bytes(body)

    def outbound(self, line: bytes, raw: list[bytes], headers: list[tuple[bytes, bytes]], body: bytes) -> bytes:
        """The request as it goes upstream: its own header lines when it already closes, else `Connection: close`
        in place of its hop-by-hop headers."""
        hop = [(name, value.lower()) for name, value in headers if name in HOP]
        if hop == [(b"connection", b"close")]:
            kept = raw
        else:
            kept = [text for text, (name, _) in zip(raw, headers, strict=True) if name not in HOP]
            kept.append(b"Connection: close")
        return b"\r\n".join([line, *kept]) + b"\r\n\r\n" + body

    def recv(self, sock: socket.socket, deadline: float) -> bytes:
        """One read of at most CHUNK bytes, reading the stop and the deadline at least every POLL_SECONDS."""
        while True:
            if self.ended():
                raise Refused("call_ended")
            left = min(deadline - time.monotonic(), self.a.until - now())
            if left <= 0:
                raise Refused("malformed")
            sock.settimeout(min(left, POLL_SECONDS))
            try:
                return self.keep(sock.recv(CHUNK))
            except TimeoutError:
                continue
            except OSError:
                raise Refused("malformed") from None

    def send_all(self, sock: socket.socket, data: bytes, deadline: float) -> None:
        """Send all of `data`, reading the stop and the deadline at least every POLL_SECONDS, as recv does, so a stop
        lands even while a slow upstream is being written to rather than after the whole send timeout."""
        at = 0
        while at < len(data):
            if self.ended():
                raise Refused("call_ended")
            left = min(deadline - time.monotonic(), self.a.until - now())
            if left <= 0:
                raise Refused("upstream")
            sock.settimeout(min(left, POLL_SECONDS))
            try:
                at += sock.send(data[at:])
            except TimeoutError:
                continue

    def keep(self, chunk: bytes) -> bytes:
        """Keep bytes read from the tool, at most TAKEN_MAX of one connection, for the marker count."""
        self.taken += chunk[: max(0, TAKEN_MAX - len(self.taken))]
        return chunk

    def read_head(self, sock: socket.socket) -> tuple[bytes, bytes]:
        buf = bytearray()
        deadline = time.monotonic() + READ_SECONDS
        while True:
            if buf.startswith(PREFACE):
                raise Refused("http2")
            end = buf.find(b"\r\n\r\n")
            if end < 0:
                # No blank line yet, so a trailing carriage return may be the first byte of a line break still arriving: it is
                # not checked until the next read brings its line feed, or BAD_HEAD's \r(?!\n) would refuse an honest
                # head split across two reads there. Everything before it is checked as it arrives.
                region = buf[:-1] if buf.endswith(b"\r") else buf
            else:
                region = buf[:end]
            if len(region) > HEAD_MAX or BAD_HEAD.search(region):
                raise Refused("malformed")
            if end >= 0:
                return bytes(buf[:end]), bytes(buf[end + 4 :])
            chunk = self.recv(sock, deadline)
            if not chunk:
                raise Refused("malformed")
            buf += chunk

    def parse(self, head: bytes) -> tuple[bytes, bytes, list[bytes], list[tuple[bytes, bytes]]]:
        lines = head.split(b"\r\n")
        line = REQUEST_LINE.fullmatch(lines[0])
        if line is None:
            raise Refused("malformed")
        if line.group(3) == b"2":
            raise Refused("http2")
        if line.group(3) != b"1" or line.group(4) not in (b"0", b"1"):
            raise Refused("malformed")
        headers = []
        for raw in lines[1:]:
            # The value is split off the first colon and stripped in code, never by a backtracking pattern: the old
            # `(.*?)[ \t]*` was quadratic on a long whitespace run, as the reply parser's once was.
            name, sep, value = raw.partition(b":")
            if not sep or HEADER_NAME.fullmatch(name) is None:
                raise Refused("malformed")
            headers.append((name.lower(), value.strip(b" \t")))
        return line.group(1), line.group(2), lines, headers

    def forward(self, sock: socket.socket, method: bytes, request: bytes, scheme: str) -> None:
        if self.ended():
            raise Refused("call_ended")
        if self.exchanges >= self.a.max_exchanges:
            raise Fatal("exchange_cap")
        if self.logged + len(request) > self.a.max_log_bytes:
            raise Fatal("log_bytes_cap")
        if self.questions:
            self.keep_pace()
            self.dialled = time.monotonic()
            self.last_reply = b""  # a word of an older reply is no word of a last one that broke off
        # The dial and, for https, the TLS handshake share one deadline, OPEN_SECONDS from here, kept well under the
        # parent's CLOSE_SECONDS (10): the handshake gets only the time the dial left, so a target that answers the SYN
        # late and then stalls the handshake is still refused upstream within the parent's kill window, never leaving
        # the proxy blocked until it is killed with no done event. create_connection's own timeout
        # sets the socket's, so without this the handshake would get a fresh OPEN_SECONDS and the two could total 2x.
        open_deadline = time.monotonic() + OPEN_SECONDS
        try:
            raw = self.connect(self.a.address, self.a.port, OPEN_SECONDS)
        except OSError:
            raise Refused("upstream") from None
        tls: ssl.SSLSocket | None = None
        opened = False
        try:
            up = raw
            if scheme == "https":
                raw.settimeout(max(0.01, open_deadline - time.monotonic()))
                # TLS runs over a duplicate of the socket, so a failed handshake, which closes its own socket, closes
                # only the duplicate: the socket stays open on `raw` until close_upstream ends it.
                try:
                    tls = self.upstream.wrap_socket(raw.dup(), server_hostname=self.a.host)
                except ssl.SSLCertVerificationError:
                    raise Refused("certificate") from None
                except (OSError, ValueError):
                    raise Refused("upstream") from None
                up = tls
            opened = True
            if self.ended():
                raise Refused("call_ended")
            self.exchanges += 1
            self.out.event(exchange=self.exchanges, scheme=scheme)
            self.out.data(b"Q", request)
            self.logged += len(request)
            self.forwarded = True
            self.markers_sent += len(MARKER.findall(request))
            try:
                self.send_all(up, request, time.monotonic() + UPSTREAM_SECONDS)
                reply, status = self.read_reply(up, method)
            except OSError:
                self.say_stop()
                raise Refused("upstream") from None
            except Refused:
                self.say_stop()
                raise
        finally:
            # A close after a failed open takes its bound from what OPEN_SECONDS left, so an open that stalled to its
            # end resets at once and the open and its close together stay within OPEN_SECONDS.
            left = UPSTREAM_CLOSE_SECONDS if opened else max(0.0, open_deadline - time.monotonic())
            close_upstream(raw, tls, min(LINGER_MAX, self.a.max_reply), min(UPSTREAM_CLOSE_SECONDS, left))
        if self.logged + len(reply) > self.a.max_log_bytes:
            raise Fatal("log_bytes_cap")
        self.out.data(b"A", reply)
        self.logged += len(reply)
        if self.questions:
            self.last_reply = reply if any(seen for _, _, seen in self.questions) else b""
        try:
            sock.settimeout(UPSTREAM_SECONDS)
            sock.sendall(reply)
        except OSError:
            pass
        self.out.event(exchanged=self.exchanges, request_bytes=len(request), response_bytes=len(reply), status=status)

    def say_stop(self) -> None:
        """Refuses an answer to a question that broke off by the status it began with, when that status says stop."""
        if self.questions and self.told_to_stop == 403:
            raise Refused("cut_403") from None
        if self.questions and self.told_to_stop == 429:
            raise Refused("cut_429") from None

    def read_reply(self, up: socket.socket, method: bytes) -> tuple[bytes, int]:
        """The whole reply: to the end its Content-Length gives, to its terminating zero chunk and trailer end when it
        is chunked, else to the upstream's close, at most --max-reply, reading the stop and --until at
        least every POLL_SECONDS."""
        buf = bytearray()
        status: int | None = None
        end: int | None = None
        chunked = False
        body_at = 0
        chunk_at = 0    # how far _chunked_end has parsed whole data chunks, so each is walked once
        trailer_at = 0  # once the zero chunk is in, how far its trailer is walked, so no trailer line is re-read
        deadline = time.monotonic() + REPLY_SECONDS
        while end is None or len(buf) < end:
            if self.ended():
                raise Refused("call_ended")
            left = deadline - time.monotonic()
            if left <= 0:
                raise Refused("upstream")
            up.settimeout(min(left, POLL_SECONDS))
            try:
                chunk = up.recv(min(CHUNK, self.a.max_reply + 1 - len(buf)))
            except TimeoutError:
                continue
            if not chunk:
                if status is None or end is not None:
                    raise Refused("upstream")
                break
            buf += chunk
            if status is None and (said := self.stop_reply.match(buf)):
                self.told_to_stop = int(said[1])
            if len(buf) > self.a.max_reply:
                raise Refused("reply_cap")
            while status is None and (at := buf.find(b"\r\n\r\n")) >= 0:
                shaped, shaped_end, shaped_chunked = self.reply_shape(bytes(buf[:at]), method, at + 4)
                if 100 <= shaped < 200 and shaped != 101:
                    # An interim 1xx reply (not a 101 upgrade) carries no body and is not the reply: drop its head and
                    # read on for the real reply, so its status is never framed as the reply's.
                    del buf[:at + 4]
                    if said := self.stop_reply.match(buf):
                        self.told_to_stop = int(said[1])
                    continue
                status, end, chunked, body_at = shaped, shaped_end, shaped_chunked, at + 4
                if end is not None and end > self.a.max_reply:
                    raise Refused("reply_cap")
            if chunked and end is None:
                # A whole chunked reply ends at its zero chunk and the trailer's final empty line: stop reading once
                # those are in, so a target that keeps the connection open is still framed at once and not read to the
                # reply clock. Until then keep reading; the close and _chunked_whole settle a body cut
                # short or out of grammar, as before.
                chunk_at, trailer_at, hit = _chunked_end(buf, chunk_at or body_at, trailer_at)
                if hit is not None:
                    end = hit
        if status is None:
            raise Refused("upstream")
        if end is not None:
            del buf[end:]  # trim any bytes past the framed reply before the whole-reply check reads the body
        if chunked and not _chunked_whole(bytes(buf[body_at:]), self.ended):
            # A chunked reply the upstream cut before its terminating zero chunk is not whole: refuse it upstream, as a
            # reply short of its Content-Length is, instead of framing the partial body as the reply.
            raise Refused("upstream")
        return bytes(buf), status

    def reply_shape(self, head: bytes, method: bytes, size: int) -> tuple[int, int | None, bool]:
        """The reply's status, where it ends when its head says (None reads to the upstream's close), and whether its
        body is chunked. The proxy frames only the one narrow, canonical grammar the harness and the replay tool's
        http.client read the same way, and refuses everything else here as upstream before framing: a head
        past the cap or more head lines than http.client takes; a status line, header line, or (in read_reply) chunk or
        trailer line past 8 KiB; a bare carriage return or line feed, or a folded continuation line; a name that is not
        a token of at most 256 bytes, or a line with no colon; a Transfer-Encoding that is not exactly `chunked` with at
        most one space after the colon and nothing trailing; a Content-Length that is not one to eighteen digits the
        same way; more than one of either, or both. A bodiless reply (a HEAD reply, or a 204, 304 or 101 on any method)
        takes every one of those head checks before it is framed head only, and a 204, 304 or 101 carrying any
        Transfer-Encoding is refused, since http.client reads it as a chunked body. A chunked reply
        cut before its zero chunk is refused by read_reply."""
        if len(head) > REPLY_HEAD_MAX:
            raise Refused("upstream")  # a reply head past the cap is refused, so the proxy reads no more than the harness
        lines = head.split(b"\r\n")
        line = STATUS_LINE.fullmatch(lines[0])
        if len(lines[0]) > REPLY_LINE_MAX or line is None:
            raise Refused("upstream")  # the status line past the canonical cap, or not a status of 100 to 599
        status = int(line.group(1))
        encodings = lengths = count = 0  # Transfer-Encoding and Content-Length headers seen, and head lines read
        length = 0
        for raw in lines[1:]:
            if b"\r" in raw or b"\n" in raw or len(raw) > REPLY_LINE_MAX:
                raise Refused("upstream")  # a bare carriage return or line feed, or a line past the canonical 8 KiB
            count += 1
            if count > REPLY_HEADERS_MAX:
                raise Refused("upstream")  # More head lines than http.client takes
            name, sep, value = raw.partition(b":")
            if not sep or HEADER_NAME.fullmatch(name) is None:
                raise Refused("upstream")  # no colon, a fold or whitespace before it, or a name that is not a token
            low = name.lower()
            if low == b"transfer-encoding":
                if REPLY_TE.fullmatch(value) is None:
                    raise Refused("upstream")  # at most one space after the colon, then `chunked`, nothing else
                encodings += 1
            elif low == b"content-length":
                if REPLY_CL.fullmatch(value) is None:
                    raise Refused("upstream")  # at most one space after the colon, then one to eighteen digits, nothing else
                lengths += 1
                length = int(value)
        if encodings > 1 or lengths > 1 or (encodings and lengths):
            raise Refused("upstream")  # at most one Transfer-Encoding and at most one Content-Length, never both
        if status in (204, 304, 101) and encodings:
            raise Refused("upstream")  # A bodiless 204, 304 or 101 carrying Transfer-Encoding, on any method, http.client fails on
        if method == b"HEAD" or status in (204, 304, 101):
            return status, size, False  # Head only, but only after its head passed the grammar like any other reply
        if encodings:
            return status, None, True
        if lengths:
            return status, size + length, False
        return status, None, False

    def refuse(self, code: str) -> None:
        self.refusals += 1
        self.out.event(refused=code)
        # A failed handshake leaves nothing to answer over.
        if code not in ("sni", "handshake"):
            self.tell(code)

    def tell(self, code: str) -> None:
        status = b"502 Bad Gateway" if code in ("upstream", "certificate", "cut_403", "cut_429") else b"421 Misdirected Request"
        reply = (
            b"HTTP/1.1 %s\r\nX-Knight-Egress: %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            % (status, code.encode("ascii"))
        )
        if self.client is None:
            return
        try:
            self.client.settimeout(LINGER_SECONDS)
            self.client.sendall(reply)
        except OSError:
            pass

    def finish(self, conn: socket.socket | None) -> None:
        """End the tool's TLS when there is one, close our side, read and drop what the tool still sends for a
        moment so it gets the answer, then close. The markers in every byte read from a connection whose request was
        not sent upstream count as refused ones."""
        if conn is not None:
            try:
                if isinstance(conn, ssl.SSLSocket):
                    conn.settimeout(LINGER_SECONDS)
                    try:
                        conn.unwrap()
                    except (OSError, ValueError):
                        pass
                conn.settimeout(LINGER_SECONDS)
                conn.shutdown(socket.SHUT_WR)
                deadline = time.monotonic() + LINGER_SECONDS
                dropped = 0
                while dropped < LINGER_MAX and (left := deadline - time.monotonic()) > 0:
                    conn.settimeout(left)
                    chunk = self.keep(conn.recv(CHUNK))
                    if not chunk:
                        break
                    dropped += len(chunk)
            except (OSError, ValueError):
                pass
            finally:
                conn.close()
                self.client = None
        if not self.forwarded:
            self.markers_refused += len(MARKER.findall(self.taken))
        self.taken.clear()
        self.forwarded = False


def main(
    argv: list[str],
    stdin: BinaryIO,
    stdout: BinaryIO,
    connect: Connect | None = None,
    listener: socket.socket | None = None,
) -> int:
    """Run the proxy. `connect` and `listener` are seams for tests alone: the command line names neither."""
    out = _Out(stdout)
    frames: list[bytearray] = []
    sock = listener
    wake_r: socket.socket | None = None
    try:
        a = arguments(argv)
        try:
            harden()
        except OSError:
            raise Fatal("undumpable_failed") from None
        frames = read_frames(stdin)
        cert, key, trust = frames
        server = server_context(cert, key)
        upstream = upstream_context(trust)
        if sock is None:
            try:
                sock = listen()
            except OSError:
                raise Fatal("listen_failed") from None
        stop = threading.Event()
        wake_r, wake_w = socket.socketpair()
        threading.Thread(target=_watch, args=(stdin, stop, wake_w), name="knight-egress-stdin", daemon=True).start()
        out.event(ready=True)
        proxy = Proxy(a, out, sock, connect or dial, server, upstream, stop, wake_r)
        proxy.serve()
        out.event(done=True, markers_refused=proxy.markers_refused, markers_sent=proxy.markers_sent)
        return 0
    except Fatal as exc:
        out.event(error=exc.code)
        return 1
    except Exception:
        out.event(error="internal")
        return 70
    finally:
        for buf in frames:
            zero(buf)
        if sock is not None:
            sock.close()
        if wake_r is not None:
            wake_r.close()


def excepthook(kind: type[BaseException], value: BaseException, tb: object) -> None:
    """Write the fixed code alone: an exception's text could hold anything."""
    try:
        body = b'{"error":"internal"}'
        sys.stdout.buffer.write(struct.pack(">I", 1 + len(body)) + b"E" + body)
        sys.stdout.buffer.flush()
    except (OSError, ValueError, AttributeError):
        pass


def threading_excepthook(args: threading.ExceptHookArgs) -> None:
    excepthook(args.exc_type, args.exc_value, args.exc_traceback)  # type: ignore[arg-type]


def run() -> int:
    sys.excepthook = excepthook
    threading.excepthook = threading_excepthook
    # Unbuffered, so each frame goes from the pipe straight into its bytearray; held for the life of the process.
    stdin = open(0, "rb", buffering=0, closefd=False)
    return main(sys.argv[1:], stdin, sys.stdout.buffer)


if __name__ == "__main__":
    sys.exit(run())
