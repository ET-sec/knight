#!/usr/local/bin/python
"""Knight's credential broker, run in a container of its own inside one call's egress guard.

The harness starts it with `docker run -i` and writes one frame to its standard input: a 4-byte big-endian length,
then the source's application programming interface (API) key. The broker reads that frame once into a bytearray
and keeps the pipe open as the call's live channel. Without `-d`, `docker run -i` sets StdinOnce, so when the docker
command line ends, killed or not, the container's standard input closes, and end of file on it stops the broker as
the harness's own close does.

It serves on 127.0.0.1 port 9480, in the guard's network namespace, which the tool shares, one connection at a time
and one request per connection, each with a 10 second read deadline and a 16 KiB head cap. It forwards a request
only when the method is --method and the target is byte for byte one of the --path values, query included; it never
takes a body. No --path may carry a query parameter named `key` (`_carries_key`). It builds every upstream request
itself, from fixed parts: its own Host, the --accept media type, the key, identity encoding and Connection: close. The
key goes in one of two forms, chosen by the arguments: its own --header with the --scheme and the key, or, with
--query key in place of both, a `key` query parameter it appends to the listed path, after `&` when the path has a
query and after `?` when it has none, the key percent-encoded (Shodan's form). It connects only to --address on
port 443, with Transport Layer Security (TLS) 1.2 or later, and checks the certificate against --host. It resolves no
name and follows no redirect. It reads the whole reply, at most --max-reply bytes, scrubs the key from it raw,
percent-encoded with any of its bytes escaped in either case, and in base64 at any offset in the standard and the
url-safe alphabets (`scrub`), and hands the tool only the status, the content type, a computed length and the body.
It keeps the source's rate as the tool does: no upstream connection opens sooner than --interval seconds (from 0 to
MAX_INTERVAL, in whole milliseconds at most) after the one before, and the stop or --until ends that wait with
call_ended, with nothing dialled.

Every refusal is answered HTTP 421 (502 when upstream failed) with header `X-Knight-Broker: <code>`, and a refusal
sends nothing upstream. The codes: call_ended (standard input closed or --until passed), malformed, target (absolute,
authority or asterisk form), method, path, body (a Content-Length other than 0, any Transfer-Encoding, or bytes after
the head), rate_cap (past --max-requests) and upstream. The stop and the deadline are checked after a request is
parsed, through the wait for --interval, immediately before the upstream connection, and again before the request
is sent. At the stop the listener
is closed, the connection in hand and every connection queued on the listener are answered call_ended, and nothing
more is dialled.

Standard output carries one JSON line per event and nothing else: {"ready": true} once listening, {"request": n}
before the nth request is sent, {"refused": "<code>"} for each refusal, {"done": true} at the stop, and
{"error": "<code>"} when the broker ends early: arguments, undumpable_failed (core dumps or the dumpable flag could
not be turned off, checked before the key is read), key_frame, key_rule, listen_failed, refusal_cap (more than 32
refusals) or internal. No line, error or exception text holds the key or a request line. Standard library only:
the image cannot import Knight, so the key rule of `knight.records.check_key` is written again here, and
tests/test_broker.py holds the two to one table, KEY_REFUSED included.
"""

from __future__ import annotations

import argparse
import array
import bisect
import ctypes
import http
import http.client
import ipaddress
import json
import math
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
from typing import Any, BinaryIO, TextIO

PORT = 9480  # the only port --listen-port accepts
LOOPBACK = "127.0.0.1"
BACKLOG = 8
UPSTREAM_PORT = 443
KEY_MIN, KEY_MAX = 16, 4096  # knight.records TOOL_KEY_MIN and TOOL_KEY_MAX
# knight.records TOOL_KEY_REFUSED: the bytes a JSON or HTML encoder writes escaped, and the brackets of WITHHELD, so no
# key can straddle a marker the scrub wrote. check_key refuses each in a key.
KEY_REFUSED = b"\"&'+<>[\\]"
HEAD_MAX = 16 * 1024  # bytes of a request line and its headers
READ_SECONDS = 10.0  # for a request's head to arrive
UPSTREAM_SECONDS = 30.0  # one socket operation upstream
REPLY_SECONDS = 60.0  # for the whole reply
POLL_SECONDS = 5.0  # longest wait before the deadline is read again
LINGER_SECONDS = 1.0  # for the tool to close its side once answered
LINGER_MAX = 64 * 1024  # bytes read and dropped while lingering
UPSTREAM_CLOSE_SECONDS = 1.0  # for the upstream target to end its side once the broker has ended its own
TCP_CLOSE = 7  # the TCP_INFO state of a connection that has ended (include/net/tcp_states.h)
ACK_POLL_SECONDS = 0.005  # between two reads of that state while the close waits for its last acknowledgement
CHUNK = 64 * 1024  # bytes of one read while closing upstream
MAX_PATHS = 16
MAX_REQUESTS = 32
MAX_REPLY = 16 * 1024 * 1024
MAX_INTERVAL = 3600  # seconds between two upstream connections, at most
REFUSAL_CAP = 32
PR_SET_DUMPABLE = 4
WITHHELD = b"[withheld]"
NAME = re.compile(
    r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+"
)
MEDIA = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,63}/[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,126}"
)
CONTENT_TYPE = re.compile(rb"[\x20-\x7e]{1,256}")
PATH = re.compile(r"/[\x21-\x7e]{0,2047}")
# Any byte a request head may not hold: outside printable ASCII and tab, a carriage return followed by anything but a
# line feed, and a line feed with no carriage return before it.
BAD_HEAD = re.compile(rb"[^\t\r\n\x20-\x7e]|\r[^\n]|(?<!\r)\n")
REQUEST_LINE = re.compile(rb"([A-Z]+) ([\x21-\x7e]+) HTTP/1\.[01]")
HEADER_NAME = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
# The value of each hex digit a percent escape may hold, upper or lower case.
HEX_VALUE = {c: int(chr(c), 16) for c in b"0123456789ABCDEFabcdef"}
# The bytes the query form writes as they are; every other byte of the key goes as `%XX` with upper-case hex digits.
UNRESERVED = frozenset(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
)
HEX = b"0123456789ABCDEF"
B64 = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
URL_SAFE = bytes.maketrans(b"+/", b"-_")

Connect = Callable[[str, float], socket.socket]


def now() -> float:
    """The clock --until is read against, in seconds since the epoch."""
    return time.time()


def pause(wake: socket.socket, seconds: float) -> None:
    """Wait at most `seconds`, and no longer once the stop has made `wake` readable."""
    with selectors.DefaultSelector() as sel:
        sel.register(wake, selectors.EVENT_READ)
        sel.select(seconds)


class Fatal(Exception):
    """Ends the broker with one fixed code."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def header_of(raw: bytes) -> tuple[bytes, bytes] | None:
    """The lower-case name and the value of one header line, or None for a line that is none. The value is cut at the
    first colon and stripped in code, as the egress proxy does: a pattern read a long run of spaces again for each one."""
    name, colon, value = raw.partition(b":")
    if not colon or HEADER_NAME.fullmatch(name) is None:
        return None
    return name.lower(), value.strip(b" \t")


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
    if (
        str(ip) != text
        or mapped
        or ip.is_loopback
        or ip.is_unspecified
        or ip.is_multicast
    ):
        raise ValueError(text)
    return text


def _matching(pattern: re.Pattern[str]) -> Callable[[str], str]:
    def parse(text: str) -> str:
        if not pattern.fullmatch(text):
            raise ValueError(text)
        return text

    return parse


def _host(text: str) -> str:
    """A lower-case DNS name of two labels or more; an address written as a name is refused."""
    if not NAME.fullmatch(text) or len(text) > 253 or text.rsplit(".", 1)[1].isdigit():
        raise ValueError(text)
    return text


def _carries_key(text: str) -> bool:
    """Whether the query of `text` holds a parameter named `key` in any case, its name read as a server reads it: split
    on `&` and `;`, `+` as a space, each `%XX` escape decoded once, and the space around it dropped. The broker appends
    that parameter itself in the query form, so a listed path that held one could send a second key beside it."""
    _, mark, query = text.partition("?")
    if not mark:
        return False
    for part in re.split(r"[&;]", query):
        name = part.partition("=")[0].replace("+", " ")
        name = re.sub(r"%([0-9A-Fa-f]{2})", lambda m: chr(int(m.group(1), 16)), name)
        if name.strip().lower() == "key":
            return True
    return False


def _path(text: str) -> str:
    if (
        not PATH.fullmatch(text)
        or "#" in text
        or "\\" in text
        or "%00" in text
        or _carries_key(text)
    ):
        raise ValueError(text)
    return text


def _interval(text: str) -> float:
    """Seconds from 0 to MAX_INTERVAL, written as digits with at most three after the point."""
    if (
        not re.fullmatch(r"[0-9]{1,4}(\.[0-9]{1,3})?", text)
        or float(text) > MAX_INTERVAL
    ):
        raise ValueError(text)
    return float(text)


def _until(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise ValueError(text)
    return value


def arguments(argv: list[str]) -> argparse.Namespace:
    ap = _Parser(prog="serve.py", add_help=False, allow_abbrev=False)
    ap.add_argument("--listen-port", required=True, type=_whole(PORT, PORT))
    ap.add_argument("--host", required=True, type=_host)
    ap.add_argument("--address", required=True, type=_address)
    ap.add_argument("--method", required=True, choices=("GET",))
    ap.add_argument("--path", required=True, action="append", type=_path)
    ap.add_argument("--header", choices=("Authorization",))
    ap.add_argument("--scheme", choices=("Bearer",))
    ap.add_argument("--query", choices=("key",))
    ap.add_argument("--accept", required=True, type=_matching(MEDIA))
    ap.add_argument("--max-requests", required=True, type=_whole(1, MAX_REQUESTS))
    ap.add_argument("--max-reply", required=True, type=_whole(1, MAX_REPLY))
    ap.add_argument("--interval", required=True, type=_interval)
    ap.add_argument("--until", required=True, type=_until)
    a = ap.parse_args(argv)
    if not 1 <= len(a.path) <= MAX_PATHS:
        raise Fatal("arguments")
    # One credential form, never both and never neither: the header with its scheme, or the query parameter.
    if (a.header, a.scheme, a.query) not in (
        ("Authorization", "Bearer", None),
        (None, None, "key"),
    ):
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


def check_key(key: bytes | bytearray) -> None:
    """The rule of knight.records.check_key: from KEY_MIN to KEY_MAX bytes, each printable ASCII 0x21 to 0x7E and none
    of KEY_REFUSED."""
    if not KEY_MIN <= len(key) <= KEY_MAX or any(
        b < 0x21 or b > 0x7E or b in KEY_REFUSED for b in key
    ):
        raise Fatal("key_rule")


def _fill(stdin: BinaryIO, buf: bytearray) -> None:
    view = memoryview(buf)
    try:
        got = 0
        while got < len(buf):
            n = stdin.readinto(view[got:])
            if not n:
                raise Fatal("key_frame")
            got += n
    finally:
        view.release()


def read_key(stdin: BinaryIO) -> bytearray:
    """Read the one frame: a 4-byte big-endian length, then that many bytes of key, straight into a bytearray."""
    head = bytearray(4)
    _fill(stdin, head)
    length = int.from_bytes(head, "big")
    if not KEY_MIN <= length <= KEY_MAX:
        raise Fatal("key_frame")
    key = bytearray(length)
    try:
        _fill(stdin, key)
        check_key(key)
    except Fatal:
        zero(key)
        raise
    return key


def listen() -> socket.socket:
    return socket.create_server((LOOPBACK, PORT), backlog=BACKLOG)


def dial(address: str, timeout: float) -> socket.socket:
    return socket.create_connection((address, UPSTREAM_PORT), timeout)


def close_upstream(raw: socket.socket, tls: ssl.SSLSocket | None, cap: int,
                   seconds: float = UPSTREAM_CLOSE_SECONDS) -> bool:
    """End an upstream socket in order, so every packet of a normal close leaves while the socket is still open and
    so still the broker's own: the guard lets out only those. Every end of a dialled socket comes here:
    the normal end, a cap, a refusal, an error, a timeout and the stop.

    `tls` is the TLS layer over a duplicate of `raw`, or None. Its closing alert is sent and the target's awaited, and
    its duplicate closed, which leaves the socket open on `raw`. Then the write side is shut, so the broker's end of
    stream leaves now, and `raw` is read to the end of the stream, so the acknowledgement of the target's end of
    stream leaves while the socket is open, and then held until its own end of stream is acknowledged (the
    connection's state is TCP_CLOSE), so a resend of it would leave while the socket is open too. All of that has one
    bound, `seconds` (UPSTREAM_CLOSE_SECONDS unless the caller has less left), and the read at most `cap` bytes; the
    bytes read are zeroed and dropped, never handed on. Only then is `raw` closed. When the bound or the cap runs out first,
    or the shutdown or a read fails, the close is the reset form (SO_LINGER on, zero seconds), whose reset leaves at
    once, while the socket is still open; a failed closing alert alone does not change the form. Returns whether the
    close was the orderly one. sandbox/broker/serve.py and sandbox/egress/serve.py hold the same function."""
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
    """Whether the connection reaches TCP_CLOSE by `deadline`: the broker's own end of stream acknowledged, after the
    target's was read. Read from the kernel's TCP_INFO, whose first byte is the state."""
    while sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 1)[0] != TCP_CLOSE:
        if time.monotonic() >= deadline:
            return False
        time.sleep(ACK_POLL_SECONDS)
    return True


def tls_context() -> ssl.SSLContext:
    """The default context: certificates checked against the system store and the host name, TLS 1.2 or later."""
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def withhold(body: bytearray, form: bytes | bytearray) -> bytearray:
    """`body` with every copy of `form` replaced by WITHHELD, and the body it was zeroed when one was."""
    if form not in body:
        return body
    scrubbed = body.replace(form, WITHHELD)
    zero(body)
    return scrubbed


def escaped_spans(body: bytearray, key: bytearray) -> list[tuple[int, int]]:
    """The spans of `body` that percent-decode to the key. Every `%XX` escape, its hex digits in either case, reads as
    its byte, so the key is found whichever of its bytes the encoder escaped (Python's quote keeps a slash, for one)
    and in whatever case it wrote the digits, upper, lower or mixed. One pass finds the escapes and writes the decoded
    copy, one search finds the key in it, and each span found maps back to the body through the number of escapes
    before it. The copy is the body's size, plus 4 bytes per escape, and is zeroed."""
    escapes = array.array("I")  # where each escape's byte sits in `decoded`, in order
    decoded = bytearray(len(body))
    size = 0
    try:
        with memoryview(body) as view, memoryview(decoded) as into:
            last, at = 0, body.find(b"%")
            while at != -1:
                if (
                    at + 2 < len(body)
                    and body[at + 1] in HEX_VALUE
                    and body[at + 2] in HEX_VALUE
                ):
                    into[size : size + at - last] = view[last:at]
                    size += at - last
                    escapes.append(size)
                    into[size] = HEX_VALUE[body[at + 1]] << 4 | HEX_VALUE[body[at + 2]]
                    size += 1
                    last = at + 3
                    at = body.find(b"%", last)
                else:
                    at = body.find(b"%", at + 1)
            if not escapes:
                return []
            into[size : size + len(body) - last] = view[last:]
            size += len(body) - last
        spans = []
        found = decoded.find(key, 0, size)
        while found != -1:
            end = found + len(key)
            spans.append(
                (
                    found + 2 * bisect.bisect_left(escapes, found),
                    end + 2 * bisect.bisect_left(escapes, end),
                )
            )
            found = decoded.find(key, end, size)
        return spans
    finally:
        zero(decoded)


def unescaped(body: bytearray, key: bytearray) -> bytearray:
    """`body` with every span escaped_spans finds replaced by WITHHELD, and the body it was zeroed when one was."""
    spans = escaped_spans(body, key)
    if not spans:
        return body
    out = bytearray(
        len(body) + sum(len(WITHHELD) - (end - start) for start, end in spans)
    )
    with memoryview(body) as view, memoryview(out) as into:
        last = at = 0
        for start, end in spans:
            into[at : at + start - last] = view[last:start]
            at += start - last
            into[at : at + len(WITHHELD)] = WITHHELD
            at += len(WITHHELD)
            last = end
        into[at:] = view[last:]
    zero(body)
    return out


def base64_cores(key: bytearray) -> list[bytearray]:
    """The stable core of base64(prefix + key) at each of the three offsets a prefix of any length leaves the key at,
    in the standard alphabet and in the url-safe one (- and _ for + and /): the characters that hold bits of the key
    alone, which are the same whatever comes before or after it, so a padded, an unpadded and an embedded copy each
    hold one. The character before a core and the one after it also hold bits of the bytes around the key; they stay,
    with at most 4 bits of the key's first byte and 4 of its last."""
    cores: list[bytearray] = []
    for offset in (0, 1, 2):
        start, end = (8 * offset + 5) // 6, 8 * (offset + len(key)) // 6
        core = bytearray(end - start)
        # The offset's zero bytes stand in for the prefix: only the characters before `start` read them.
        acc, bits, i = 0, 8 * offset, 0
        for b in key:
            acc = (acc << 8 | b) & 0xFFFF
            bits += 8
            while bits >= 6:
                bits -= 6
                if i >= start:
                    core[i - start] = B64[(acc >> bits) & 63]
                i += 1
        cores.append(core)
        url = core.translate(URL_SAFE)
        if url != core:
            cores.append(url)
        else:
            zero(url)
    return cores


def scrub(body: bytearray, key: bytearray) -> bytearray:
    """`body` with the key replaced by WITHHELD wherever it is written raw, percent-encoded (`unescaped`) or in base64
    (`base64_cores`). A key check_key takes is its own JSON string as Python's json and Go's encoding/json write it,
    and its own HTML text as Python's html.escape and Go's html/template write it, so the raw search covers a JSON
    or HTML reply as well; and it holds no bracket, so a second scrub finds nothing the first left.

    The cost is linear in the reply. For a body of n bytes, the raw form and each of the at most six base64 cores take
    one search and at most one replace, each a pass over the body in C, and CPython's search falls back to the Two-Way
    algorithm, so no body makes one cost n times the key's length. The percent pass is one search for "%", one step
    per escape, one search of the decoded copy and a binary search per key found. That is about two passes per form,
    seven forms at most, with at most two copies of the body held at once."""
    body = withhold(body, key)
    body = unescaped(body, key)
    for form in base64_cores(key):
        body = withhold(body, form)
        zero(form)
    return body


class _Out:
    def __init__(self, stream: TextIO) -> None:
        self._stream = stream

    def line(self, **fields: object) -> None:
        self._stream.write(json.dumps(fields) + "\n")
        self._stream.flush()


def _watch(stdin: BinaryIO, stop: threading.Event, wake: socket.socket) -> None:
    """Read standard input to end of file, dropping what comes after the frame, then stop the broker."""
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


class Broker:
    def __init__(
        self,
        a: argparse.Namespace,
        key: bytearray,
        out: _Out,
        listener: socket.socket,
        connect: Connect,
        context: ssl.SSLContext,
        stop: threading.Event,
        wake: socket.socket,
    ) -> None:
        self.a = a
        self.key = key
        self.out = out
        self.listener = listener
        self.connect = connect
        self.context = context
        self.stop = stop
        self.wake = wake
        self.paths = {p.encode("ascii") for p in a.path}
        self.forwarded = 0
        self.refusals = 0
        # When the last upstream connection was dialled, by now(); None before the first.
        self.dialled: float | None = None

    def ended(self) -> bool:
        return self.stop.is_set() or now() >= self.a.until

    def space(self) -> None:
        """Wait until --interval seconds have passed since the last upstream connection, reading the stop and the
        deadline at least every POLL_SECONDS; either ends the wait with call_ended."""
        if self.dialled is None:
            return
        while True:
            if self.ended():
                raise Refused("call_ended")
            left = self.dialled + self.a.interval - now()
            if left <= 0:
                return
            pause(self.wake, min(left, POLL_SECONDS, max(0.0, self.a.until - now())))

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
            try:
                conn.setblocking(False)
                try:
                    conn.recv(HEAD_MAX)
                except OSError:
                    pass
                self.refuse(conn, "call_ended")
            finally:
                self.finish(conn)
        self.listener.close()

    def handle(self, conn: socket.socket) -> None:
        try:
            try:
                target, headers, rest = self.read_request(conn)
                self.check(target, headers, rest)
                self.forward(conn, target)
            except Refused as exc:
                self.refuse(conn, exc.code)
        finally:
            self.finish(conn)

    def read_request(
        self, conn: socket.socket
    ) -> tuple[bytes, list[tuple[bytes, bytes]], bytes]:
        buf = bytearray()
        deadline = time.monotonic() + READ_SECONDS
        conn.setblocking(False)
        with selectors.DefaultSelector() as sel:
            sel.register(conn, selectors.EVENT_READ)
            sel.register(self.wake, selectors.EVENT_READ)
            while b"\r\n\r\n" not in buf:
                if self.ended():
                    raise Refused("call_ended")
                wait = min(deadline - time.monotonic(), self.a.until - now())
                if wait <= 0:
                    raise Refused("malformed")
                sel.select(wait)
                if self.ended():
                    raise Refused("call_ended")
                try:
                    chunk = conn.recv(HEAD_MAX + 1 - len(buf))
                except (BlockingIOError, InterruptedError):
                    continue
                if not chunk:
                    raise Refused("malformed")
                buf += chunk
                if len(buf) > HEAD_MAX or BAD_HEAD.search(buf):
                    raise Refused("malformed")
        head, _, rest = bytes(buf).partition(b"\r\n\r\n")
        lines = head.split(b"\r\n")
        line = REQUEST_LINE.fullmatch(lines[0])
        if line is None:
            raise Refused("malformed")
        method, target = line.group(1), line.group(2)
        headers = []
        for raw in lines[1:]:
            header = header_of(raw)
            if header is None:
                raise Refused("malformed")
            headers.append(header)
        if self.ended():
            raise Refused("call_ended")
        if not target.startswith(b"/"):
            raise Refused("target")
        if method != self.a.method.encode("ascii"):
            raise Refused("method")
        return target, headers, rest

    def check(
        self, target: bytes, headers: list[tuple[bytes, bytes]], rest: bytes
    ) -> None:
        if target not in self.paths:
            raise Refused("path")
        lengths = [value for name, value in headers if name == b"content-length"]
        if (
            rest
            or any(name == b"transfer-encoding" for name, _ in headers)
            or len(lengths) > 1
            or lengths not in ([], [b"0"])
        ):
            raise Refused("body")
        if self.forwarded >= self.a.max_requests:
            raise Refused("rate_cap")

    def upstream_request(self, target: bytes) -> bytearray:
        """The one request the broker sends, built from fixed parts; the key goes in as bytes, never through a str."""
        req = bytearray()
        req += self.a.method.encode("ascii") + b" " + target
        if self.a.query is not None:
            req += (
                (b"&" if b"?" in target else b"?") + self.a.query.encode("ascii") + b"="
            )
            for b in self.key:
                if b in UNRESERVED:
                    req.append(b)
                else:
                    # "%", then two hex digits, each appended as an int so no bytes object holds them.
                    req.append(0x25)
                    req.append(HEX[b >> 4])
                    req.append(HEX[b & 15])
        req += b" HTTP/1.1\r\n"
        req += b"Host: " + self.a.host.encode("ascii") + b"\r\n"
        req += b"Accept: " + self.a.accept.encode("ascii") + b"\r\n"
        if self.a.query is None:
            req += (
                self.a.header.encode("ascii")
                + b": "
                + self.a.scheme.encode("ascii")
                + b" "
            )
            req += self.key
            req += b"\r\n"
        req += b"Accept-Encoding: identity\r\nConnection: close\r\n\r\n"
        return req

    def forward(self, conn: socket.socket, target: bytes) -> None:
        if self.ended():
            raise Refused("call_ended")
        self.space()
        if self.ended():
            raise Refused("call_ended")
        self.dialled = now()
        try:
            raw = self.connect(self.a.address, UPSTREAM_SECONDS)
        except OSError:
            raise Refused("upstream") from None
        up: ssl.SSLSocket | None = None
        try:
            # TLS runs over a duplicate of the socket, so a failed handshake, which closes its own socket, closes only
            # the duplicate: the socket stays open on `raw` until close_upstream ends it.
            try:
                up = self.context.wrap_socket(raw.dup(), server_hostname=self.a.host)
            except (OSError, ValueError):
                raise Refused("upstream") from None
            if self.ended():
                raise Refused("call_ended")
            req = self.upstream_request(target)
            self.forwarded += 1
            self.out.line(request=self.forwarded)
            try:
                _send(up, req)
                status, content_type, body = self.read_reply(up)
            except (OSError, ValueError, http.client.HTTPException):
                raise Refused("upstream") from None
            finally:
                zero(req)
        finally:
            close_upstream(raw, up, min(LINGER_MAX, self.a.max_reply))
        body = scrub(body, self.key)
        try:
            self.answer(conn, status, content_type, body)
        finally:
            zero(body)

    def read_reply(self, up: ssl.SSLSocket) -> tuple[int, bytes | None, bytearray]:
        resp = http.client.HTTPResponse(up, method="GET")  # type: ignore[arg-type]
        try:
            resp.begin()
            encoding = resp.getheader("Transfer-Encoding")
            coding = resp.getheader("Content-Encoding")
            if encoding is not None and encoding.strip().lower() != "chunked":
                raise Refused("upstream")
            if coding is not None and coding.strip().lower() not in ("", "identity"):
                raise Refused("upstream")
            if not 200 <= resp.status <= 599:
                raise Refused("upstream")
            body = bytearray()
            deadline = time.monotonic() + REPLY_SECONDS
            while chunk := resp.read(65536):
                body += chunk
                if len(body) > self.a.max_reply or time.monotonic() > deadline:
                    zero(body)
                    raise Refused("upstream")
            if resp.length:  # http.client returns short on a closed connection; what it still expected is left here
                zero(body)
                raise Refused("upstream")
            content_type = resp.getheader("Content-Type")
            kept = content_type.encode("latin-1") if content_type is not None else None
            return resp.status, kept, body
        finally:
            resp.close()

    def answer(
        self,
        conn: socket.socket,
        status: int,
        content_type: bytes | None,
        body: bytearray,
    ) -> None:
        try:
            reason = http.HTTPStatus(status).phrase.encode("ascii")
        except ValueError:
            reason = b"Unknown"
        head = bytearray(b"HTTP/1.1 %d %s\r\n" % (status, reason))
        if content_type is not None and CONTENT_TYPE.fullmatch(content_type):
            kept = scrub(bytearray(content_type), self.key)
            if kept == content_type:
                head += b"Content-Type: " + kept + b"\r\n"
        head += b"Content-Length: %d\r\nConnection: close\r\n\r\n" % len(body)
        conn.setblocking(True)
        conn.settimeout(UPSTREAM_SECONDS)
        try:
            _send(conn, head)
            _send(conn, body)
        except OSError:
            pass

    def refuse(self, conn: socket.socket, code: str) -> None:
        self.refusals += 1
        self.out.line(refused=code)
        status = (
            b"502 Bad Gateway" if code == "upstream" else b"421 Misdirected Request"
        )
        reply = (
            b"HTTP/1.1 %s\r\nX-Knight-Broker: %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            % (status, code.encode("ascii"))
        )
        try:
            conn.setblocking(True)
            conn.settimeout(LINGER_SECONDS)
            conn.sendall(reply)
        except OSError:
            pass

    def finish(self, conn: socket.socket) -> None:
        """Close our side, read and drop what the tool still sends for a moment so it gets the answer, then close."""
        try:
            conn.setblocking(True)
            conn.shutdown(socket.SHUT_WR)
            deadline = time.monotonic() + LINGER_SECONDS
            dropped = 0
            while dropped < LINGER_MAX and (left := deadline - time.monotonic()) > 0:
                conn.settimeout(left)
                chunk = conn.recv(65536)
                if not chunk:
                    break
                dropped += len(chunk)
        except OSError:
            pass
        finally:
            conn.close()


def _send(sock: socket.socket, data: bytearray) -> None:
    view = memoryview(data)
    try:
        sent = 0
        while sent < len(data):
            sent += sock.send(view[sent:])
    finally:
        view.release()


def main(
    argv: list[str],
    stdin: BinaryIO,
    stdout: TextIO,
    connect: Connect | None = None,
    context: ssl.SSLContext | None = None,
    listener: socket.socket | None = None,
) -> int:
    """Run the broker. `connect`, `context` and `listener` are seams for tests alone: the command line names none."""
    out = _Out(stdout)
    key: bytearray | None = None
    sock = listener
    wake_r: socket.socket | None = None
    try:
        a = arguments(argv)
        try:
            harden()
        except OSError:
            raise Fatal("undumpable_failed") from None
        key = read_key(stdin)
        if sock is None:
            try:
                sock = listen()
            except OSError:
                raise Fatal("listen_failed") from None
        stop = threading.Event()
        wake_r, wake_w = socket.socketpair()
        threading.Thread(
            target=_watch,
            args=(stdin, stop, wake_w),
            name="knight-broker-stdin",
            daemon=True,
        ).start()
        out.line(ready=True)
        Broker(
            a, key, out, sock, connect or dial, context or tls_context(), stop, wake_r
        ).serve()
        out.line(done=True)
        return 0
    except Fatal as exc:
        out.line(error=exc.code)
        return 1
    except Exception:
        out.line(error="internal")
        return 70
    finally:
        if key is not None:
            zero(key)
        if sock is not None:
            sock.close()
        if wake_r is not None:
            wake_r.close()


def excepthook(kind: type[BaseException], value: BaseException, tb: object) -> None:
    """Print the fixed code alone: an exception's text could hold anything."""
    try:
        sys.stdout.write('{"error": "internal"}\n')
        sys.stdout.flush()
    except (OSError, ValueError):
        pass


def threading_excepthook(args: threading.ExceptHookArgs) -> None:
    excepthook(args.exc_type, args.exc_value, args.exc_traceback)  # type: ignore[arg-type]


def run() -> int:
    sys.excepthook = excepthook
    threading.excepthook = threading_excepthook
    # Unbuffered, so the key goes from the pipe straight into its bytearray; held for the life of the process.
    stdin = open(0, "rb", buffering=0, closefd=False)
    return main(sys.argv[1:], stdin, sys.stdout)


if __name__ == "__main__":
    sys.exit(run())
