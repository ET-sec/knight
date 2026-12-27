#!/usr/local/bin/python
"""Knight's recording proxy: the browser's one door out of a browse call, and the relay that records what passed.

It listens on 127.0.0.1 alone, at --listen-port, and has no argument for any other listening address.
It dials one place: the Internet Protocol (IP) address literal --address on --port, from its own arguments, with a
bare connect and no name lookup. The browser reaches it as a plain proxy: a request in absolute form for
http://<--name>:<--port>/..., or a `CONNECT` to <--name>:<--port> and then requests in origin form inside the tunnel.
Every other authority, in a request target, a `CONNECT` target or a Host header, outside a tunnel or inside one, is
refused with 403 and nothing is dialled. --scheme takes http alone.

Hypertext Transfer Protocol (HTTP) 1.1 is read with h11 0.16.0 in both directions, and Knight's own framing check
runs on top of it on the raw bytes h11 consumed for each event. A message that h11 or the check finds framed in
a way two readers could read differently is refused before the bytes it refused are passed on, and each refusal
names who refused it: `h11` or `knight`. A request so framed is browser_framing_ambiguous: it fails the call, the
browser gets 400, and from then on every request is refused with call_failed and nothing more goes upstream. A
reply so framed is target_framing_ambiguous: the refusal is recorded with the Secure Hash Algorithm 256 (SHA-256)
digest and the length of the reply's raw header block, and the browse goes on. A reply refused in its head gives the
browser 502 and is recorded with status 0. A reply refused in its body, after its head and earlier body bytes were
passed on, is cut there: the browser gets no 502, and the entry keeps the status the browser was sent. The check
refuses what h11 lets through: a Content-Length with Transfer-Encoding (length_and_chunked), a Content-Length given
twice or as a list even with equal values (length_repeated), a Content-Length value with whitespace other than one
leading space (length_spaces), a chunk extension (chunk_extension), whitespace in a chunk size line
(chunk_line_spaces), any trailer (trailer), a folded header line (obs_fold) and a line ended by a bare line feed
(bare_lf). Bodies are relayed as h11 framed them; heads are written again by h11.

One upgrade is honoured: websocket, on a GET for the origin, as the request's one Upgrade value. On the target's 101
the relay passes the bytes both ways unchanged. Any other upgrade (h2c, a made-up protocol, websocket with another,
websocket on another method) is refused with upgrade_refused, a `CONNECT` inside a tunnel with connect_in_tunnel, and a
first byte that cannot start an HTTP method (an upper case ASCII letter) with not_http outside a tunnel and
tunnel_refused inside one. Nothing is dialled upstream before one whole request head has passed every check.

Read-only is its default (the browser map's second wall): unless its
command line names the other mode, --pass-credentials, the relay refuses with 403 and read_only_refused, before it
dials, every request but a plain GET: one whose method is not GET (shape method), that carries a body, by
a Transfer-Encoding or a Content-Length above zero (body), a Cookie header (cookie), an Authorization header
(authorization), an upgrade of any kind, websocket included (upgrade), or the bytes of a --marker anywhere in its
request target or its header lines (marker). A --marker is the text of a fixed fake value the browser holds, or of
one of its parts, 8 to 512 characters of letters, digits and . _ ~ -, at most MAX_MARKERS of them, and is refused
with --pass-credentials. The match is
on the literal bytes, so a page that encodes or splits the value gets it past this check, though what leaves is then
not the value. In this mode a marker in a request's method, target or Content-Type is written as [marker] where its
entry is first filled, whichever check refuses it, so the capture holds no marker's bytes. With --pass-credentials
the relay passes what part B1 built it to pass.

The capture is an HTTP Archive (HAR) 1.2 document. It keeps no text of any body or frame: each request and reply body is kept as the SHA-256 digest and the
length of the bytes of the body the proxy passed on, and each head as the digest of its header lines as written,
with HAR's `headers` list left empty. A websocket's two streams are kept the same way, by digest and length. A request
whose head went upstream before the browser closed its connection keeps its entry, with browser_gone, and so does one
whose reply the browser left before its end. The
`_proxy` block holds the counts, every refusal and whether the call failed.

The workflow mode: --workflow, with
--pass-credentials and --signin-path, the mode of a signed-in workflow map, where the browser carries the test account's
session on every request. Before it listens the relay reads one frame from its standard input, the call's key: a four
byte big-endian length of exactly KEY_BYTES, then the key's KEY_BYTES bytes, which the harness makes and also feeds the
browser (containers/browser-signin/workflow.py), and never puts in an argument, the environment, a file, a record or a chain entry. A
short or longer frame ends the relay with call_failed before it listens. With the key, every digest the capture keeps
is a keyed one, HMAC-SHA256 under the key, in place of a plain SHA-256: each body's, each head's header lines, a
refused reply's raw header block, and a websocket's two streams, so a holder of the capture cannot test a guess at a
short session against the digest of its Cookie line. The capture names it (`_proxy.keyed`). Each entry's `url` keeps
the path alone, with its query and fragment cut and each segment cut at its semicolon, so a token in a query or a
;jsessionid= path parameter is not kept. The POST of the scope's sign-in path, which carries the account's user name
and password, keeps a null length (`bodySize` and the body's `_size`), since with the scope's field names its length
would give the password's, and its body's bytes are left out of the counts' bytes_to_target, which would give it too;
only its head, whose Content-Length still says how many digits the length has, is counted. After the key frame,
closing standard input is the stop, as in every mode, and any byte after the key frame fails the call (call_failed).
The key is zeroed when the relay stops, though the HMAC objects made from it hold their own copies until they are
freed.

A timeout reading the target is a refusal of its own, upstream_failed
with shape timeout, on the cut path, never an end of the reply, and so is a reset in the middle of a reply, with
shape reset. A browser that hangs up in the middle of a reply leaves its entry marked browser_gone,
with the status it was sent. After any answer to a refused request the close is
staged: the write side is shut and what the browser still sends is read and dropped within DRAIN_SECONDS and
DRAIN_BYTES, so it reads the answer and not a reset. Hop-by-hop headers (HOP_BY_HOP, and every name a Connection
header lists) are removed in both directions. A target's 407 reaches the browser as a 502, upstream_failed with shape
proxy_challenge, so Chromium never reads a target's challenge as the relay's. In read-only mode each request takes an
upstream connection of its own, sent with Connection: close and closed after its reply, so a reply can answer its own
request alone. The relay adds no Via header, on purpose: it would name the relay to the target, a fingerprint for no
gain, since the relay dials one fixed address and has no loop to detect.

What a target sends is bounded. One reply brings back at most REPLY_MAX bytes, its head and its
framing counted: one whose Content-Length already says more is refused before a byte of it is passed on (shape length,
the browser gets 502), and one that says nothing is cut where it passes the cap (shape reply), with no end marker, so
the browser is never told that it is whole. One call brings back at most CALL_MAX, or what --call-max says (at most CALL_MOST, for a
call that runs its flow twice): the reply that passes it is cut (shape call), as is every other then under way, and each
request after it is refused with nothing dialled (shape unsent: no reply was cut there, and the target was not asked). A
websocket's bytes from the target count as a reply's. The bytes counted are those on the wire: a packed reply (gzip) far
under the cap can still unpack to more than the browser's container holds. All of these are reply_over_max, the relay's own word: its limit, never the target's
failure. The call goes on and ends as any other, so what came back whole is kept. What the browser sends is not capped
here.

Standard output carries frames alone, the egress proxy's (sandbox/egress/serve.py): a four byte big-endian length, a kind byte
and the body, read by src/knight/relaycall.py, which holds each to its own table. Once it listens, an E frame with the
ready event, which names its mode and how many markers it took; then an E frame for each request it refused, naming
the refusal's word and its shape; and, once its standard input closes (or on SIGTERM or SIGINT), its capture in C
frames of at most CHUNK bytes and an E frame with its done event, which names the capture's size and its COUNTS. Every
event is compact JSON in ASCII of at most EVENT_MAX bytes. A relay that cannot go on ends instead with an error event,
one of ERRORS, after which it writes nothing: call_failed when it could not start, or after its capture when a
request was framed two ways (the call failed); request_cap once --max-requests (at most and by default
MAX_REQUESTS) requests were taken, forwarded or
refused, so the events the harness reads are bounded, after which every request is refused unrecorded; thread_refused
when a connection's thread could not start or MAX_THREADS were running, since the container's process limit is
sized for them; capture_cap once the capture has no room for one more request, after the capture it holds, or in
place of a capture that would still pass CAPTURE_MAX. Nothing is written to
standard error on purpose, and the harness reads it and keeps none. It exits 0, or 1 when it ended with an error.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import hmac
import ipaddress
import json
import os
import re
import select
import signal
import socket
import sys
import threading
import time
from collections.abc import Iterable
from typing import Any, BinaryIO, NamedTuple

import h11

LISTEN_HOST = "127.0.0.1"
DEFAULT_LISTEN_PORT = 3128
RECV = 65536
HEAD_MAX = 16384
IO_TIMEOUT = 30.0
TICK = 0.2
URL_MAX = 2048
METHOD_MAX = 64  # the method is cut as the URL is, so no entry grows past ENTRY_MAX
MIME_MAX = 256
CREATOR = {"name": "knight-proxy", "version": "1"}
METHOD_START = frozenset(range(ord("A"), ord("Z") + 1))
NAME_RE = re.compile(r"(?=.{1,253}\Z)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*")
LENGTH_VALUE = re.compile(rb" ?[0-9]+")
CHUNK_LINE = re.compile(rb"(?:\r\n)?[0-9A-Fa-f]+\r\n")
HEAD_END = re.compile(rb"\n\r?\n")
# The hop-by-hop headers, removed in both directions with every name a Connection header lists (RFC 9110 section 7.6.1).
# h11 writes the framing headers itself. Upgrade and Connection stay on a websocket upgrade the relay
# honours, and on its 101, which need them.
HOP_BY_HOP = frozenset({b"connection", b"keep-alive", b"te", b"trailer", b"upgrade", b"proxy-authenticate",
                        b"proxy-authentication-info", b"proxy-connection", b"proxy-authorization"})
# The staged close after a refusal: what the browser still sends is read and dropped for at most
# this long and this many bytes, after the answer and the write side's shutdown, so it reads the answer, not a reset.
DRAIN_SECONDS = 1.0
DRAIN_BYTES = 1024 * 1024
MARKER_RE = re.compile(r"[A-Za-z0-9._~-]{8,512}")
MARKER_SHOWN = "[marker]"
# The workflow mode's key (containers/browser-signin/workflow.py KEY_BYTES; the harness makes it, 32 random bytes a call) and the four byte
# big-endian length its one frame on standard input starts with.
KEY_BYTES = 32
KEY_HEADER = 4
# The sign-in path the workflow mode keeps no body length for: the scope schema's sign-in path and signin.py's
# SIGNIN_PATH, at most 256 characters.
SIGNIN_PATH = re.compile(r"/(\.*[A-Za-z0-9_~-][A-Za-z0-9._~-]*(/\.*[A-Za-z0-9_~-][A-Za-z0-9._~-]*)*/?)?")
SIGNIN_PATH_MAX = 256
# What the workflow mode keeps of a Content-Type (type_alone), and the methods it keeps as sent; any other is kept as
# METHOD_OTHER, since a page can write any token there.
TYPE_RE = re.compile(r"[A-Za-z0-9!#$&^_.+-]{1,64}/[A-Za-z0-9!#$&^_.+-]{1,64}")
METHODS_KEPT = frozenset({b"GET", b"HEAD", b"POST", b"PUT", b"PATCH", b"DELETE", b"OPTIONS", b"TRACE", b"CONNECT"})
METHOD_OTHER = "OTHER"
# The mode the relay runs in: read-only unless the command line names the other; relaycall.MODE is the first.
MODES = ("read_only", "pass_credentials")
# The words a relay may end with in place of done: relaycall.ERRORS, held equal by tests/test_proxy.py.
ERRORS = ("call_failed", "request_cap", "capture_cap", "thread_refused")
MAX_MARKERS = 4  # containers/browser/apimap.py's fixed markers: relaycall.MAX_MARKERS
MAX_REQUESTS = 4096  # requests taken, forwarded or refused, refused connections counted too: relaycall.MAX_REQUESTS
CAPTURE_MAX = 4 * 1024 * 1024  # the most bytes of capture handed on: relaycall.CAPTURE_MAX
REPLY_MAX = 32 * 1024 * 1024  # the most bytes one reply may bring back, head and framing counted: relaycall.REPLY_MAX
CALL_MAX = 256 * 1024 * 1024  # the most bytes all replies of the call may bring back: relaycall.CALL_MAX
CALL_MOST = 2 * CALL_MAX  # the most --call-max may say, for a call whose flow runs twice: relaycall.CALL_MOST
OVER_SHAPES = ("length", "reply", "call", "unsent")  # reply_over_max's shapes: relaycall.OVER_SHAPES
CHUNK = 64 * 1024  # the most bytes of capture in one C frame: relaycall.CHUNK
EVENT_MAX = 256  # the most bytes of one event: relaycall.EVENT_MAX
# The capture's own lines around its entries and refusals: the log's keys, the _proxy block and its counts. An entry or a
# refusal is counted as recorded (sized), and a request is taken only while the capture keeps room for it and for every
# request taken and not yet recorded, so the capture never passes CAPTURE_MAX.
ENVELOPE = 8 * 1024
# The most connection threads at once: one for each of the browser's connections, under the container's process limit
# (relaycall.PIDS) with room for the relay's own threads.
MAX_THREADS = 48
COUNTS = ("upstream_connections", "bytes_to_target", "bytes_from_target", "requests_forwarded", "requests_refused",
          "tunnels", "tunnels_refused", "socket_channels")

# h11's error text is never recorded; its first words choose one of these fixed shape names.
H11_SHAPES = (
    ("conflicting Content-Length", "two_lengths"),
    ("bad Content-Length", "length_not_digits"),
    ("multiple Transfer-Encoding", "transfer_encoding_twice"),
    ("Only Transfer-Encoding: chunked", "coding_not_chunked"),
    ("illegal header line", "header_line_malformed"),
    ("Illegal header", "header_line_malformed"),
    ("continuation line", "obs_fold"),
    ("illegal chunk header", "chunk_header_malformed"),
    ("malformed chunk footer", "chunk_footer_malformed"),
    ("illegal request line", "start_line_malformed"),
    ("no request line", "start_line_malformed"),
    ("illegal status line", "start_line_malformed"),
    ("no response line", "start_line_malformed"),
    ("Illegal method", "start_line_malformed"),
    ("Illegal target", "start_line_malformed"),
    ("Receive buffer too long", "head_too_long"),
    ("Missing mandatory Host", "host_missing"),
    ("Found multiple Host", "host_twice"),
    ("peer closed connection", "incomplete"),
    ("peer unexpectedly closed", "incomplete"),
    ("can't handle event type ConnectionClosed", "incomplete"),
)


def answer(status: int, reason: bytes) -> bytes:
    return b"HTTP/1.1 %d %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n" % (status, reason)


ANSWERS = {400: answer(400, b"Bad Request"), 403: answer(403, b"Forbidden"),
           431: answer(431, b"Request Header Fields Too Large"), 502: answer(502, b"Bad Gateway")}


def now() -> str:
    return datetime.datetime.now(datetime.UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def h11_shape(message: str) -> str:
    for prefix, shape in H11_SHAPES:
        if message.startswith(prefix):
            return shape
    return "malformed"


def head_shape(raw: bytes) -> str | None:
    """Knight's check of a head h11 accepted: the shapes h11 reads one way and another reader could read another."""
    if raw.count(b"\n") != raw.count(b"\r\n"):
        return "bare_lf"
    lines = raw.split(b"\r\n")[1:]
    if any(line[:1] in (b" ", b"\t") for line in lines):
        return "obs_fold"
    lengths, codings = [], []
    for line in lines:
        name, _, value = line.partition(b":")
        if name.lower() == b"content-length":
            lengths.append(value)
        elif name.lower() == b"transfer-encoding":
            codings.append(value)
    if lengths and codings:
        return "length_and_chunked"
    if len(lengths) > 1 or any(b"," in value for value in lengths):
        return "length_repeated"
    if lengths and not LENGTH_VALUE.fullmatch(lengths[0]):
        return "length_spaces"
    return None


def reset_shape(event: h11.InformationalResponse | h11.Response) -> str | None:
    """A 205 (Reset Content) has no body, so a browser reads what follows its head as the next reply on the connection;
    h11 frames one that names a body as any reply, so a target could pass a whole reply off as its body.
    A 205 is passed only when it names a length of 0 and no transfer coding: one with no length is read
    until the connection closes, so it carries a body too."""
    if event.status_code != 205:
        return None
    lengths = [value for name, value in event.headers if name == b"content-length"]
    if any(name == b"transfer-encoding" for name, _ in event.headers) or [int(value) for value in lengths] != [0]:
        return "reset_content_body"
    return None


def entry_max() -> int:
    """The most bytes one entry and its refusal can take in the capture: every text at its cut, each character one
    that JSON writes as six, and every number at its widest."""
    exchange = Exchange(tunnel=True, key=None)
    exchange.method = "\ufffd" * METHOD_MAX
    exchange.url = "\xff" * URL_MAX
    exchange.url_sha256, exchange.url_size = "0" * 64, 2**62
    exchange.request_mime = exchange.response_mime = "\xff" * MIME_MAX
    exchange.request_headers = exchange.response_headers = "0" * 64
    exchange.has_body = True
    exchange.request_size = exchange.response_size = 2**62
    exchange.status = 999
    exchange.raw_header = b"\xff" * HEAD_MAX
    exchange.refused = "x" * 64
    exchange.stream = {key: {"_sha256": "0" * 64, "_size": 2**62} for key in ("sent", "received")}
    exchange.t0 = exchange.sent = exchange.head_at = -1e15
    item = {"refusal": "x" * 64, "who": "knight", "shape": "x" * 64, "direction": "browser", "tunnel": True,
            "time": now(), "entry": 2**62, "_raw_header_sha256": "0" * 64, "_raw_header_size": 2**62}
    return sized(exchange.har()) + sized(item)


def sized(item: dict[str, Any]) -> int:
    """The bytes `item` takes in the capture as hand_on writes it (indent 1), at the depth of a refusal, the deeper of
    an entry's and a refusal's, with its comma and line break."""
    text = json.dumps(item, indent=1)
    return len(text) + 4 * (text.count("\n") + 1) + 2


def chunk_line_shape(line: bytes) -> str | None:
    if CHUNK_LINE.fullmatch(line):
        return None
    if b";" in line:
        return "chunk_extension"
    if b" " in line or b"\t" in line:
        return "chunk_line_spaces"
    return "chunk_header_malformed"


def end_shape(raw: bytes) -> str | None:
    """The bytes of a chunked message's end: the last chunk's footer, its `0` line and the empty trailer."""
    if raw.count(b"\n") != raw.count(b"\r\n"):
        return "bare_lf"
    body = raw[2:] if raw.startswith(b"\r\n") else raw
    line, _, rest = body.partition(b"\r\n")
    shape = chunk_line_shape(line + b"\r\n")
    if shape:
        return shape
    return None if rest == b"\r\n" else "trailer"


def raw_head(raw: bytes) -> bytes:
    """The header block of bytes h11 refused: what it consumed when it read the head, or up to the first empty line."""
    match = HEAD_END.search(raw)
    return raw[:match.end()] if match else raw[:HEAD_MAX]


def hasher(key: bytes | bytearray | None) -> Any:
    """A digest to feed: a plain SHA-256 with no key, and HMAC-SHA256 under `key` in the workflow mode."""
    return hashlib.sha256() if key is None else hmac.new(key, digestmod=hashlib.sha256)


def hexdigest(key: bytes | bytearray | None, data: bytes) -> str:
    h = hasher(key)
    h.update(data)
    return str(h.hexdigest())


def path_alone(url: str) -> str:
    """`url` with its query and fragment cut and each segment cut at its first semicolon, as the workflow mode keeps
    every entry's, so a session in a ;jsessionid= path parameter is not kept."""
    head = url.split("?", 1)[0].split("#", 1)[0]
    return "/".join(segment.split(";", 1)[0] for segment in head.split("/"))


class Origin(NamedTuple):
    scheme: str
    name: str
    port: int

    @property
    def authority(self) -> str:
        return f"{self.name}:{self.port}"

    @property
    def url(self) -> str:
        return f"{self.scheme}://{self.authority}"


class Refused(Exception):
    def __init__(self, refusal: str, who: str, shape: str, direction: str, status: int | None,
                 raw_header: bytes | None = None) -> None:
        super().__init__(refusal)
        self.refusal, self.who, self.shape, self.direction = refusal, who, shape, direction
        self.status, self.raw_header = status, raw_header


class Gone(Exception):
    """The browser closed or went quiet. The session ends, and an exchange whose reply had begun is recorded."""


class Side:
    """One h11 connection and its socket, with the raw bytes h11 consumed for each event."""

    def __init__(self, role: Any, sock: socket.socket) -> None:
        self.conn = h11.Connection(role, max_incomplete_event_size=HEAD_MAX)
        self.sock = sock
        self.fed = bytearray()
        self.chunked = False

    def feed(self, data: bytes) -> None:
        self.conn.receive_data(data)
        self.fed += data

    def buffered(self) -> bytes:
        return self.conn.trailing_data[0]

    def take(self) -> bytes:
        consumed = len(self.fed) - len(self.buffered())
        raw = bytes(self.fed[:consumed])
        del self.fed[:consumed]
        return raw

    def body_shape(self, event: h11.Data | h11.EndOfMessage, raw: bytes) -> str | None:
        if isinstance(event, h11.Data):
            data = bytes(event.data)
            if not raw.endswith(data):
                return "malformed"
            prefix = raw[:len(raw) - len(data)]
            if self.chunked and event.chunk_start:
                return chunk_line_shape(prefix)
            return None if prefix == b"" else "malformed"
        if self.chunked:
            return end_shape(raw)
        return None if raw == b"" else "malformed"


class Exchange:
    """One request and its reply as the capture keeps them: digests and lengths, no text of any body."""

    def __init__(self, tunnel: bool, key: bytes | bytearray | None) -> None:
        self.tunnel = tunnel
        self.key = key
        # The POST of the workflow mode's sign-in path, whose length the capture does not keep.
        self.signin = False
        self.started = now()
        self.t0 = time.monotonic()
        self.method = ""
        self.url = ""
        self.request_headers: str | None = None
        # The whole URL's SHA-256 and length when `url` was cut at URL_MAX, else None.
        self.url_sha256: str | None = None
        self.url_size: int | None = None
        self.request_mime = ""
        self.has_body = False
        self.request_body = hasher(key)
        self.request_size = 0
        self.sent: float | None = None
        self.head_at: float | None = None
        self.status = 0
        self.response_headers: str | None = None
        self.response_mime = ""
        self.response_body = hasher(key)
        self.response_size = 0
        self.raw_header: bytes | None = None
        self.refused: str | None = None
        self.stream: dict[str, dict[str, Any]] | None = None

    def set_url(self, url: str) -> None:
        """The URL as the capture keeps it: cut at URL_MAX, and when cut with the SHA-256 and the length of the whole
        one (its characters as Latin-1 bytes), so a URL past the cut is never kept as if whole. In the
        workflow mode the digest is keyed, as every other one is, since the address can hold the session, and a plain one
        would let whoever holds the capture test a guess at it."""
        self.url = url[:URL_MAX]
        cut = len(url) > URL_MAX
        self.url_sha256 = hexdigest(self.key, url.encode("latin-1", "replace")) if cut else None
        self.url_size = len(url) if cut else None

    def har(self) -> dict[str, Any]:
        end = time.monotonic()
        sent = self.sent if self.sent is not None else end
        head_at = self.head_at if self.head_at is not None else end
        size = None if self.signin else self.request_size
        request: dict[str, Any] = {
            "method": self.method, "url": self.url if self.key is None else path_alone(self.url),
            "httpVersion": "HTTP/1.1", "cookies": [], "headers": [], "queryString": [], "headersSize": -1,
            "bodySize": size, "_headers_sha256": self.request_headers}
        if self.url_sha256 is not None:
            request["_url_sha256"], request["_url_size"] = self.url_sha256, self.url_size
        if self.has_body:
            request["postData"] = {"mimeType": self.request_mime, "_sha256": self.request_body.hexdigest(),
                                   "_size": size}
        response: dict[str, Any] = {
            "status": self.status, "statusText": "", "httpVersion": "HTTP/1.1", "cookies": [], "headers": [],
            "content": {"size": self.response_size, "mimeType": self.response_mime,
                        "_sha256": self.response_body.hexdigest(), "_size": self.response_size},
            "redirectURL": "", "headersSize": -1, "bodySize": self.response_size,
            "_headers_sha256": self.response_headers,
            "_raw_header_sha256": None if self.raw_header is None else hexdigest(self.key, self.raw_header),
            "_raw_header_size": None if self.raw_header is None else len(self.raw_header)}
        entry: dict[str, Any] = {
            "startedDateTime": self.started, "time": round((end - self.t0) * 1000, 3), "request": request,
            "response": response, "cache": {},
            "timings": {"blocked": -1, "dns": -1, "connect": -1, "ssl": -1, "send": round((sent - self.t0) * 1000, 3),
                        "wait": round((head_at - sent) * 1000, 3) if head_at >= sent else 0,
                        "receive": round((end - head_at) * 1000, 3)},
            "_refused": self.refused, "_tunnel": self.tunnel}
        if self.stream is not None:
            entry["_webSocketMessages"] = []
            entry["_stream"] = self.stream
        return entry


def type_alone(kind: str) -> str:
    """A Content-Type's type and subtype, lower case, as the workflow mode keeps it: its parameters are text the page or
    the target chose, which can hold the session. Empty for one out of form."""
    head = kind.split(";", 1)[0].strip()
    return head.lower() if TYPE_RE.fullmatch(head) else ""


def header_lines(head: bytes, key: bytes | bytearray | None) -> str:
    """The digest of a head's header lines, keyed with `key`, or plain in read only mode, whose key is None. It has no
    default: a caller that forgot it would write a plain digest of a head that may hold a session."""
    return hexdigest(key, head[head.index(b"\r\n") + 2:])


def end_to_end(headers: Iterable[tuple[bytes, bytes]], keep_upgrade: bool = False) -> list[tuple[bytes, bytes]]:
    """`headers` with every hop-by-hop header removed, and every name a Connection header lists, as written. With
    `keep_upgrade`, for a websocket upgrade the relay honours and its 101, Upgrade and Connection stay."""
    items = list(headers)
    listed = {part.strip().lower() for name, value in items if name.lower() == b"connection" for part in value.split(b",")}
    kept = {b"upgrade", b"connection"} if keep_upgrade else set()
    return [(name, value) for name, value in items
            if name.lower() in kept or (name.lower() not in HOP_BY_HOP and name.lower() not in listed)]


def upgrade_asked(request: h11.Request) -> bool:
    """Whether the request asks for an upgrade: an Upgrade header, an upgrade token in Connection, or HTTP2-Settings."""
    tokens = {token.strip().lower() for name, value in request.headers if name == b"connection"
              for token in value.split(b",")}
    return any(name in (b"upgrade", b"http2-settings") for name, _ in request.headers) or b"upgrade" in tokens


def shown(text: str, markers: tuple[bytes, ...]) -> str:
    """`text` with each marker's characters written as [marker], so the capture keeps no marker."""
    for marker in markers:
        text = text.replace(marker.decode("ascii"), MARKER_SHOWN)
    return text


def written(conn: h11.Connection, event: h11.Event) -> bytes:
    """The bytes h11 frames for an event; only a ConnectionClosed, which is never sent here, frames none."""
    return conn.send(event) or b""


class Session:
    """One browser connection: requests outside a tunnel, then, after a `CONNECT`, requests inside it."""

    def __init__(self, relay: Relay, sock: socket.socket) -> None:
        self.relay = relay
        self.browser = Side(h11.SERVER, sock)
        self.up: Side | None = None
        self.tunnel = False
        self.exchange: Exchange | None = None
        self.took = False  # the exchange's request was taken: it is recorded whatever ends it, and never taken again
        self.response_raw: bytes | None = None
        self.came = 0  # bytes of the exchange's reply read from the target
        self.answered = False

    def run(self) -> None:
        try:
            while not self.relay.stopping.is_set() and self.one():
                pass
        except Refused as refused:
            self.refuse(refused)
        except Gone:
            # An exchange still held here never reached its reply's end, which records it and lets it go: the
            # browser left during the request or during the reply, so it is browser_gone even with its status
            # set.
            exchange = self.exchange
            if exchange is not None and (self.took or exchange.status or exchange.request_headers is not None):
                exchange.refused = exchange.refused or "browser_gone"
                self.relay.record(exchange, self.took)
        except Exception:  # noqa: BLE001 - the last guard: an error no check names still leaves its entry and fails the call
            # A session that dies on an error no check names keeps the entry of the request it
            # held, and the relay ends with call_failed, never done.
            self.relay.fail("call_failed")
            if self.exchange is not None:
                self.exchange.refused = self.exchange.refused or "call_failed"
                self.relay.record(self.exchange, self.took)
            elif self.took:
                self.relay.settle()
        finally:
            self.close_up()
            self.relay.release(self.browser.sock)

    # Reading.

    def recv(self, sock: socket.socket, reply: bool = False) -> bytes:
        """The bytes here now; b"" at the end of the stream. A timeout reading the target is a refusal of its own,
        upstream_failed with shape timeout: read as an end, it would end a reply framed until close
        as if whole, and the browser would get its end marker. A reset while reading the target's reply (`reply`) is
        one too, upstream_failed with shape reset, for the same reason: a reply with no
        length that the target resets is cut, never whole, and any other error while the reply is read is upstream_failed
        with shape error. Outside a reply an error is an end, and so is a reset of a websocket's stream,
        whose end is the reset."""
        try:
            return sock.recv(RECV)
        except TimeoutError:
            if self.up is not None and sock is self.up.sock:
                raise Refused("upstream_failed", "knight", "timeout", "target", 502) from None
            return b""
        except ConnectionResetError:
            if reply:
                raise Refused("upstream_failed", "knight", "reset", "target", 502) from None
            return b""
        except OSError:
            # Any other error while the reply is read, an unreachable host or network, cuts it too.
            if reply:
                raise Refused("upstream_failed", "knight", "error", "target", 502) from None
            return b""

    def browser_batch(self) -> list[tuple[h11.Event, bytes]]:
        """The browser's events that are here now, each checked; nothing of them is passed on before all pass."""
        side = self.browser
        batch: list[tuple[h11.Event, bytes]] = []
        while True:
            if side.conn.their_state is h11.IDLE:
                buffered = side.buffered()
                if buffered and buffered[0] not in METHOD_START:
                    raise Refused(self.not_http(), "knight", "first_byte", "browser", 400)
            try:
                event = side.conn.next_event()
            except h11.RemoteProtocolError as exc:
                raise self.browser_error(h11_shape(str(exc))) from None
            if event is h11.NEED_DATA:
                if batch:
                    return batch
                side.feed(self.recv(side.sock))
                continue
            if not isinstance(event, h11.Event):  # `h11.PAUSED`
                return batch
            raw = side.take()
            shape: str | None
            if isinstance(event, h11.Request):
                self.exchange = self.begin(event)
                side.chunked = any(name == b"transfer-encoding" for name, _ in event.headers)
                shape = head_shape(raw)
            elif isinstance(event, (h11.Data, h11.EndOfMessage)):
                shape = side.body_shape(event, raw)
            else:
                shape = None
            if shape:
                raise Refused("browser_framing_ambiguous", "knight", shape, "browser", 400)
            batch.append((event, raw))
            if isinstance(event, (h11.EndOfMessage, h11.ConnectionClosed)):
                return batch

    def not_http(self) -> str:
        return "tunnel_refused" if self.tunnel else "not_http"

    def browser_error(self, shape: str) -> Refused | Gone:
        if shape == "incomplete":
            return Gone()
        if shape == "start_line_malformed":
            return Refused(self.not_http(), "h11", "request_line_malformed", "browser", 400)
        if shape == "head_too_long":
            return Refused("request_refused", "h11", shape, "browser", 431)
        if shape == "host_missing":
            return Refused("request_refused", "h11", shape, "browser", 400)
        return Refused("browser_framing_ambiguous", "h11", shape, "browser", 400)

    def target_batch(self, up: Side) -> list[tuple[h11.Event, bytes]]:
        batch: list[tuple[h11.Event, bytes]] = []
        while True:
            try:
                event = up.conn.next_event()
            except h11.RemoteProtocolError as exc:
                kind = h11_shape(str(exc))
                if kind == "incomplete":
                    raise Refused("upstream_failed", "h11", kind, "target", 502) from None
                if kind == "start_line_malformed":
                    kind = "status_line_malformed"
                consumed = up.take()
                head = self.response_raw if self.response_raw is not None else raw_head(consumed or bytes(up.fed))
                raise Refused("target_framing_ambiguous", "h11", kind, "target", 502, head) from None
            if event is h11.NEED_DATA:
                if batch:
                    return batch
                data = self.recv(up.sock, reply=True)
                self.relay.count("bytes_from_target", len(data))
                self.over(len(data))
                up.feed(data)
                continue
            if not isinstance(event, h11.Event):  # `h11.PAUSED`
                return batch
            raw = up.take()
            shape: str | None
            if isinstance(event, (h11.InformationalResponse, h11.Response)):
                up.chunked = any(name == b"transfer-encoding" for name, _ in event.headers)
                self.response_raw = raw
                shape = head_shape(raw) or reset_shape(event)
            elif isinstance(event, (h11.Data, h11.EndOfMessage)):
                shape = up.body_shape(event, raw)
            else:
                shape = None
            if shape:
                raise Refused("target_framing_ambiguous", "knight", shape, "target", 502, self.response_raw)
            batch.append((event, raw))
            if isinstance(event, (h11.EndOfMessage, h11.ConnectionClosed)):
                return batch
            if isinstance(event, h11.InformationalResponse) and event.status_code == 101:
                return batch

    # One request and its reply.

    def begin(self, request: h11.Request) -> Exchange:
        """The entry of one request, filled as it arrives. In read-only mode a marker in the method, the target or
        the type is written as [marker] here, where the entry is first filled, so a request refused before the mode's
        own check (another authority, a Host that does not match, HTTP 1.0, a `CONNECT` elsewhere) keeps no marker's
        bytes in the capture either."""
        exchange = Exchange(tunnel=self.tunnel, key=self.relay.key)
        markers = self.relay.markers if self.relay.read_only else ()
        kind = next((value for name, value in request.headers if name == b"content-type"), b"")
        exchange.method = shown(request.method.decode("ascii", "replace"), markers)[:METHOD_MAX]
        exchange.set_url(shown(request.target.decode("latin-1"), markers))
        exchange.request_mime = shown(kind.decode("latin-1"), markers)[:MIME_MAX]
        if self.relay.key is not None:
            exchange.method = exchange.method if request.method in METHODS_KEPT else METHOD_OTHER
            exchange.request_mime = type_alone(exchange.request_mime)
        exchange.has_body = any(name in (b"content-length", b"transfer-encoding") for name, _ in request.headers)
        return exchange

    def one(self) -> bool:
        self.exchange = None
        self.took = False
        batch = self.browser_batch()
        if not batch or isinstance(batch[0][0], h11.ConnectionClosed):
            return False
        request = batch[0][0]
        assert isinstance(request, h11.Request)
        if self.relay.failed:
            raise Refused("request_refused", "knight", "call_failed", "browser", 502)
        if request.http_version != b"1.1":
            raise Refused("request_refused", "knight", "http_version", "browser", 400)
        if request.method == b"CONNECT":
            if self.tunnel:
                raise Refused("connect_in_tunnel", "knight", "connect", "browser", 403)
            # Read-only mode's check holds a CONNECT too, before its tunnel opens, and a CONNECT it
            # refuses is a tunnel refused.
            try:
                self.read_only(request)
            except Refused:
                self.relay.count("tunnels_refused", 1)
                raise
            self.open_tunnel(request)
            return True
        path = self.path(request)
        self.read_only(request)
        upgrading = self.upgrade(request)
        exchange = self.exchange
        assert exchange is not None
        exchange.set_url(self.relay.origin.url + path.decode("latin-1"))
        exchange.signin = self.relay.signin_post(request.method, path)
        if self.relay.full():
            # The call brought back all it may: nothing more is dialled, and the request's entry says why.
            raise Refused("reply_over_max", "knight", "unsent", "browser", 502)
        if not self.relay.take():
            raise Refused("request_refused", "knight", self.relay.failed or "request_cap", "browser", 502)
        self.took = True
        # Built before the dial, in a check of its own: a head h11 will
        # not build, such as one whose Host a `Connection: host` names hop-by-hop, is refused and recorded, and opens
        # no connection to the target.
        head = self.head(request, path, upgrading)
        up = self.dial()
        self.send_up(up, head)
        self.relay.count("requests_forwarded", 1)
        while True:
            for event, _ in batch:
                if isinstance(event, h11.Data):
                    exchange.request_body.update(event.data)
                    exchange.request_size += len(event.data)
                    # The sign-in body's bytes are left out of bytes_to_target, which would give its length (B6).
                    self.send_up(up, h11.Data(data=event.data), counted=not exchange.signin)
                elif isinstance(event, h11.EndOfMessage):
                    self.send_up(up, h11.EndOfMessage())
            if isinstance(batch[-1][0], h11.EndOfMessage):
                break
            batch = self.browser_batch()
            if not batch:
                raise Gone()
        exchange.sent = time.monotonic()
        switched = self.reply(up, exchange)
        if switched:
            self.splice(up, exchange)
            self.relay.record(exchange, True)
            # Recorded, so its room is free again: an error after this settles nothing a second time.
            self.exchange, self.took = None, False
            return False
        self.relay.record(exchange, True)
        self.exchange, self.took = None, False
        if self.relay.read_only:
            self.close_up()
        elif up.conn.our_state is h11.DONE and up.conn.their_state is h11.DONE:
            up.conn.start_next_cycle()
        else:
            self.close_up()
        if self.browser.conn.our_state is h11.DONE and self.browser.conn.their_state is h11.DONE:
            self.browser.conn.start_next_cycle()
            self.answered = False
            return True
        return False

    def head(self, request: h11.Request, path: bytes, upgrading: bool) -> h11.Request:
        """The head sent up: the request's end-to-end headers, with Connection: close in read-only mode, or the refusal
        of a head h11 will not build."""
        headers = end_to_end(request.headers.raw_items(), keep_upgrade=upgrading)
        if self.relay.read_only:
            # One request per upstream connection: a reply can answer its own request alone, and the
            # guard's count of connections let out equals the requests forwarded.
            headers.append((b"Connection", b"close"))
        try:
            return h11.Request(method=request.method, target=path, headers=headers, http_version=b"1.1")
        except h11.LocalProtocolError:
            raise Refused("request_refused", "h11", "not_sendable", "browser", 400) from None

    def reply(self, up: Side, exchange: Exchange) -> bool:
        """The target's reply to the browser, each batch checked whole before any of it is passed on."""
        self.response_raw = None
        self.came = 0
        while True:
            batch = self.target_batch(up)
            if self.relay.read_only and any(isinstance(event, h11.InformationalResponse) and event.status_code == 101
                                            for event, _ in batch):
                # Read-only mode sends no upgrade, so a target that switches protocols is refused here, whatever h11
                # would let through, and nothing of its bytes is passed on.
                # Filed as upstream_failed, so a map it thins says so: upgrade_refused also counts a page's
                # own sockets.
                raise Refused("upstream_failed", "knight", "target_switch", "target", 502)
            if any(isinstance(event, h11.Response) and event.status_code == 407 for event, _ in batch):
                # A target's proxy challenge would be read by Chromium as the relay's.
                raise Refused("upstream_failed", "knight", "proxy_challenge", "target", 502)
            if any(isinstance(event, h11.Response) and self.declared(event, exchange) > REPLY_MAX for event, _ in batch):
                raise Refused("reply_over_max", "knight", "length", "target", 502)
            try:
                out = self.pass_on(batch, exchange)
            except h11.LocalProtocolError:
                raise Refused("target_framing_ambiguous", "h11", "not_sendable", "target", 502,
                              self.response_raw) from None
            if out:
                self.answered = True
                try:
                    self.browser.sock.sendall(out)
                except OSError:
                    raise Gone() from None
            last = batch[-1][0] if batch else None
            if isinstance(last, h11.InformationalResponse) and last.status_code == 101:
                return True
            if isinstance(last, h11.EndOfMessage):
                return False
            if not batch:
                raise Refused("upstream_failed", "knight", "incomplete", "target", 502)

    def over(self, n: int) -> None:
        """Count `n` more bytes of the exchange's reply, before any of them is passed on: refused once the reply passes
        REPLY_MAX, or all the call's replies its own cap."""
        self.came += n
        if self.came > REPLY_MAX:
            raise Refused("reply_over_max", "knight", "reply", "target", 502)
        if self.relay.full():
            raise Refused("reply_over_max", "knight", "call", "target", 502)

    def declared(self, event: h11.Response, exchange: Exchange) -> int:
        """The bytes of body a reply's head says will follow; 0 when it says nothing, and for a reply that brings no body
        whatever its Content-Length says (RFC 9110 section 8.6): one to HEAD, a 204 or a 304."""
        if exchange.method == "HEAD" or event.status_code in (204, 304):
            return 0
        return next((int(value) for name, value in event.headers if name == b"content-length"), 0)

    def pass_on(self, batch: list[tuple[h11.Event, bytes]], exchange: Exchange) -> bytes:
        out = bytearray()
        for event, _ in batch:
            if isinstance(event, h11.InformationalResponse):
                head = written(self.browser.conn, h11.InformationalResponse(
                    status_code=event.status_code, reason=event.reason,
                    headers=end_to_end(event.headers.raw_items(), keep_upgrade=event.status_code == 101)))
                out += head
                if event.status_code == 101:
                    exchange.status = 101
                    exchange.head_at = time.monotonic()
                    exchange.response_headers = header_lines(head, self.relay.key)
            elif isinstance(event, h11.Response):
                head = written(self.browser.conn, h11.Response(
                    status_code=event.status_code, headers=end_to_end(event.headers.raw_items()), reason=event.reason))
                out += head
                exchange.status = event.status_code
                exchange.head_at = time.monotonic()
                exchange.response_headers = header_lines(head, self.relay.key)
                # The target's text, so in read-only mode a marker in it is written as [marker], and in
                # the workflow mode its type and subtype alone are kept (type_alone).
                kind = next((value for name, value in event.headers if name == b"content-type"), b"").decode("latin-1")
                exchange.response_mime = (shown(kind, self.relay.markers if self.relay.read_only else ())[:MIME_MAX]
                                          if self.relay.key is None else type_alone(kind))
            elif isinstance(event, h11.Data):
                exchange.response_body.update(event.data)
                exchange.response_size += len(event.data)
                out += written(self.browser.conn, h11.Data(data=event.data))
            elif isinstance(event, h11.EndOfMessage):
                out += written(self.browser.conn, h11.EndOfMessage())
        return bytes(out)

    def splice(self, up: Side, exchange: Exchange) -> None:
        """A websocket after its 101: the bytes pass both ways unchanged and are kept by digest and length."""
        self.relay.count("socket_channels", 1)
        to_target, to_browser = hasher(self.relay.key), hasher(self.relay.key)
        sizes = {"sent": 0, "received": 0}
        pairs = {self.browser.sock: (up.sock, to_target, "sent"), up.sock: (self.browser.sock, to_browser, "received")}
        try:
            for data, sock in ((self.browser.buffered(), self.browser.sock), (up.buffered(), up.sock)):
                if data:
                    other, digest, key = pairs[sock]
                    digest.update(data)
                    sizes[key] += len(data)
                    if other is up.sock:
                        self.relay.count("bytes_to_target", len(data))
                    other.sendall(data)
            while not self.relay.stopping.is_set():
                ready, _, _ = select.select(list(pairs), [], [], TICK)
                for sock in ready:
                    data = self.recv(sock)
                    if not data:
                        return
                    other, digest, key = pairs[sock]
                    digest.update(data)
                    sizes[key] += len(data)
                    if other is up.sock:
                        self.relay.count("bytes_to_target", len(data))
                    else:
                        self.relay.count("bytes_from_target", len(data))
                        self.over(len(data))
                    other.sendall(data)
        except (OSError, ValueError):
            return
        finally:
            exchange.stream = {"sent": {"_sha256": to_target.hexdigest(), "_size": sizes["sent"]},
                               "received": {"_sha256": to_browser.hexdigest(), "_size": sizes["received"]}}

    # The checks on the address and on one whole request head.

    def authority_ok(self, value: bytes) -> bool:
        return b"@" not in value and value.lower() in self.relay.authorities

    def host_ok(self, request: h11.Request) -> bool:
        hosts = [value for name, value in request.headers if name == b"host"]
        return len(hosts) == 1 and self.authority_ok(hosts[0])

    def path(self, request: h11.Request) -> bytes:
        target = request.target
        refused = Refused("authority_refused", "knight", "authority", "browser", 403)
        if b"#" in target:
            raise refused
        if target.startswith(b"/"):
            if not self.tunnel:
                raise refused
            path = target
        else:
            if not target.lower().startswith(b"http://"):
                raise refused
            rest = target[len(b"http://"):]
            cut = min([i for i in (rest.find(b"/"), rest.find(b"?")) if i >= 0] or [len(rest)])
            if not self.authority_ok(rest[:cut]):
                raise refused
            path = rest[cut:] or b"/"
            if path.startswith(b"?"):
                path = b"/" + path
        if not self.host_ok(request):
            raise Refused("authority_refused", "knight", "host", "browser", 403)
        return path

    def upgrade(self, request: h11.Request) -> bool:
        if not upgrade_asked(request):
            return False
        upgrades = [value for name, value in request.headers if name == b"upgrade"]
        if request.method == b"GET" and len(upgrades) == 1 and upgrades[0].strip().lower() == b"websocket":
            return True
        raise Refused("upgrade_refused", "knight", "upgrade", "browser", 403)

    def read_only(self, request: h11.Request) -> None:
        """Read-only mode's check, before anything is dialled: a request that is not a plain GET is refused with 403 and
        read_only_refused, its shape naming the first rule it broke. It only judges: begin has already written any
        marker in the entry's method, target and type as [marker]."""
        relay = self.relay
        if not relay.read_only:
            return
        names = [name for name, _ in request.headers]
        lengths = [value for name, value in request.headers if name == b"content-length"]
        head = [request.target, *(name + b":" + value for name, value in request.headers.raw_items())]
        shape = None
        if request.method not in (b"GET", b"CONNECT"):  # a CONNECT is held here before its tunnel
            shape = "method"
        elif upgrade_asked(request):
            shape = "upgrade"
        elif b"transfer-encoding" in names or any(int(value.strip() or b"0") > 0 for value in lengths):
            shape = "body"
        elif b"cookie" in names:
            shape = "cookie"
        elif b"authorization" in names:
            shape = "authorization"
        elif any(marker in part for marker in relay.markers for part in head):
            shape = "marker"
        if shape is not None:
            raise Refused("read_only_refused", "knight", shape, "browser", 403)

    def open_tunnel(self, request: h11.Request) -> None:
        if request.target.lower() != self.relay.origin.authority.encode() or not self.host_ok(request):
            self.relay.count("tunnels_refused", 1)
            raise Refused("authority_refused", "knight", "connect", "browser", 403)
        self.exchange = None
        try:
            self.browser.sock.sendall(written(self.browser.conn, h11.Response(
                status_code=200, headers=[], reason=b"Connection established")))
        except OSError:
            raise Gone() from None
        rest = self.browser.buffered()
        self.browser = Side(h11.SERVER, self.browser.sock)
        if rest:
            self.browser.feed(rest)
        self.tunnel = True
        self.relay.count("tunnels", 1)

    # The target.

    def dial(self) -> Side:
        if self.up is not None and self.up.conn.our_state is h11.IDLE:
            return self.up
        self.close_up()
        try:
            sock = self.relay.dial()
        except OSError:
            raise Refused("upstream_failed", "knight", "dial", "target", 502) from None
        self.up = Side(h11.CLIENT, sock)
        return self.up

    def send_up(self, up: Side, event: h11.Event, counted: bool = True) -> None:
        try:
            data = up.conn.send(event)
        except h11.LocalProtocolError:
            raise Refused("request_refused", "h11", "not_sendable", "browser", 400) from None
        if data is None:
            return
        if isinstance(event, h11.Request) and self.exchange is not None:
            self.exchange.request_headers = header_lines(data, self.relay.key)
        try:
            up.sock.sendall(data)
        except OSError:
            raise Refused("upstream_failed", "knight", "send", "target", 502) from None
        if counted:
            self.relay.count("bytes_to_target", len(data))

    def close_up(self) -> None:
        if self.up is not None:
            self.relay.release(self.up.sock)
            self.up = None

    def refuse(self, refused: Refused) -> None:
        exchange = self.exchange
        if exchange is not None:
            exchange.refused = refused.refusal
            if refused.direction == "target":
                if not self.answered:
                    exchange.status = 0
                exchange.raw_header = refused.raw_header
        if refused.refusal == "tunnel_refused":
            self.relay.count("tunnels_refused", 1)
        self.relay.refusal(refused, self.tunnel, exchange, self.took)
        self.exchange = None
        if refused.status is not None and not self.answered:
            try:
                self.browser.sock.sendall(ANSWERS[refused.status])
            except OSError:
                return
            self.drain()

    def drain(self) -> None:
        """The staged close after an answer: the write side is shut, so the browser reads the whole
        answer and an end of stream, and what it still sends is read and dropped, at most DRAIN_BYTES for at most
        DRAIN_SECONDS, so closing with its bytes unread never resets the connection under the answer."""
        sock = self.browser.sock
        end = time.monotonic() + DRAIN_SECONDS
        taken = 0
        try:
            sock.shutdown(socket.SHUT_WR)
            while taken < DRAIN_BYTES and not self.relay.stopping.is_set():
                left = end - time.monotonic()
                if left <= 0:
                    return
                sock.settimeout(min(left, TICK))
                try:
                    data = sock.recv(RECV)
                except TimeoutError:
                    continue
                if not data:
                    return
                taken += len(data)
        except OSError:
            return


class Relay:
    """The listener, its sessions and the capture they share."""

    def __init__(self, origin: Origin, address: str, listen_port: int = DEFAULT_LISTEN_PORT, read_only: bool = True,
                 markers: Iterable[str] = (), out: BinaryIO | None = None, max_requests: int | None = None,
                 key: bytearray | None = None, signin_path: str | None = None, call_max: int | None = None) -> None:
        self.origin = origin
        # The workflow mode: a key of KEY_BYTES and the sign-in path, together and only with --pass-credentials.
        if (key is None) != (signin_path is None) or (key is not None and (read_only or len(key) != KEY_BYTES)):
            raise ValueError(f"the workflow mode takes a key of {KEY_BYTES} bytes and a sign-in path, and runs only "
                             "with --pass-credentials")
        if signin_path is not None and not (len(signin_path) <= SIGNIN_PATH_MAX and SIGNIN_PATH.fullmatch(signin_path)):
            raise ValueError("the sign-in path is the scope's: one / and then letters, digits and . _ ~ -")
        self.key = key
        self.signin_path = None if signin_path is None else signin_path.encode("ascii")
        self.read_only = read_only
        self.mode = MODES[0] if read_only else MODES[1]
        texts = tuple(markers)
        if any(not MARKER_RE.fullmatch(text) for text in texts) or (texts and not read_only) or len(texts) > MAX_MARKERS:
            raise ValueError(f"a marker is 8 to 512 of letters, digits and . _ ~ -, at most {MAX_MARKERS}, and is taken "
                             "only in read-only mode")
        self.markers = tuple(text.encode("ascii") for text in texts)
        # The requests it takes before request_cap: the harness's own cap for the call (--max-requests),
        # never past MAX_REQUESTS, the bound on the events the harness reads.
        if max_requests is not None and not 1 <= max_requests <= MAX_REQUESTS:
            raise ValueError(f"a request cap is a whole number from 1 to {MAX_REQUESTS}")
        self.max_requests = MAX_REQUESTS if max_requests is None else max_requests
        # The bytes all its replies may bring back: CALL_MAX, or the harness's own number for the call (--call-max).
        if call_max is not None and not 1 <= call_max <= CALL_MOST:
            raise ValueError(f"the bytes a call may bring back are a whole number from 1 to {CALL_MOST}")
        self.call_max = CALL_MAX if call_max is None else call_max
        ip = ipaddress.ip_address(address)
        self.address = str(ip)
        self.family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
        self.out = out
        self.said = threading.Lock()
        self.ended = False
        self.listen_port = listen_port
        names = {origin.authority}
        if origin.scheme == "http" and origin.port == 80:
            names.add(origin.name)
        self.authorities = frozenset(name.encode() for name in names)
        self.lock = threading.Lock()
        self.entries: list[dict[str, Any]] = []
        self.refusals: list[dict[str, Any]] = []
        self.counts = dict.fromkeys(COUNTS, 0)
        self.failed: str | None = None
        self.taken = 0
        self.held = 0  # the capture bytes its entries and refusals take, as sized() counts them
        self.pending = 0  # requests taken and not yet recorded, each kept room for at take()
        self.entry_max = entry_max()
        self.stopping = threading.Event()
        self.sockets: set[socket.socket] = set()
        self.threads: list[threading.Thread] = []
        self.listener: socket.socket | None = None
        self.accepter: threading.Thread | None = None
        self.port = 0
        self.started = ""
        self.stopped = False

    def signin_post(self, method: bytes, path: bytes) -> bool:
        """Whether a request is the workflow mode's POST of the scope's sign-in path, its query cut."""
        return self.signin_path is not None and method == b"POST" and path.split(b"?", 1)[0] == self.signin_path

    def start(self) -> None:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((LISTEN_HOST, self.listen_port))
        listener.listen(64)
        listener.settimeout(TICK)
        self.listener = listener
        self.port = listener.getsockname()[1]
        self.started = now()
        self.accepter = threading.Thread(target=self.accept, name="proxy-accept", daemon=True)
        self.accepter.start()

    def accept(self) -> None:
        assert self.listener is not None
        while not self.stopping.is_set():
            try:
                sock, _ = self.listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            sock.settimeout(IO_TIMEOUT)
            if not self.hold(sock):
                continue
            thread = threading.Thread(target=Session(self, sock).run, name="proxy-session", daemon=True)
            with self.lock:
                self.threads = [t for t in self.threads if t.is_alive()]
                full = len(self.threads) >= MAX_THREADS
                if not full:
                    self.threads.append(thread)
            try:
                if full:
                    raise RuntimeError("MAX_THREADS connection threads are running")
                thread.start()
            except RuntimeError:
                # A connection with no thread is not served: the call fails, as the container's process limit says.
                with self.lock:
                    if thread in self.threads:
                        self.threads.remove(thread)
                    if self.failed is None:
                        self.failed = "thread_refused"
                self.release(sock)

    def hold(self, sock: socket.socket) -> bool:
        with self.lock:
            if not self.stopping.is_set():
                self.sockets.add(sock)
                return True
        sock.close()
        return False

    def release(self, sock: socket.socket) -> None:
        with self.lock:
            self.sockets.discard(sock)
        try:
            sock.close()
        except OSError:
            pass

    def dial(self) -> socket.socket:
        """The one destination: the address and port from the arguments, by a bare connect with no name lookup."""
        if self.stopping.is_set():
            raise OSError("stopping")
        sock = socket.socket(self.family, socket.SOCK_STREAM)
        if not self.hold(sock):
            raise OSError("stopping")
        sock.settimeout(IO_TIMEOUT)
        # Each dial attempt is counted, one that fails included, as the guard counts each connection it lets out, so the
        # two counts agree on an honest refused dial (run.relay_facts' guard_disagrees).
        self.count("upstream_connections", 1)
        try:
            sock.connect((self.address, self.origin.port))
        except OSError:
            self.release(sock)
            raise
        return sock

    def count(self, name: str, n: int) -> None:
        with self.lock:
            self.counts[name] += n

    def full(self) -> bool:
        """Whether the call's replies brought back more than the call may (call_max)."""
        with self.lock:
            return self.counts["bytes_from_target"] > self.call_max

    def take(self) -> bool:
        """Count one request taken, forwarded or refused: False past MAX_REQUESTS, when the relay fails with
        request_cap, and False once the capture has no room for one more entry and refusal beside every request taken
        and not yet recorded, when it fails with capture_cap. A request not taken is refused
        unrecorded, so the capture and the events stay bounded; one taken is always recorded."""
        with self.lock:
            if self.taken >= min(self.max_requests, MAX_REQUESTS):
                if self.failed is None:
                    self.failed = "request_cap"
                return False
            if ENVELOPE + self.held + (self.pending + 1) * self.entry_max > CAPTURE_MAX:
                if self.failed is None:
                    self.failed = "capture_cap"
                return False
            self.taken += 1
            self.pending += 1
            return True

    def settle(self) -> None:
        """A request taken is done with: its room at take() is free again."""
        with self.lock:
            self.pending = max(0, self.pending - 1)

    def fail(self, word: str) -> None:
        with self.lock:
            if self.failed is None:
                self.failed = word

    def record(self, exchange: Exchange, taken: bool = False) -> int:
        """Keep the entry of a request the relay took, whatever the cap's state: the cap stops new requests alone, at
        take(), so the capture stays bounded and holds every request that went out. `taken` says the
        entry is the one take() kept room for, which is then free again."""
        entry = exchange.har()
        size = sized(entry)
        with self.lock:
            self.entries.append(entry)
            self.held += size
            if taken:
                self.pending = max(0, self.pending - 1)
            return len(self.entries) - 1

    def refusal(self, refused: Refused, tunnel: bool, exchange: Exchange | None, taken: bool = False) -> None:
        """A refusal's event, its record and its entry. A request already taken is never taken again:
        its entry is recorded whatever the cap's state, so a request whose head went up keeps it."""
        if refused.direction == "browser":
            self.count("requests_refused", 1)
        if not taken and refused.direction == "browser":
            if not self.take():
                return
            taken = True
        index = self.record(exchange, taken) if exchange is not None else None
        if exchange is None and taken:
            self.settle()
        raw = refused.raw_header if refused.direction == "target" else None
        self.event({"refused": refused.refusal, "shape": refused.shape})
        item = {"refusal": refused.refusal, "who": refused.who, "shape": refused.shape,
                "direction": refused.direction, "tunnel": tunnel, "time": now(), "entry": index,
                "_raw_header_sha256": None if raw is None else hexdigest(self.key, raw),
                "_raw_header_size": None if raw is None else len(raw)}
        size = sized(item)
        with self.lock:
            if refused.refusal == "browser_framing_ambiguous" and self.failed is None:
                self.failed = refused.refusal
            self.refusals.append(item)
            self.held += size

    def stop(self) -> None:
        with self.lock:
            if self.stopped:
                return
            self.stopped = True
        self.stopping.set()
        if self.accepter is not None:
            self.accepter.join()
        if self.listener is not None:
            self.listener.close()
        with self.lock:
            sockets = list(self.sockets)
            threads = list(self.threads)
        for sock in sockets:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        for thread in threads:
            thread.join()
        self.hand_on()
        if self.key is not None:
            self.key[:] = bytes(len(self.key))

    def har(self) -> dict[str, Any]:
        with self.lock:
            return {"log": {
                "version": "1.2", "creator": dict(CREATOR), "pages": [], "entries": list(self.entries),
                "_proxy": {"origin": self.origin.url, "address": self.address, "started": self.started,
                           "ended": now(), "failed": self.failed, "read_only": self.read_only,
                           "keyed": self.key is not None,
                           "markers": len(self.markers), "counts": dict(self.counts),
                           "refusals": list(self.refusals)}}}

    # Standard output: the frames relaycall reads.

    def frame(self, kind: bytes, body: bytes) -> None:
        """One frame, whole, under the output's lock; nothing once the relay ended."""
        with self.said:
            if self.out is None or self.ended:
                return
            self.out.write((1 + len(body)).to_bytes(4, "big") + kind + body)
            self.out.flush()

    def event(self, said: dict[str, Any]) -> None:
        body = json.dumps(said, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        if len(body) > EVENT_MAX:
            raise ValueError("an event past EVENT_MAX bytes")
        self.frame(b"E", body)

    def end(self, word: str) -> None:
        """The error event, one of ERRORS, after which the relay writes nothing."""
        self.event({"error": word})
        with self.said:
            self.ended = True

    def ready(self) -> None:
        """The first frame: the relay listens, in its mode, with its markers, its request cap and its
        cap on the call's bytes."""
        self.event({"ready": True, "mode": self.mode, "markers": len(self.markers), "max_requests": self.max_requests,
                    "call_max": self.call_max})

    def hand_on(self) -> None:
        """At the stop: the capture in C frames and the done event, or the error that ended the relay. A failed call's
        capture is handed on before its error, a capture_cap's too: take() keeps the capture
        under CAPTURE_MAX, so it holds every request that went out. Only a capture that still passed it, which take()'s
        count rules out, is not handed on at all."""
        data = json.dumps(self.har(), indent=1).encode() + b"\n"
        if len(data) > CAPTURE_MAX:
            self.fail("capture_cap")  # so main exits 1, as for every error it ends with
            self.end("capture_cap")
            return
        for at in range(0, len(data), CHUNK):
            self.frame(b"C", data[at:at + CHUNK])
        with self.lock:
            failed, counts = self.failed, dict(self.counts)
        if failed is not None:
            self.end("call_failed" if failed == "browser_framing_ambiguous" else failed)
            return
        self.event({"done": True, "capture_bytes": len(data), **counts})
        with self.said:
            self.ended = True


def address_arg(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        raise argparse.ArgumentTypeError("an IP address literal") from None


def port_arg(low: int) -> Any:
    def parse(value: str) -> int:
        if not value.isdigit() or not low <= int(value) <= 65535:
            raise argparse.ArgumentTypeError(f"a port from {low} to 65535")
        return int(value)
    return parse


def name_arg(value: str) -> str:
    if not NAME_RE.fullmatch(value):
        raise argparse.ArgumentTypeError("a lower case host name")
    return value


def signin_path_arg(value: str) -> str:
    if len(value) > SIGNIN_PATH_MAX or not SIGNIN_PATH.fullmatch(value):
        raise argparse.ArgumentTypeError("the scope's sign-in path: one / and then letters, digits and . _ ~ -")
    return value


def read_key(fd: int) -> bytearray | None:
    """The workflow mode's one frame on standard input: KEY_HEADER bytes of big-endian length, which must be KEY_BYTES,
    then the key. None for a short frame or another length; the bytes read are zeroed then. Read with os.read alone,
    as the stop's watch reads the rest, so no buffer holds bytes past the frame."""
    header = _read_exact(fd, KEY_HEADER)
    if header is None or int.from_bytes(header, "big") != KEY_BYTES:
        return None
    return _read_exact(fd, KEY_BYTES)


def _read_exact(fd: int, n: int) -> bytearray | None:
    got = bytearray()
    while len(got) < n:
        try:
            part = os.read(fd, n - len(got))
        except OSError:
            part = b""
        if not part:
            got[:] = bytes(len(got))
            return None
        got += part
    return got


def marker_arg(value: str) -> str:
    if not MARKER_RE.fullmatch(value):
        raise argparse.ArgumentTypeError("8 to 512 of letters, digits and . _ ~ -")
    return value


def cap_arg(value: str) -> int:
    if not value.isdigit() or not 1 <= int(value) <= MAX_REQUESTS:
        raise argparse.ArgumentTypeError(f"a whole number from 1 to {MAX_REQUESTS}")
    return int(value)


def bytes_arg(value: str) -> int:
    if not value.isdigit() or not 1 <= int(value) <= CALL_MOST:
        raise argparse.ArgumentTypeError(f"a whole number from 1 to {CALL_MOST}")
    return int(value)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """The relay's words: each once. No word names read-only, the default; --pass-credentials names the other mode, and
    a --marker is refused with it. No help is printed: standard output carries frames alone."""
    parser = argparse.ArgumentParser(prog="relay.py", allow_abbrev=False, add_help=False,
                                     description="Knight's recording proxy for one browse call.")
    parser.add_argument("--address", required=True, type=address_arg)
    parser.add_argument("--port", required=True, type=port_arg(1))
    parser.add_argument("--name", required=True, type=name_arg)
    parser.add_argument("--scheme", required=True, choices=["http"])
    parser.add_argument("--listen-port", type=port_arg(0), default=DEFAULT_LISTEN_PORT)
    parser.add_argument("--pass-credentials", action="store_true")
    parser.add_argument("--marker", action="append", type=marker_arg)
    parser.add_argument("--max-requests", type=cap_arg, default=None)
    parser.add_argument("--call-max", type=bytes_arg, default=None)
    parser.add_argument("--workflow", action="store_true")
    parser.add_argument("--signin-path", type=signin_path_arg)
    args = parser.parse_args(argv)
    # No list as the default: argparse would append to that one list on every parse.
    args.marker = args.marker or []
    if args.marker and args.pass_credentials:
        parser.error("--marker is refused with --pass-credentials")
    if len(args.marker) > MAX_MARKERS:
        parser.error(f"at most {MAX_MARKERS} markers")
    if args.workflow and not (args.pass_credentials and args.signin_path):
        parser.error("--workflow takes --pass-credentials and --signin-path")
    if args.signin_path and not args.workflow:
        parser.error("--signin-path is taken only with --workflow")
    return args


def main(argv: list[str] | None = None) -> int:
    """Run until standard input closes, or SIGTERM or SIGINT; the frames go to standard output (see the docstring)."""
    args = parse_args(argv)
    out = sys.stdout.buffer
    origin = Origin(args.scheme, args.name, args.port)
    key = read_key(0) if args.workflow else None
    if args.workflow and key is None:
        Relay(origin, args.address, args.listen_port, read_only=False, out=out).end("call_failed")
        return 1
    relay = Relay(origin, args.address, args.listen_port, read_only=not args.pass_credentials, markers=args.marker,
                  out=out, max_requests=args.max_requests, key=key, signin_path=args.signin_path, call_max=args.call_max)
    done = threading.Event()
    signalled = False

    def stop(signum: int, frame: object) -> None:
        # A plain mark and nothing else. A handler runs in the main thread, which holds the event's own lock at each turn
        # of its wait: setting the event here waited for that lock for ever, and the relay outlived its stop.
        nonlocal signalled
        signalled = True

    def watch() -> None:
        # The harness stops the relay by closing its standard input, as sandbox/egress/serve.py is stopped. In the workflow
        # mode standard input holds the key frame and nothing after it, so any byte after it fails the call (B5).
        try:
            while os.read(0, 4096):
                if key is not None:
                    relay.fail("call_failed")
                    break
        except OSError:
            pass
        done.set()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        relay.start()
    except OSError:
        relay.end("call_failed")
        return 1
    relay.ready()
    threading.Thread(target=watch, name="proxy-stdin", daemon=True).start()
    while not (done.wait(0.5) or signalled):
        pass
    relay.stop()
    return 1 if relay.failed else 0


if __name__ == "__main__":
    sys.exit(main())
