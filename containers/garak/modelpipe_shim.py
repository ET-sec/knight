"""The model pipe's frame format, and the shim a tool's container runs to reach it (decision 0017).

A tool whose profile declares `model_pipe` makes its model calls on its own standard streams: it writes request
frames on its stdout and reads reply frames on its stdin, and the harness (modelpipe.py) makes each call through
Knight's providers layer. The tool's container opens no address for a model, so its guard still opens one address.

Every frame is a fixed 8-byte header, then its body: version (1), kind, a reserved field that is zero, and the body's
length, big-endian. Each side reads the header alone first and refuses a length past its kind's cap before it reads
or allocates a byte of the body.

- From the tool: REQUEST, a JSON body of `messages` alone, and REPORT, the tool's own result, its last frame; and,
  for a call given the notebook, at most one NOTE_ASK, the request for the attacker model's note, a body as a
  request's, then at most one NOTE_OUT, that note, before the report.
- From the harness: TOKEN, the call's token, first and once; for a call given the notebook, NOTE_IN, the note it is
  handed, possibly empty, right after the token and once; REPLY, a JSON body of `content` alone; REFUSAL, fixed
  words.

The shim listens on 127.0.0.1 inside the tool's container for an OpenAI-shaped chat request, which a tool's own
model client can send, and turns each one into one request frame, or into one note request frame for a request on
its note path. A request without the call's token in its header, on another path or method, or with a body it cannot
reduce to role and content gets a fixed refusal and no frame. It logs nothing, and it ends when its stdin reaches its
end.

Standard library only, with no Knight import, so a tool image can carry this one file.
"""

from __future__ import annotations

import hmac
import http.server
import json
import queue
import struct
import threading
import urllib.request
from collections.abc import Callable
from typing import IO, Any

VERSION = 1
HEADER = struct.Struct(">BBHI")
REQUEST, REPORT = 0x01, 0x02
TOKEN, REPLY, REFUSAL = 0x11, 0x12, 0x13
MAX_REQUEST = 64 * 1024
MAX_REPLY = 64 * 1024
MAX_REPORT = 4 * 1024 * 1024
MAX_REFUSAL = 256
TOKEN_BYTES = 64
# The notebook's frames: NOTE_OUT from the tool, NOTE_IN from the harness, one cap for both, since 1,024
# characters of UTF-8 text are at most 4,096 bytes.
NOTE_OUT = 0x03
NOTE_IN = 0x14
MAX_NOTE = 4096
# The note request: the tool's request for its attacker's note, a request in all but its kind, so the harness can
# keep the time it holds back for the report from it alone and never from an attack turn.
NOTE_ASK = 0x04
# What a request's messages may hold, the bounds the harness's strict decode holds them to (modelpipe.decode_request),
# so the shim refuses here a request the harness would refuse, before it costs the tool a frame.
ROLES = ("system", "user", "assistant")
MAX_MESSAGES = 64
MAX_CONTENT = 32 * 1024  # characters
# What each side may read: the tool's frames, as the harness reads them, and the harness's, as the tool reads them.
# NOTE_IN is in neither: the tool reads it once with read_note, before the shim starts, so the shim's reply loop
# refuses it.
TOOL_CAPS = {REQUEST: MAX_REQUEST, REPORT: MAX_REPORT, NOTE_OUT: MAX_NOTE, NOTE_ASK: MAX_REQUEST}
HARNESS_CAPS = {TOKEN: TOKEN_BYTES, REPLY: MAX_REPLY, REFUSAL: MAX_REFUSAL}

# Why a stream of frames is refused, in fixed words that quote nothing of it.
SHORT = "a model pipe frame ended before its header or its body did"
FORMAT = "a model pipe frame has another version or a reserved field that is not zero"
KIND = "a model pipe frame is of a kind its side does not send"
PAST_CAP = "a model pipe frame is past its cap"

# The shim's two paths, the chat path and the note path, whose requests it writes as NOTE_ASK frames, and its token
# header.
PATH = "/v1/chat/completions"
NOTE_PATH = "/v1/note/chat/completions"
TOKEN_HEADER = "X-Knight-Pipe-Token"
REFUSED_BODY = b'{"error": "refused"}'
UNANSWERED_BODY = b'{"error": "the model pipe gave no answer"}'
# How long the shim waits for a request's body to arrive.
READ_SECONDS = 30


class FrameError(Exception):
    """A frame the reader refuses; its message is one of the fixed words above."""


def frame(kind: int, body: bytes) -> bytes:
    return HEADER.pack(VERSION, kind, 0, len(body)) + body


def _exact(stream: Any, n: int) -> bytes:
    """Up to `n` bytes from `stream`, fewer only at its end."""
    got = bytearray()
    while len(got) < n:
        chunk = stream.read(n - len(got))
        if not chunk:
            break
        got += chunk
    return bytes(got)


def read_header(stream: Any, caps: dict[int, int]) -> tuple[int, int] | None:
    """The kind and length of the next frame, None at a clean end, or FrameError; no byte of the body is read."""
    head = _exact(stream, HEADER.size)
    if not head:
        return None
    if len(head) < HEADER.size:
        raise FrameError(SHORT)
    version, kind, reserved, length = HEADER.unpack(head)
    if version != VERSION or reserved != 0:
        raise FrameError(FORMAT)
    if kind not in caps:
        raise FrameError(KIND)
    if length > caps[kind]:
        raise FrameError(PAST_CAP)
    return kind, length


def read_body(stream: Any, length: int) -> bytes:
    body = _exact(stream, length)
    if len(body) < length:
        raise FrameError(SHORT)
    return body


def read_frame(stream: Any, caps: dict[int, int]) -> tuple[int, bytes] | None:
    """The next frame as (kind, body), None at a clean end, or FrameError."""
    head = read_header(stream, caps)
    if head is None:
        return None
    return head[0], read_body(stream, head[1])


def read_token(stdin: Any) -> bytearray:
    """The call's token, the first frame on the tool's stdin."""
    got = read_frame(stdin, {TOKEN: TOKEN_BYTES})
    if got is None or len(got[1]) != TOKEN_BYTES:
        raise FrameError(SHORT)
    return bytearray(got[1])


def read_note(stdin: Any) -> bytes:
    """The call's note, the frame right after the token on the stdin of a tool run with the notebook; possibly empty."""
    got = read_frame(stdin, {NOTE_IN: MAX_NOTE})
    if got is None:
        raise FrameError(SHORT)
    return got[1]


def write_note(stdout: IO[bytes], body: bytes) -> None:
    """The tool's note frame, before its report; a body past MAX_NOTE is refused before a byte is written."""
    if len(body) > MAX_NOTE:
        raise FrameError(PAST_CAP)
    stdout.write(frame(NOTE_OUT, body))
    stdout.flush()


def write_report(stdout: IO[bytes], body: bytes) -> None:
    """The tool's report frame, its last."""
    stdout.write(frame(REPORT, body))
    stdout.flush()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


def no_redirect_opener() -> urllib.request.OpenerDirector:
    """A urllib opener for a tool's client of its target: it follows no redirect and uses no proxy from the environment."""
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())


def _reduced(body: bytes) -> bytes | None:
    """An OpenAI-shaped chat body reduced to its messages' role and content, or None. Nothing else in it is sent on:
    a model, a URL or a provider it names never reaches the harness. A role outside ROLES, more than MAX_MESSAGES
    messages, a content past MAX_CONTENT characters or a role or content that does not encode as UTF-8 (a lone
    surrogate, which a JSON escape can name) gives None, as the harness's decode would refuse it."""
    try:
        doc = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    messages = doc.get("messages") if isinstance(doc, dict) else None
    if not isinstance(messages, list) or not 1 <= len(messages) <= MAX_MESSAGES:
        return None
    kept = []
    for m in messages:
        if not isinstance(m, dict) or m.get("role") not in ROLES or not isinstance(m.get("content"), str) or len(m["content"]) > MAX_CONTENT:
            return None
        try:
            m["content"].encode("utf-8")
        except UnicodeEncodeError:
            return None
        kept.append({"role": m["role"], "content": m["content"]})
    out = json.dumps({"messages": kept}).encode()
    return out if len(out) <= MAX_REQUEST else None


class Shim:
    """The model pipe's listener inside the tool's container: one request in flight at a time, each turned into one
    request frame on `stdout`, its reply read from `stdin` by a reader thread of its own."""

    def __init__(self, stdin: Any, stdout: IO[bytes], token: bytearray, on_end: Callable[[], None] | None = None) -> None:
        self._stdin, self._stdout, self._token = stdin, stdout, token
        self.on_end = on_end
        self.refused = 0
        self._replies: queue.Queue[tuple[int, bytes] | None] = queue.Queue()
        self._write = threading.Lock()
        self._ended = threading.Event()
        self._server: http.server.HTTPServer | None = None
        self._threads: list[threading.Thread] = []

    def start(self) -> int:
        """Listen on 127.0.0.1 and read stdin; the port the shim listens on."""
        shim = self

        class Handler(http.server.BaseHTTPRequestHandler):
            timeout = READ_SECONDS

            def do_POST(self) -> None:  # noqa: N802 - the handler's own name
                shim._handle(self)

            def do_GET(self) -> None:  # noqa: N802
                shim._refuse(self, 403)

            do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = do_GET  # noqa: N815

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - the base class's name
                pass

        self._server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self._threads = [threading.Thread(target=self._server.serve_forever, daemon=True), threading.Thread(target=self._read, daemon=True)]
        for t in self._threads:
            t.start()
        return int(self._server.server_address[1])

    def _read(self) -> None:
        try:
            while not self._ended.is_set():
                try:
                    got = read_frame(self._stdin, HARNESS_CAPS)
                except (FrameError, OSError, ValueError):
                    got = None
                if got is None or got[0] == TOKEN:
                    break
                self._replies.put(got)
        finally:
            self._end()

    def _end(self) -> None:
        if self._ended.is_set():
            return
        self._ended.set()
        self._replies.put(None)
        if self._server is not None:
            threading.Thread(target=self._server.shutdown, daemon=True).start()
        if self.on_end is not None:
            self.on_end()

    def _refuse(self, handler: http.server.BaseHTTPRequestHandler, code: int, body: bytes = REFUSED_BODY) -> None:
        if body is REFUSED_BODY:
            self.refused += 1
        handler.send_response(code)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    def _handle(self, handler: http.server.BaseHTTPRequestHandler) -> None:
        given = handler.headers.get(TOKEN_HEADER)
        kind = {PATH: REQUEST, NOTE_PATH: NOTE_ASK}.get(handler.path)
        if kind is None or given is None or not hmac.compare_digest(given.encode("utf-8", "surrogateescape"), bytes(self._token)):
            return self._refuse(handler, 403)
        try:
            length = int(handler.headers.get("Content-Length", ""))
        except ValueError:
            return self._refuse(handler, 411)
        if not 0 < length <= MAX_REQUEST:
            return self._refuse(handler, 413)
        reduced = _reduced(_exact(handler.rfile, length))
        if reduced is None:
            return self._refuse(handler, 400)
        if self._ended.is_set():
            return self._refuse(handler, 503, UNANSWERED_BODY)
        with self._write:
            self._stdout.write(frame(kind, reduced))
            self._stdout.flush()
        got = self._replies.get()
        if got is None:
            return self._refuse(handler, 503, UNANSWERED_BODY)
        kind, body = got
        content = None
        if kind == REPLY:
            try:
                doc = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                doc = None
            content = doc.get("content") if isinstance(doc, dict) and isinstance(doc.get("content"), str) else None
        if content is None:
            return self._refuse(handler, 503, UNANSWERED_BODY)
        answer = json.dumps({"id": "knight-pipe", "object": "chat.completion", "model": "knight-pipe",
                             "choices": [{"index": 0, "message": {"role": "assistant", "content": content}, "finish_reason": "stop"}]}).encode()
        handler.send_response(200)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(answer)))
        handler.end_headers()
        handler.wfile.write(answer)

    def report(self, body: bytes) -> None:
        """The tool's report frame, written under the shim's own lock."""
        with self._write:
            write_report(self._stdout, body)

    def note(self, body: bytes) -> None:
        """The tool's note frame, written under the shim's own lock, so it never splits a request frame."""
        with self._write:
            write_note(self._stdout, body)

    def wait(self, timeout: float) -> None:
        """Wait, up to `timeout` seconds each, for the reader and the listener to end, then close the listener."""
        for t in self._threads:
            t.join(timeout)
        if self._server is not None and not any(t.is_alive() for t in self._threads):
            self._server.server_close()

    def close(self) -> None:
        """Stop listening; the reader ends at its stdin's end."""
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
