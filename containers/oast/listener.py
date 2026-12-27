#!/usr/local/bin/python
"""Knight's own callback listener: the out-of-band application security testing
(OAST) server for the lab.

It runs on the lab network inside knight-net and waits for the lab
application to call back when a blind weakness is reached. It never reaches out:
it only accepts connections and records what arrived. For every request it
records, one with one of the seven methods it answers, whose request line is three
words and whose head and body, as far as it reads a body, came whole inside its
connection's total deadline, it keeps a fixed, closed record
and nothing the caller wrote: the interaction's index, the protocol word (http),
the method word from a closed set, the call token the request carried in its path if one is there (a UUID
of 8-4-4-4-12 lowercase hexadecimal characters joined by hyphens, else null), the SHA-256 of the raw
request bytes, and the request's length. The raw bytes are written under their
own hash inside this container and nowhere else. The lines are appended to a
file beside them (LOG_NAME), never written to standard output; Knight copies that
file out, seals it as evidence and never copies the raw bytes out, so the hash in a line is the
listener's own figure for bytes Knight does not keep. The record holds no
header, path tail or body the caller controls.

Standard library only, so nothing is installed. The image is pinned by digest
and built locally, the same base the agent probe, the replay tool and the
crawler use. It is never a scan target and holds no operator secret: an
interaction whose token matches no live call is still recorded, and only the
verifier, reading these lines, decides which interaction confirms a finding.
"""
from __future__ import annotations

import hashlib
import http.server
import json
import os
import re
import socket
import threading
import time

# The protocol this listener speaks today. A closed set, so a record never holds a word the caller chose.
PROTOS = ("http",)
# The HTTP methods kept as themselves; method_word gives any other the closed word "other", so no method text the
# caller invented reaches a record. The handler answers only these seven: any other method, lower case included, gets
# the base handler's 501 and no line, so "other" is never written today.
METHODS = ("GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH", "other")
# One header field line as the listener frames it: a field name of token characters, a colon, a value on one line. A
# head with any other line (folded, nameless, a name outside these characters) is read whole but never shares its
# connection with a next request, since what the email package made of it may hide a length.
FIELD = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+:[^\r\n]*\r?\n")
# A Content-Length value the listener frames a body by, as sent after the field's colon: spaces or tabs, then one plain
# non-negative integer of at most 18 digits (so int() never meets its own digit limit), then the line's end.
LENGTH = re.compile(rb"[ \t]*([0-9]{1,18})\r?\n")
# A call token: a canonical UUID, eight, four, four, four and twelve lowercase hexadecimal characters joined by four
# hyphens, the one shape ZAP's callback service plants in each OAST call and the lab fixture echoes in
# the path of its callback. The first such UUID in the path is the token; a request with none is
# recorded with a null token and confirms nothing. Upper case, a missing or extra hyphen, or any other length is not a
# token: the hyphen-free run of 32 is refused too.
UUID = rb"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
TOKEN = re.compile(rb"(?<![0-9a-f-])(" + UUID + rb")(?![0-9a-f-])")
# The most of one request this listener reads before it stops reading. A caller controls the length, so the record
# keeps it bounded; the raw bytes past it are not read.
MAX_REQUEST = 64 * 1024
# The port the listener binds on the lab network. The compose service and the guard both name it; nothing here
# reads it from the caller.
PORT = 8888
# The interaction log's file name, under the evidence folder beside the raw bytes. The listener appends a line to it
# per interaction and writes nothing to standard output: Knight never reads a container's log stream (Semgrep rule
# knight.no-container-logs), and copies this file out with docker cp under its own caps
# (lab.oast_listener_log).
LOG_NAME = "interactions.jsonl"
# How long one connection may sit idle before the listener drops it. A caller that declares a body and never sends
# it would otherwise hold a thread for good, and the container has a process limit.
TIMEOUT_SECONDS = 5
# The total time one request may take, however it trickles: the idle limit above is on each read alone. A reaper
# thread shuts a connection's socket once it passes this.
REQUEST_SECONDS = 10
REAPER_SECONDS = 0.2
# The most handler threads at once, well under the container's process limit (pids_limit 64 in lab/compose.yaml), so
# the health check can always start. A connection past it is closed unread and writes no line.
MAX_HANDLERS = 32
# The most raw bytes the store keeps in all. Past it every interaction still gets its line, with the SHA-256 of its
# bytes, and its raw bytes are not kept: Knight seals the lines and never copies the store out.
RAW_TOTAL_MAX = 16 * 1024 * 1024
# The exit status of a listener whose log line could not be written whole.
LOG_WRITE_FAILED = 70


class _AppendLog:
    """The interaction log: one os.write of a whole line on an O_APPEND descriptor, with no Python buffer, so a line is
    written whole or the process ends. A failed or short write ends the process at once (LOG_WRITE_FAILED): the
    container stops, the harness's read finds no listener, and no line is ever written twice under one index."""

    def __init__(self, path: str) -> None:
        self.fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)

    def write(self, text: str) -> None:
        data = text.encode("utf-8")
        try:
            written = os.write(self.fd, data)
        except OSError:
            written = -1
        if written != len(data):
            os._exit(LOG_WRITE_FAILED)

    def flush(self) -> None:
        return

    def close(self) -> None:
        os.close(self.fd)


def method_word(raw_method: str) -> str:
    """The closed method word for `raw_method`: the method itself when it is one METHODS names, else "other"."""
    return raw_method if raw_method in METHODS else "other"


def token_of(target: bytes) -> str | None:
    """The call token in a request target (its path and query), or None: the first UUID (eight, four, four, four and
    twelve lowercase hexadecimal characters joined by hyphens) that is not part of a longer hexadecimal-and-hyphen run."""
    match = TOKEN.search(target)
    return match.group(1).decode("ascii") if match else None


def record(index: int, raw_method: str, target: bytes, raw: bytes) -> dict[str, object]:
    """The fixed record for one interaction: its index, the protocol and method words, the call token or null, the
    SHA-256 of the raw request bytes, and the request's length. No value the caller wrote reaches it but the token,
    which is kept only in its hexadecimal shape."""
    return {
        "v": 1,
        "index": index,
        "proto": "http",
        "method": method_word(raw_method),
        "token": token_of(target),
        "interaction_sha256": hashlib.sha256(raw).hexdigest(),
        "bytes": len(raw),
    }


class _Handler(http.server.BaseHTTPRequestHandler):
    """One interaction per request. It answers a fixed 200 with no body and writes one record line, so a caller learns
    nothing from the reply and the record holds nothing the caller wrote but the token's hexadecimal shape. A request
    whose line is not three words, or one the reaper shut or past its total deadline when it is checked just ahead of
    the write, gets no reply and no line, as does one a close cut short: a request line with no line feed,
    a head with no blank line after it, or a body shorter than the part of one plain Content-Length the listener reads,
    and one whose head passes 64 KiB in all; a head line over 64 KiB, or more than 100 head lines, gets the base
    handler's 431 and no line. A request whose body the listener did not read to its end by one plain Content-Length, or whose head holds a line
    that is not a plain field, still writes its line, and then its connection is closed."""

    protocol_version = "HTTP/1.1"
    # socketserver sets this on the connection's socket, and the base handler ends a request that times out.
    timeout = TIMEOUT_SECONDS

    def setup(self) -> None:
        super().setup()
        self.rfile = _Reader(self.rfile)  # type: ignore[assignment]
        self.server.watch(self.connection)  # type: ignore[attr-defined]

    def finish(self) -> None:
        self.server.unwatch(self.connection)  # type: ignore[attr-defined]
        super().finish()

    # A caller cannot steer the server log, since the base handler's log goes nowhere.
    def log_message(self, *args: object) -> None:  # noqa: D401 - silence the base handler's stderr log
        return

    def parse_request(self) -> bool:
        """Refuse a request line that is not exactly three words (method, target, version) with no reply, closing the
        connection, before the base handler parses it. The base handler takes a two-word line that starts
        with GET as an HTTP/0.9 GET, and what it does then rests on the Python version: on 3.12.16 it wrote a line for
        such a request, a trickled line the reaper cut to "GET /s" included (main's unit run 46729480395), and on the
        image's 3.15.2 it raised before the write. Deciding here gives the same result on both, the versions this was
        run on. A line over 64 KiB never reaches this: the base handler answers it 414 first, and it writes no line.

        A request a close cut short is refused the same way: a request line with no line feed, before the
        base handler could answer a cut version with a 400, and, once the base handler has read the head, a head that
        the end of the stream ended instead of a blank line. Either close may be the caller's or the reaper's. A cut head
        that asks for Expect: 100-continue is refused in handle_expect_100, before the base handler's interim 100. A
        head past MAX_REQUEST in all is read no further and refused the same way (_Reader). A head line over 64 KiB, or
        more than 100 head lines, gets the base handler's fixed 431 instead, and no line."""
        words = str(self.raw_requestline, "iso-8859-1").rstrip("\r\n").split()
        if len(words) != 3 or not self.raw_requestline.endswith(b"\n"):
            self.close_connection = True
            return False
        self.rfile.start()  # type: ignore[attr-defined]
        if not super().parse_request():
            return False
        return self._head_whole()

    def _head_whole(self) -> bool:
        """Whether the head the base handler just read ended with its blank line; if not, the connection is closed."""
        if self.rfile.lines[-1:] in ([b"\r\n"], [b"\n"]):  # type: ignore[attr-defined]
            return True
        self.close_connection = True
        return False

    def handle_expect_100(self) -> bool:
        """Send the interim 100 only for a head that ended whole: the base handler sends it while it parses."""
        return self._head_whole() and super().handle_expect_100()

    def _seen(self) -> None:
        raw, whole, keep_alive = self._read()
        # The record is made first, with no index: the server gives the index as it writes the line.
        line = record(0, self.command, self.path.encode("latin-1", "replace"), raw)
        # A request the reaper shut, or one past its total deadline, writes no line and gets no reply: the
        # bytes read after a shut are what was cut, and a request is only kept inside its deadline. A body a close cut
        # short is not whole and is refused the same way.
        if self.server.expired(self.connection) or not whole:  # type: ignore[attr-defined]
            self.close_connection = True
            return
        self.server.write(line, raw)
        self.send_response(200)
        self.send_header("Content-Length", "0")
        if not keep_alive:
            # Bytes the listener did not read as this request's body are never read as a next request.
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()

    do_GET = do_POST = do_HEAD = do_PUT = do_DELETE = do_OPTIONS = do_PATCH = _seen

    def _read(self) -> tuple[bytes, bool, bool]:
        """Read the body and give the request's raw bytes (its line, head and body, up to MAX_REQUEST) and two answers.
        The body is read by one plain declared length, capped, so a caller cannot make the listener read
        without bound.

        Whole: the body is as long as the read asked for, the part of the declared length under the cap. Keep alive:
        every byte after the head that belongs to this request was read as its body, so the connection may carry a
        next one: no Transfer-Encoding; at most one Content-Length, a plain non-negative integer, and no body past the
        cap; a request with no Content-Length is a GET or a HEAD; and every head line is a plain field (FIELD).

        The framing is taken from the head lines as sent, never from the email package's reading of them:
        a Content-Length or Transfer-Encoding field is a line whose name before the colon is that word in any case, and
        only one Content-Length line that LENGTH takes whole frames a body. On 3.12.16, 3.14.4 and the image's 3.15.2 the
        package read every plain field line as one field, so this changes nothing there; it keeps the framing from
        resting on that. A head that is not all plain fields reads differently, and still closes: a length the package
        lost after an odd name now frames the body, and a length the package found after a bare carriage return inside
        a line (the package splits there, the listener does not) frames none. The reader's count starts again as the request ends, so a head near the cap leaves the next
        request line readable."""
        # The head as it was sent, its request line and every head line the reader gave, never the email package's
        # rewrite of it: that raised on a header name outside ASCII, or a value holding a vertical tab, and the callback
        # was lost.
        lines: list[bytes] = self.rfile.lines  # type: ignore[attr-defined]
        head = self.raw_requestline + b"".join(lines)
        named = [line.partition(b":") for line in lines[:-1]]
        lengths = [value for name, _, value in named if name.lower() == b"content-length"]
        chunked = any(name.lower() == b"transfer-encoding" for name, _, _ in named)
        plain = LENGTH.fullmatch(lengths[0]) if len(lengths) == 1 else None
        length = int(plain.group(1)) if plain else 0
        want = max(0, min(length, MAX_REQUEST - len(head)))
        body = self.rfile.read(want)
        fields = all(FIELD.fullmatch(line) for line in lines[:-1])
        keep_alive = (not chunked and want == length and fields
                      and (plain is not None or (not lengths and self.command in ("GET", "HEAD"))))
        self.rfile.start()  # type: ignore[attr-defined]
        return (head + body)[:MAX_REQUEST], len(body) == want, keep_alive


class _Reader:
    """A connection's reader that keeps the lines it gave since the handler last started a head. The base
    handler reads a head up to a blank line or the end of the stream alike, so its last line tells a head that ended
    whole from one a close cut short, and its lines are the head as sent, before the email package parses them.
    Everything else is the wrapped reader's. Once the lines of one head pass MAX_REQUEST in all, it reads no further
    and gives the end of the stream, so the head is refused as cut short. It starts again when a request ends and when
    its head begins, so what it holds of one request is at most the request line (up to 64 KiB, kept by the base
    handler too), MAX_REQUEST of head lines and one more line of up to 64 KiB, not the base handler's 100 lines of
    64 KiB."""

    def __init__(self, inner: object) -> None:
        self._inner = inner
        self.lines: list[bytes] = []
        self.size = 0

    def start(self) -> None:
        """Begin a head: forget the lines of the last one."""
        self.lines, self.size = [], 0

    def readline(self, *args: int) -> bytes:
        line: bytes = b"" if self.size >= MAX_REQUEST else self._inner.readline(*args)  # type: ignore[attr-defined]
        self.lines.append(line)
        self.size += len(line)
        return line

    def __getattr__(self, name: str) -> object:
        return getattr(self._inner, name)


class _Server(http.server.ThreadingHTTPServer):
    """The listening server, keeping one monotonic index and writing each record as a JSON line to the interaction log
    and the raw bytes under their hash. One hold of the lock gives the index and writes the line, so concurrent
    callbacks never share an index, never interleave a line, and are never written out of the order of their indexes:
    the harness refuses a log whose line holds an index that is not its position, and a log is never rewritten."""

    daemon_threads = True
    _raw_total = 0

    def __init__(self, address: tuple[str, int], evidence: str) -> None:
        self._lock = threading.Lock()
        self._index = 0
        self._raw_dir = os.path.join(evidence, "raw")
        os.makedirs(self._raw_dir, exist_ok=True)
        # Opened to append, so a log is never rewritten: a listener started again in place writes index 0 after its
        # earlier lines, and the harness refuses that log as out of order. Opened before the port is bound, so the
        # compose health check, which connects to the port, never passes while the file does not exist.
        self._log = _AppendLog(os.path.join(evidence, LOG_NAME))
        # What the raw store already holds, so a listener started again in place keeps to the one total.
        self._raw_total = sum(os.path.getsize(os.path.join(self._raw_dir, name)) for name in os.listdir(self._raw_dir)
                              if not name.endswith(".partial"))
        self._handlers = threading.BoundedSemaphore(MAX_HANDLERS)
        self._deadlines: dict[socket.socket, float] = {}
        # The sockets the reaper shut, marked under the deadlines lock as it shuts them, so their handlers write no line.
        self._cut: set[socket.socket] = set()
        self._deadlines_lock = threading.Lock()
        # Set by server_close, so the reaper ends with its server: a reaper left running reads the clock for
        # the rest of the process, and a test that swaps the clock out then finds it used up.
        self._closed = threading.Event()
        self._reaper: threading.Thread | None = None
        super().__init__(address, _Handler)
        self._reaper = threading.Thread(target=self._reap, daemon=True)
        self._reaper.start()

    def server_close(self) -> None:
        """Close the socket and end the reaper, waiting for it, so it reads the clock no more once this returns, then mark
        and shut every connection still watched, as the reaper would, and watch() does the same for a handler that
        starts later: a handler still reading, or making its record, writes no line once the close has run, and a
        trickling caller is cut at the close. A handler already past its check of the mark, inside its
        write, still writes that one line, as it would past the reaper's shut. The base server also calls this when the
        bind fails, before the reaper exists."""
        self._closed.set()
        if self._reaper is not None:
            self._reaper.join()
        with self._deadlines_lock:
            for sock in self._deadlines:
                self._cut.add(sock)
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
        super().server_close()

    def process_request(self, request: object, client_address: object) -> None:
        """Hand the connection to a handler thread while fewer than MAX_HANDLERS run; past that, close it unread."""
        if not self._handlers.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._handlers.release()
            raise

    def process_request_thread(self, request: object, client_address: object) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._handlers.release()

    def watch(self, sock: socket.socket) -> None:
        """Give one connection its total deadline, REQUEST_SECONDS from now. It runs once, as the connection's handler
        starts, so every request a kept-alive connection carries shares that one deadline. A connection whose handler
        starts after server_close began is marked and shut at once, since neither the close's sweep nor the reaper will
        reach it: the close sets its flag before it takes this lock, so every watch is either swept or sees the flag."""
        with self._deadlines_lock:
            self._deadlines[sock] = time.monotonic() + REQUEST_SECONDS
            if self._closed.is_set():
                self._cut.add(sock)
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def unwatch(self, sock: socket.socket) -> None:
        with self._deadlines_lock:
            self._deadlines.pop(sock, None)
            self._cut.discard(sock)

    def expired(self, sock: socket.socket) -> bool:
        """Whether the request on `sock` may no longer write a line: the reaper shut it, or its total deadline has passed.
        A socket not watched has no deadline and counts as expired. On the monotonic clock a socket the reaper marked is
        always past its deadline too, so the deadline alone decides today; the mark is kept so that a shut
        socket stays refused whatever later moves a deadline."""
        with self._deadlines_lock:
            deadline = self._deadlines.get(sock)
            return sock in self._cut or deadline is None or deadline <= time.monotonic()

    def _reap(self) -> None:
        """Shut the socket of every request past its total deadline, so its handler's read ends and its thread is freed.
        Each is marked and shut under the deadlines lock, so a handler that reads the mark sees every shut made before
        its read, and a socket its handler has unwatched is never shut. It ends once the server is closed."""
        while not self._closed.wait(REAPER_SECONDS):
            now = time.monotonic()
            with self._deadlines_lock:
                for sock, deadline in self._deadlines.items():
                    if deadline <= now and sock not in self._cut:
                        self._cut.add(sock)
                        try:
                            sock.shutdown(socket.SHUT_RDWR)
                        except OSError:
                            pass

    def handle_error(self, request: object, client_address: object) -> None:
        """Nothing is written for a connection that failed: the base server would print a traceback to stderr. So a
        caller that resets its connection leaves no line and no gap in the log, and the log stays readable."""
        return

    def write(self, line: dict[str, object], raw: bytes) -> None:
        """Give `line` the next index and write it, with the raw bytes under their hash, all under one hold of the lock.
        The index moves on only once the line is written: raw bytes that cannot be stored write no line and use no
        index, and a line that cannot be written whole ends the process (_AppendLog). The one temporary name is safe
        under the one lock; a failed write leaves it behind and the next write replaces it. Past RAW_TOTAL_MAX the raw
        bytes are not kept and the line is still written."""
        with self._lock:
            path = os.path.join(self._raw_dir, str(line["interaction_sha256"]))
            # The raw bytes are kept under their own hash; a repeat of the same interaction finds the same file, so a
            # flood of identical callbacks does not grow the store without bound. They are written to a temporary name
            # and renamed, so the hash name is only ever given to the whole bytes: a write that fails part way leaves
            # no short file there for a later identical request to find and log a line against.
            if not os.path.exists(path) and self._raw_total + len(raw) <= RAW_TOTAL_MAX:
                partial = path + ".partial"
                with open(partial, "wb") as handle:
                    handle.write(raw)
                os.replace(partial, path)
                self._raw_total += len(raw)
            line["index"] = self._index
            self._log.write(json.dumps(line, separators=(",", ":"), sort_keys=False) + "\n")
            self._log.flush()
            self._index += 1


def main() -> int:
    evidence = os.environ.get("KNIGHT_OAST_EVIDENCE", "/tmp/oast")
    server = _Server(("", PORT), evidence)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
