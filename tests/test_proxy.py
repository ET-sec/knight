"""Knight's recording proxy, `sandbox/proxy/relay.py` (plan B, commit B1a: the relay and its framing).

The proxy is the browser's one door out. It listens on 127.0.0.1 alone, dials only the address and
port its own arguments name (C1), reads Hypertext Transfer Protocol (HTTP) 1.1 through h11 with Knight's own framing
check on top of it in both directions (C2), honours one upgrade, websocket on the origin (C3), and writes an HTTP
Archive (HAR) 1.2 capture that holds hashes and lengths and no text of any body. Each test here failed before this
commit: `sandbox/proxy/relay.py` did not exist.

Every test runs the relay in a thread of the test process against the test's own loopback target, `Upstream`, which
logs each connection and every byte it read. A browser is a raw socket that writes bytes the test chose, so a test
can send what no real browser sends. The framing tests name who refuses each shape, h11 or Knight, so an h11 bump
that changes a behaviour fails a test instead of opening a hole.
"""

from __future__ import annotations

import hashlib
import io
import importlib.util
import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time
import types
from pathlib import Path

import childenv
import pytest

pytestmark = pytest.mark.usefixtures("threads_end_with_their_test")

ROOT = Path(__file__).resolve().parents[1]
RELAY = ROOT / "sandbox/proxy" / "relay.py"
NAME = "app.example.test"
OTHER = "other.example.test"
LOOPBACK = "127.0.0.1"
WAIT = 5.0


def load_relay():
    if importlib.util.find_spec("h11") is None:
        pytest.fail("h11 is not installed: install the dev requirements, "
                    "pip install --require-hashes -r requirements-dev.txt")
    spec = importlib.util.spec_from_file_location("knight_proxy_relay", RELAY)
    mod = importlib.util.module_from_spec(spec)
    # No __pycache__ in the proxy folder: a later image build hashes the folder.
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = before
    return mod


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def reply(body: bytes = b"ok", status: bytes = b"200 OK", extra: bytes = b"") -> bytes:
    return (b"HTTP/1.1 " + status + b"\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n" % len(body) + extra
            + b"Connection: close\r\n\r\n" + body)


WEBSOCKET = object()  # a reply marker: answer 101, then echo every byte back


class Staged:
    """A reply marker: send `first`, wait until the test has read it through the relay, then send `rest`."""

    def __init__(self, first: bytes, rest: bytes) -> None:
        self.first, self.rest = first, rest
        self.go = threading.Event()


class Reset(Staged):
    """A reply marker: send `first`, wait until the test has read it through the relay, then reset the connection
    (SO_LINGER of zero, so the close sends a reset and no end of stream)."""

    def __init__(self, first: bytes) -> None:
        super().__init__(first, b"")


def read_message(conn: socket.socket, buf: bytearray, log: bytearray) -> tuple[bytes, bytes] | None:
    """One request as the target read it: its head and its body with any chunked framing removed. The fixture
    parses only what the proxy wrote, which h11 framed."""

    def more() -> bool:
        chunk = conn.recv(65536)
        if not chunk:
            return False
        buf.extend(chunk)
        log.extend(chunk)
        return True

    while b"\r\n\r\n" not in buf:
        if not more():
            return None
    end = buf.index(b"\r\n\r\n") + 4
    head = bytes(buf[:end])
    del buf[:end]
    lower = head.lower()
    body = bytearray()
    if b"\r\ntransfer-encoding: chunked\r\n" in lower:
        while True:
            while b"\r\n" not in buf:
                if not more():
                    return head, bytes(body)
            line_end = buf.index(b"\r\n")
            size = int(bytes(buf[:line_end]), 16)
            del buf[:line_end + 2]
            while len(buf) < size + 2:
                if not more():
                    return head, bytes(body)
            body += buf[:size]
            del buf[:size + 2]
            if size == 0:
                break
    else:
        length = 0
        for line in lower.split(b"\r\n"):
            if line.startswith(b"content-length:"):
                length = int(line.split(b":", 1)[1])
        while len(buf) < length:
            if not more():
                break
        body += buf[:length]
        del buf[:length]
    return head, bytes(body)


class Upstream:
    """The test's own loopback target. It counts connections, keeps every byte it read, and answers each request
    with the next scripted reply, closing the connection after it."""

    def __init__(self, replies: list | None = None) -> None:
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.bind((LOOPBACK, 0))
        self.listener.listen(16)
        self.listener.settimeout(0.1)
        self.port = self.listener.getsockname()[1]
        self.replies = list(replies or [])
        self.connections: list[bytearray] = []
        self.requests: list[tuple[bytes, bytes]] = []
        self.echoed = bytearray()
        self.lock = threading.Lock()
        self.stopping = threading.Event()
        self.conns: list[socket.socket] = []
        self.threads: list[threading.Thread] = []
        self.thread = threading.Thread(target=self._accept, name="upstream-accept")
        self.thread.start()

    def _accept(self) -> None:
        while not self.stopping.is_set():
            try:
                conn, _ = self.listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            log = bytearray()
            with self.lock:
                self.connections.append(log)
                self.conns.append(conn)
            t = threading.Thread(target=self._serve, args=(conn, log), name="upstream-conn")
            self.threads.append(t)
            t.start()

    def _serve(self, conn: socket.socket, log: bytearray) -> None:
        conn.settimeout(WAIT)
        buf = bytearray()
        try:
            message = read_message(conn, buf, log)
            if message is None:
                return
            with self.lock:
                self.requests.append(message)
                answer = self.replies.pop(0) if self.replies else reply()
            if answer is WEBSOCKET:
                conn.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                             b"Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n")
                if buf:
                    self.echoed += buf
                    conn.sendall(bytes(buf))
                while True:
                    chunk = conn.recv(65536)
                    if not chunk:
                        return
                    log.extend(chunk)
                    self.echoed += chunk
                    conn.sendall(chunk)
            if isinstance(answer, Reset):
                conn.sendall(answer.first)
                answer.go.wait(WAIT)
                conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                return
            if isinstance(answer, Staged):
                conn.sendall(answer.first)
                answer.go.wait(WAIT)
                answer = answer.rest
            conn.sendall(answer)
        except OSError:
            return
        finally:
            conn.close()

    @property
    def bytes_read(self) -> int:
        with self.lock:
            return sum(len(c) for c in self.connections)

    def close(self) -> None:
        self.stopping.set()
        self.listener.close()
        with self.lock:
            for c in self.conns:
                try:
                    c.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
        self.thread.join(WAIT)
        for t in self.threads:
            t.join(WAIT)


def connect(port: int) -> socket.socket:
    # A bare connect to an address literal: no name lookup, so a test that takes lookups away still reaches it.
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(WAIT)
    s.connect((LOOPBACK, port))
    return s


def read_all(s: socket.socket) -> bytes:
    out = bytearray()
    while True:
        try:
            chunk = s.recv(65536)
        except (TimeoutError, ConnectionResetError):
            break
        if not chunk:
            break
        out += chunk
    return bytes(out)


def read_head(s: socket.socket) -> bytes:
    out = bytearray()
    while b"\r\n\r\n" not in out:
        chunk = s.recv(1)
        if not chunk:
            break
        out += chunk
    return bytes(out)


def talk(port: int, data: bytes) -> bytes:
    with connect(port) as s:
        s.sendall(data)
        return read_all(s)


def status(answer: bytes) -> int:
    return int(answer.split(b" ", 2)[1]) if answer.startswith(b"HTTP/1.1 ") else 0


# Every relay process a test starts (spawn), ended by its pid once the test ends, whatever it does.
SPAWNED: list[subprocess.Popen] = []
REAP_SECONDS = 5.0


def spawn(tmp_path: Path, argv: list[str], bufsize: int = 0) -> subprocess.Popen:
    """A process of the relay's program, or one standing in for it, started for this test alone and held for `reap`.
    It finds h11 where this test process found it."""
    h11_dir = Path(importlib.util.find_spec("h11").origin).parent.parent
    env = childenv.child_env(tmp_path / "home", PYTHONDONTWRITEBYTECODE="1", PYTHONPATH=os.pathsep.join(
        [str(ROOT / "src"), str(childenv.NOANCHOR), str(h11_dir)]))
    proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
                            cwd=tmp_path, bufsize=bufsize)
    SPAWNED.append(proc)
    return proc


def reap(procs: list[subprocess.Popen], seconds: float = REAP_SECONDS) -> None:
    """End each process by its pid: its standard input closed, which asks a relay to stop, then at most `seconds` for it
    to end, then SIGKILL and a wait for that, so no relay a test started outlives it, a mutant's whose stop is broken
    included. Every pipe is closed after."""
    for proc in list(procs):
        if proc.poll() is None:
            try:
                if proc.stdin is not None and not proc.stdin.closed:
                    proc.stdin.close()
            except OSError:
                pass
            try:
                proc.wait(timeout=seconds)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=seconds)
        for pipe in (proc.stdin, proc.stdout, proc.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass
        if proc in procs:
            procs.remove(proc)


@pytest.fixture(autouse=True)
def _relay_processes_end_with_their_test():
    yield
    reap(SPAWNED)


class Proxy:
    """A relay run in a thread, its frames written to `out` (W1b: the capture comes on standard output at the stop)."""

    def __init__(self, relay, out: io.BytesIO) -> None:
        self.relay = relay
        self.out = out
        self.port = relay.port

    def url(self, upstream: Upstream, path: str = "/", name: str = NAME) -> bytes:
        return f"http://{name}:{upstream.port}{path}".encode()

    def capture_text(self) -> str:
        """The capture the relay handed on at its stop, from its C frames."""
        self.relay.stop()
        return b"".join(body for kind, body in frames(self.out.getvalue()) if kind == b"C").decode()

    def har(self) -> dict:
        return json.loads(self.capture_text())


@pytest.fixture
def relay_mod():
    return load_relay()


@pytest.fixture
def upstream():
    u = Upstream()
    yield u
    u.close()


def start(relay_mod, upstream: Upstream, tmp_path: Path) -> Proxy:
    """A relay in the mode part B1 built it in, --pass-credentials since W1b, which these tests of its framing read."""
    out = io.BytesIO()
    relay = relay_mod.Relay(relay_mod.Origin("http", NAME, upstream.port), LOOPBACK, listen_port=0, read_only=False,
                            out=out)
    relay.start()
    return Proxy(relay, out)


@pytest.fixture
def proxy(relay_mod, upstream, tmp_path):
    p = start(relay_mod, upstream, tmp_path)
    yield p
    p.relay.stop()


def get(proxy: Proxy, upstream: Upstream, path: str = "/", extra: bytes = b"") -> bytes:
    host = f"{NAME}:{upstream.port}".encode()
    return b"GET " + proxy.url(upstream, path) + b" HTTP/1.1\r\nHost: " + host + b"\r\n" + extra + b"\r\n"


def tunnel(proxy: Proxy, upstream: Upstream) -> socket.socket:
    s = connect(proxy.port)
    authority = f"{NAME}:{upstream.port}".encode()
    s.sendall(b"CONNECT " + authority + b" HTTP/1.1\r\nHost: " + authority + b"\r\n\r\n")
    head = read_head(s)
    assert status(head) == 200, head
    return s


def refusals(har: dict) -> list[dict]:
    return har["log"]["_proxy"]["refusals"]


# K1, condition C1: the destination is never read from a request.


def test_a_request_for_the_origin_reaches_the_approved_address_with_no_name_lookup(relay_mod, upstream, tmp_path,
                                                                                    monkeypatch):
    def no_lookup(*args, **kwargs):
        raise AssertionError("the proxy looked a name up")

    for fn in ("getaddrinfo", "gethostbyname", "gethostbyname_ex", "create_connection"):
        monkeypatch.setattr(socket, fn, no_lookup)
    proxy = start(relay_mod, upstream, tmp_path)
    try:
        answer = talk(proxy.port, get(proxy, upstream, "/a?b=1"))
        assert status(answer) == 200 and answer.endswith(b"\r\n\r\nok")
        assert len(upstream.connections) == 1
        head, _ = upstream.requests[0]
        assert head.startswith(b"GET /a?b=1 HTTP/1.1\r\nHost: " + f"{NAME}:{upstream.port}".encode() + b"\r\n")
        har = proxy.har()
    finally:
        proxy.relay.stop()
    entry, = har["log"]["entries"]
    assert entry["request"]["url"] == f"http://{NAME}:{upstream.port}/a?b=1"
    assert entry["response"]["status"] == 200
    assert har["log"]["_proxy"]["counts"]["upstream_connections"] == 1
    assert har["log"]["_proxy"]["failed"] is None


def ask(method: str, target: str, host: str) -> bytes:
    return f"{method} {target} HTTP/1.1\r\nHost: {host}\r\n\r\n".encode()


def k1_outside(port: int) -> list[tuple[str, bytes]]:
    right, other, other_port, bare = f"{NAME}:{port}", f"{OTHER}:{port}", f"{NAME}:{port + 1}", f"{LOOPBACK}:{port}"
    return [
        ("url_other_name", ask("GET", f"http://{other}/", other)),
        ("url_other_port", ask("GET", f"http://{other_port}/", other_port)),
        ("url_bare_address", ask("GET", f"http://{bare}/", bare)),
        ("url_user_info", ask("GET", f"http://user@{right}/", right)),
        ("url_other_scheme", ask("GET", f"https://{right}/", right)),
        ("host_other_name", ask("GET", f"http://{right}/", other)),
        ("host_other_port", ask("GET", f"http://{right}/", other_port)),
        ("host_bare_address", ask("GET", f"http://{right}/", bare)),
        ("origin_form_outside_a_tunnel", ask("GET", "/", right)),
        ("connect_other_name", ask("CONNECT", other, other)),
        ("connect_other_port", ask("CONNECT", other_port, other_port)),
        ("connect_bare_address", ask("CONNECT", bare, bare)),
        ("connect_host_other_name", ask("CONNECT", right, other)),
    ]


@pytest.mark.parametrize("case", range(13))
def test_another_authority_or_host_outside_a_tunnel_is_refused_and_nothing_is_dialled(proxy, upstream, case):
    name, data = k1_outside(upstream.port)[case]
    answer = talk(proxy.port, data)
    assert status(answer) == 403, name
    assert len(upstream.connections) == 0, name
    har = proxy.har()
    refusal, = refusals(har)
    assert (refusal["refusal"], refusal["who"], refusal["direction"], refusal["tunnel"]) == (
        "authority_refused", "knight", "browser", False), name
    assert har["log"]["_proxy"]["failed"] is None
    entry, = har["log"]["entries"]
    assert entry["_refused"] == "authority_refused" and entry["response"]["status"] == 0


def k1_inside(port: int) -> list[tuple[str, bytes]]:
    return [
        ("host_other_name", ask("GET", "/", f"{OTHER}:{port}")),
        ("host_other_port", ask("GET", "/", f"{NAME}:{port + 1}")),
        ("host_bare_address", ask("GET", "/", f"{LOOPBACK}:{port}")),
        ("url_other_name", ask("GET", f"http://{OTHER}:{port}/", f"{NAME}:{port}")),
    ]


@pytest.mark.parametrize("case", range(4))
def test_another_authority_or_host_inside_a_tunnel_is_refused_and_nothing_is_dialled(proxy, upstream, case):
    name, data = k1_inside(upstream.port)[case]
    with tunnel(proxy, upstream) as s:
        s.sendall(data)
        answer = read_all(s)
    assert status(answer) == 403, name
    assert len(upstream.connections) == 0, name
    har = proxy.har()
    refusal, = refusals(har)
    assert (refusal["refusal"], refusal["direction"], refusal["tunnel"]) == ("authority_refused", "browser", True)
    assert har["log"]["_proxy"]["counts"]["tunnels"] == 1


def test_the_origin_inside_a_tunnel_reaches_the_approved_address(proxy, upstream):
    with tunnel(proxy, upstream) as s:
        s.sendall(b"GET /in HTTP/1.1\r\nHost: " + f"{NAME}:{upstream.port}".encode() + b"\r\n\r\n")
        answer = read_all(s)
    assert status(answer) == 200
    assert upstream.requests[0][0].startswith(b"GET /in HTTP/1.1\r\n")
    har = proxy.har()
    entry, = har["log"]["entries"]
    assert entry["request"]["url"] == f"http://{NAME}:{upstream.port}/in" and entry["_tunnel"] is True
    assert refusals(har) == []


def test_the_destination_comes_from_the_arguments_alone(relay_mod):
    # The parser takes an address literal and a port; nothing in the program reads a destination from anywhere else.
    good = ["--address", "192.0.2.10", "--port", "8080", "--name", NAME, "--scheme", "http"]
    args = relay_mod.parse_args(good)
    assert (args.address, args.port, args.name, args.listen_port) == ("192.0.2.10", 8080, NAME, 3128)
    for flag, value in (("--address", NAME), ("--port", "0"), ("--name", "a b"), ("--scheme", "https")):
        argv = list(good)
        argv[argv.index(flag) + 1] = value
        with pytest.raises(SystemExit):
            relay_mod.parse_args(argv)


# K2a to K2h, condition C2: framing that reads two ways, in both directions, each naming who refuses it.

SHAPES = [
    # (test id, who refuses, shape, framing header lines, body)
    ("K2a", "knight", "length_and_chunked", b"Content-Length: 5\r\nTransfer-Encoding: chunked\r\n",
     b"5\r\nhello\r\n0\r\n\r\n"),
    ("K2b", "h11", "transfer_encoding_twice", b"Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n",
     b"5\r\nhello\r\n0\r\n\r\n"),
    ("K2c", "h11", "coding_not_chunked", b"Transfer-Encoding: gzip, chunked\r\n", b"5\r\nhello\r\n0\r\n\r\n"),
    ("K2c-alone", "h11", "coding_not_chunked", b"Transfer-Encoding: identity\r\n", b"hello"),
    ("K2d", "h11", "two_lengths", b"Content-Length: 5\r\nContent-Length: 6\r\n", b"hello!"),
    ("K2d-equal", "knight", "length_repeated", b"Content-Length: 5\r\nContent-Length: 5\r\n", b"hello"),
    ("K2d-list", "knight", "length_repeated", b"Content-Length: 5, 5\r\n", b"hello"),
    ("K2e-plus", "h11", "length_not_digits", b"Content-Length: +5\r\n", b"hello"),
    ("K2e-minus", "h11", "length_not_digits", b"Content-Length: -5\r\n", b"hello"),
    ("K2f-trailing", "knight", "length_spaces", b"Content-Length: 5 \r\n", b"hello"),
    ("K2f-leading", "knight", "length_spaces", b"Content-Length:  5\r\n", b"hello"),
    ("K2f-tab", "knight", "length_spaces", b"Content-Length:\t5\r\n", b"hello"),
    ("K2f-inner", "h11", "length_not_digits", b"Content-Length: 5 5\r\n", b"hello"),
    ("K2f-before-colon", "h11", "header_line_malformed", b"Content-Length : 5\r\n", b"hello"),
    ("K2g", "knight", "chunk_extension", b"Transfer-Encoding: chunked\r\n", b"5;x=1\r\nhello\r\n0\r\n\r\n"),
    ("K2g-last", "knight", "chunk_extension", b"Transfer-Encoding: chunked\r\n", b"5\r\nhello\r\n0;x=1\r\n\r\n"),
    ("K2g-spaces", "knight", "chunk_line_spaces", b"Transfer-Encoding: chunked\r\n", b"5 \r\nhello\r\n0\r\n\r\n"),
    ("K2g-trailer-lf", "knight", "bare_lf", b"Transfer-Encoding: chunked\r\n", b"5\r\nhello\r\n0\r\n\n"),
    ("K2g-trailer", "knight", "trailer", b"Transfer-Encoding: chunked\r\n", b"5\r\nhello\r\n0\r\nX-Trailer: a\r\n\r\n"),
    ("K2h", "knight", "obs_fold", b"Content-Length: 5\r\nX-Folded: a\r\n b\r\n", b"hello"),
    ("K2h-bare-lf", "knight", "bare_lf", b"Content-Length: 5\nX-Plain: a\r\n", b"hello"),
]
SHAPE_IDS = [s[0] for s in SHAPES]


@pytest.mark.parametrize("shape", SHAPES, ids=SHAPE_IDS)
def test_a_browser_request_framed_two_ways_fails_the_call_and_reaches_no_target(proxy, upstream, shape):
    tid, who, name, framing, body = shape
    host = f"{NAME}:{upstream.port}".encode()
    head = b"POST " + proxy.url(upstream, "/p") + b" HTTP/1.1\r\nHost: " + host + b"\r\n" + framing + b"\r\n"
    answer = talk(proxy.port, head + body)
    assert status(answer) == 400, tid
    assert len(upstream.connections) == 0 and upstream.bytes_read == 0, tid
    har = proxy.har()
    refusal, = refusals(har)
    assert (refusal["refusal"], refusal["who"], refusal["shape"], refusal["direction"]) == (
        "browser_framing_ambiguous", who, name, "browser"), tid
    assert har["log"]["_proxy"]["failed"] == "browser_framing_ambiguous"
    assert har["log"]["_proxy"]["counts"]["upstream_connections"] == 0


@pytest.mark.parametrize("shape", SHAPES, ids=SHAPE_IDS)
def test_a_target_reply_framed_two_ways_is_refused_recorded_and_never_reaches_the_browser(relay_mod, tmp_path,
                                                                                            shape):
    tid, who, name, framing, body = shape
    marker = b"TARGETBODYMARKER"
    head = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n" + framing + b"Connection: close\r\n\r\n"
    upstream = Upstream([head + body + marker])
    proxy = start(relay_mod, upstream, tmp_path)
    try:
        answer = talk(proxy.port, get(proxy, upstream, "/r"))
        har = proxy.har()
    finally:
        proxy.relay.stop()
        upstream.close()
    assert status(answer) == 502, tid
    assert b"hello" not in answer and marker not in answer, tid
    refusal, = refusals(har)
    assert (refusal["refusal"], refusal["who"], refusal["shape"], refusal["direction"]) == (
        "target_framing_ambiguous", who, name, "target"), tid
    assert (refusal["_raw_header_sha256"], refusal["_raw_header_size"]) == (sha(head), len(head)), tid
    entry, = har["log"]["entries"]
    assert entry["_refused"] == "target_framing_ambiguous"
    assert (entry["response"]["_raw_header_sha256"], entry["response"]["_raw_header_size"]) == (sha(head), len(head))
    assert har["log"]["_proxy"]["failed"] is None


def test_a_chunk_extension_after_the_first_chunk_is_never_forwarded(proxy, upstream):
    host = f"{NAME}:{upstream.port}".encode()
    head = (b"POST " + proxy.url(upstream, "/p") + b" HTTP/1.1\r\nHost: " + host
            + b"\r\nTransfer-Encoding: chunked\r\n\r\n")
    answer = talk(proxy.port, head + b"5\r\nhello\r\n6;x=1\r\nSECOND\r\n0\r\n\r\n")
    assert status(answer) == 400
    # The head and the first chunk went out before the second chunk line was read; the chunk with the extension did
    # not, and the target never got a whole request.
    assert b"SECOND" not in b"".join(bytes(c) for c in upstream.connections)
    assert all(not body.endswith(b"SECOND") for _, body in upstream.requests)
    har = proxy.har()
    refusal, = refusals(har)
    assert (refusal["refusal"], refusal["who"], refusal["shape"]) == ("browser_framing_ambiguous", "knight",
                                                                      "chunk_extension")
    assert har["log"]["_proxy"]["failed"] == "browser_framing_ambiguous"


def test_after_a_browser_framing_refusal_nothing_more_goes_upstream(proxy, upstream):
    host = f"{NAME}:{upstream.port}".encode()
    bad = (b"POST " + proxy.url(upstream, "/p") + b" HTTP/1.1\r\nHost: " + host
           + b"\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n")
    assert status(talk(proxy.port, bad)) == 400
    assert status(talk(proxy.port, get(proxy, upstream))) == 502
    assert len(upstream.connections) == 0
    har = proxy.har()
    assert [r["refusal"] for r in refusals(har)] == ["browser_framing_ambiguous", "request_refused"]
    assert refusals(har)[1]["shape"] == "call_failed"


# K2t: ambiguous framing from the target is refused and recorded, and the browse goes on.


def test_k2t_a_target_reply_with_a_length_and_chunking_is_refused_and_the_other_exchanges_stay(relay_mod, tmp_path):
    ambiguous_head = (b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n"
                      b"Connection: close\r\n\r\n")
    upstream = Upstream([reply(b"first"), ambiguous_head + b"5\r\nSMUGG\r\n0\r\n\r\n", reply(b"third")])
    proxy = start(relay_mod, upstream, tmp_path)
    try:
        answers = [talk(proxy.port, get(proxy, upstream, p)) for p in ("/one", "/two", "/three")]
        har = proxy.har()
    finally:
        proxy.relay.stop()
        upstream.close()
    assert [status(a) for a in answers] == [200, 502, 200]
    assert b"SMUGG" not in answers[1]
    one, two, three = har["log"]["entries"]
    assert one["response"]["content"]["_sha256"] == sha(b"first") and one["_refused"] is None
    assert three["response"]["content"]["_sha256"] == sha(b"third") and three["_refused"] is None
    assert two["_refused"] == "target_framing_ambiguous" and two["response"]["status"] == 0
    refusal, = refusals(har)
    assert (refusal["refusal"], refusal["who"], refusal["shape"]) == ("target_framing_ambiguous", "knight",
                                                                      "length_and_chunked")
    assert (refusal["_raw_header_sha256"], refusal["_raw_header_size"]) == (sha(ambiguous_head), len(ambiguous_head))
    assert refusal["entry"] == 1
    assert har["log"]["_proxy"]["failed"] is None


def test_k2t_a_reply_refused_after_its_head_reached_the_browser_keeps_the_status_the_browser_was_sent(relay_mod,
                                                                                                     tmp_path):
    # The head and two sound chunks reach the browser before the third chunk's
    # extension is refused, so the browser saw 200 and read body bytes; the entry keeps 200 with its refusal word.
    head = (b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n"
            b"Connection: close\r\n\r\n")
    staged = Staged(head + b"5\r\nfirst\r\n6\r\nsecond\r\n", b"5;x=1\r\nthird\r\n0\r\n\r\n")
    upstream = Upstream([staged])
    proxy = start(relay_mod, upstream, tmp_path)
    try:
        with connect(proxy.port) as s:
            s.sendall(get(proxy, upstream, "/cut"))
            seen = bytearray(read_head(s))
            while b"second\r\n" not in seen:
                chunk = s.recv(65536)
                if not chunk:
                    break
                seen += chunk
            staged.go.set()
            seen += read_all(s)
        har = proxy.har()
    finally:
        proxy.relay.stop()
        upstream.close()
    assert status(bytes(seen)) == 200 and b"second" in seen
    assert b"third" not in seen
    refusal, = refusals(har)
    assert (refusal["refusal"], refusal["who"], refusal["shape"]) == ("target_framing_ambiguous", "knight",
                                                                      "chunk_extension")
    entry, = har["log"]["entries"]
    assert (entry["response"]["status"], entry["_refused"]) == (200, "target_framing_ambiguous")
    assert entry["response"]["content"]["_sha256"] == sha(b"firstsecond")


def test_a_request_forwarded_before_the_browser_went_leaves_its_entry(proxy, upstream):
    # The browser closes after the relay sent the request head and part of the
    # body upstream; the capture keeps the request with the word browser_gone.
    host = f"{NAME}:{upstream.port}".encode()
    head = (b"POST " + proxy.url(upstream, "/p") + b" HTTP/1.1\r\nHost: " + host
            + b"\r\nContent-Type: text/plain\r\nContent-Length: 10\r\n\r\n")
    with connect(proxy.port) as s:
        s.sendall(head + b"abc")
        deadline = time.monotonic() + WAIT
        while time.monotonic() < deadline and not any(bytes(c).endswith(b"\r\n\r\nabc") for c in upstream.connections):
            time.sleep(0.01)
    assert any(bytes(c).endswith(b"\r\n\r\nabc") for c in upstream.connections)
    har = proxy.har()
    entry, = har["log"]["entries"]
    assert (entry["request"]["method"], entry["_refused"], entry["response"]["status"]) == ("POST", "browser_gone", 0)
    assert entry["request"]["_headers_sha256"] is not None
    assert (entry["request"]["postData"]["_sha256"], entry["request"]["postData"]["_size"]) == (sha(b"abc"), 3)
    assert refusals(har) == []
    assert har["log"]["_proxy"]["counts"]["requests_forwarded"] == 1


# K3, condition C3: one upgrade only, and nothing opens upstream before one whole valid request head.

STUN = bytes.fromhex("000300082112a442") + b"\x01" * 12 + bytes.fromhex("0019000411000000")
TLS_HELLO = bytes.fromhex("1603010200010001fc0303") + b"\x00" * 32


def upgrade_cases(port: int) -> list[tuple[str, bytes]]:
    host = f"{NAME}:{port}".encode()
    url = b"http://" + host + b"/"
    return [
        ("h2c", b"GET " + url + b" HTTP/1.1\r\nHost: " + host + b"\r\nConnection: Upgrade, HTTP2-Settings\r\n"
                b"Upgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\n\r\n"),
        ("made_up", b"GET " + url + b" HTTP/1.1\r\nHost: " + host + b"\r\nConnection: Upgrade\r\n"
                    b"Upgrade: knight-test/1\r\n\r\n"),
        ("websocket_and_another", b"GET " + url + b" HTTP/1.1\r\nHost: " + host + b"\r\nConnection: Upgrade\r\n"
                                  b"Upgrade: websocket, h2c\r\n\r\n"),
        ("websocket_twice", b"GET " + url + b" HTTP/1.1\r\nHost: " + host + b"\r\nConnection: Upgrade\r\n"
                            b"Upgrade: websocket\r\nUpgrade: websocket\r\n\r\n"),
        ("websocket_on_post", b"POST " + url + b" HTTP/1.1\r\nHost: " + host + b"\r\nConnection: Upgrade\r\n"
                              b"Upgrade: websocket\r\nContent-Length: 0\r\n\r\n"),
    ]


@pytest.mark.parametrize("inside", [False, True], ids=["outside", "tunnel"])
@pytest.mark.parametrize("case", range(5))
def test_any_upgrade_but_websocket_is_refused_and_the_target_sees_nothing(proxy, upstream, case, inside):
    name, data = upgrade_cases(upstream.port)[case]
    if inside:
        with tunnel(proxy, upstream) as s:
            s.sendall(data)
            answer = read_all(s)
    else:
        answer = talk(proxy.port, data)
    assert status(answer) == 403, name
    assert len(upstream.connections) == 0, name
    har = proxy.har()
    refusal, = refusals(har)
    assert (refusal["refusal"], refusal["who"], refusal["tunnel"]) == ("upgrade_refused", "knight", inside), name
    assert har["log"]["_proxy"]["failed"] is None


def test_a_connect_inside_a_tunnel_is_refused_and_the_target_sees_nothing(proxy, upstream):
    authority = f"{NAME}:{upstream.port}".encode()
    with tunnel(proxy, upstream) as s:
        s.sendall(b"CONNECT " + authority + b" HTTP/1.1\r\nHost: " + authority + b"\r\n\r\n")
        answer = read_all(s)
    assert status(answer) == 403
    assert len(upstream.connections) == 0
    refusal, = refusals(proxy.har())
    assert (refusal["refusal"], refusal["who"], refusal["tunnel"]) == ("connect_in_tunnel", "knight", True)


@pytest.mark.parametrize("first", [STUN, TLS_HELLO, b"get / HTTP/1.1\r\n\r\n", b" GET / HTTP/1.1\r\n\r\n"],
                         ids=["stun", "tls", "lower_case", "space"])
def test_a_first_byte_that_is_not_http_is_refused_outside_a_tunnel(proxy, upstream, first):
    answer = talk(proxy.port, first)
    assert answer == b"" or status(answer) == 400
    assert len(upstream.connections) == 0
    refusal, = refusals(proxy.har())
    assert (refusal["refusal"], refusal["who"], refusal["tunnel"]) == ("not_http", "knight", False)


@pytest.mark.parametrize("first", [STUN, TLS_HELLO], ids=["stun", "tls"])
def test_a_stream_in_a_tunnel_that_is_not_http_is_refused_before_any_upstream_byte(proxy, upstream, first):
    with tunnel(proxy, upstream) as s:
        s.sendall(first)
        answer = read_all(s)
    assert answer == b"" or status(answer) == 400
    assert len(upstream.connections) == 0 and upstream.bytes_read == 0
    har = proxy.har()
    refusal, = refusals(har)
    assert (refusal["refusal"], refusal["who"], refusal["tunnel"]) == ("tunnel_refused", "knight", True)
    assert har["log"]["_proxy"]["counts"]["tunnels_refused"] == 1


def test_a_request_line_h11_cannot_read_is_refused_as_not_http(proxy, upstream):
    answer = talk(proxy.port, b"GET  http://x/ HTTP/1.1\r\n\r\n")
    assert status(answer) == 400
    assert len(upstream.connections) == 0
    refusal, = refusals(proxy.har())
    assert (refusal["refusal"], refusal["who"], refusal["shape"]) == ("not_http", "h11", "request_line_malformed")


def test_nothing_opens_upstream_before_one_whole_request_head(proxy, upstream):
    data = get(proxy, upstream, "/slow")
    with connect(proxy.port) as s:
        s.sendall(data[:-2])
        time.sleep(0.5)
        assert len(upstream.connections) == 0
        s.sendall(data[-2:])
        assert status(read_all(s)) == 200
    assert len(upstream.connections) == 1


@pytest.mark.parametrize("inside", [False, True], ids=["outside", "tunnel"])
def test_a_websocket_upgrade_on_the_origin_is_honoured_and_relayed_unchanged(relay_mod, tmp_path, inside):
    upstream = Upstream([WEBSOCKET])
    proxy = start(relay_mod, upstream, tmp_path)
    host = f"{NAME}:{upstream.port}".encode()
    target = b"/ws" if inside else proxy.url(upstream, "/ws")
    handshake = (b"GET " + target + b" HTTP/1.1\r\nHost: " + host + b"\r\nConnection: Upgrade\r\n"
                 b"Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                 b"Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n\r\n")
    frames = bytes.fromhex("818537fa213d7f9f4d5158") + b"\x00\xff\x10"
    try:
        s = tunnel(proxy, upstream) if inside else connect(proxy.port)
        with s:
            s.sendall(handshake)
            head = read_head(s)
            assert status(head) == 101
            s.sendall(frames)
            got = bytearray()
            while len(got) < len(frames):
                chunk = s.recv(65536)
                assert chunk
                got += chunk
        assert bytes(got) == frames
        har = proxy.har()
    finally:
        proxy.relay.stop()
        upstream.close()
    sent_head, _ = upstream.requests[0]
    assert b"\r\nSec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n" in sent_head
    entry, = har["log"]["entries"]
    assert entry["response"]["status"] == 101 and entry["_webSocketMessages"] == []
    assert entry["_stream"]["sent"] == {"_sha256": sha(frames), "_size": len(frames)}
    assert entry["_stream"]["received"] == {"_sha256": sha(frames), "_size": len(frames)}
    assert har["log"]["_proxy"]["counts"]["socket_channels"] == 1
    assert refusals(har) == []


# The hash-only capture: every body by the hash and length of the bytes the proxy wrote, and no text of any body.


def test_the_capture_is_a_hash_only_har_handed_on_in_its_frames_alone(relay_mod, tmp_path, capsys):
    request_marker = b"REQUESTBODYMARKER-" * 40
    chunk_marker = b"CHUNKBODYMARKER"
    response_marker = b"RESPONSEBODYMARKER" * 10
    upstream = Upstream([reply(response_marker), reply(b"")])
    proxy = start(relay_mod, upstream, tmp_path)
    host = f"{NAME}:{upstream.port}".encode()
    try:
        first = (b"POST " + proxy.url(upstream, "/a") + b" HTTP/1.1\r\nHost: " + host
                 + b"\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\n\r\n" % len(request_marker)
                 + request_marker)
        second = (b"PUT " + proxy.url(upstream, "/b") + b" HTTP/1.1\r\nHost: " + host
                  + b"\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nCHUN\r\nb\r\nKBODYMARKER\r\n0\r\n\r\n")
        assert status(talk(proxy.port, first)) == 200
        assert status(talk(proxy.port, second)) == 200
        har = proxy.har()
    finally:
        proxy.relay.stop()
        upstream.close()
    text = proxy.out.getvalue()
    for marker in (b"REQUESTBODYMARKER", chunk_marker, b"RESPONSEBODYMARKER"):
        assert marker not in text
    # Nothing goes to the test process's own standard output: the frames go to the stream the relay was handed.
    assert capsys.readouterr().out == ""
    log = har["log"]
    assert log["version"] == "1.2" and log["creator"]["name"] == "knight-proxy"
    a, b = log["entries"]
    (head_a, body_a), (head_b, body_b) = upstream.requests
    assert body_a == request_marker and body_b == chunk_marker
    assert a["request"]["postData"] == {"mimeType": "application/octet-stream", "_sha256": sha(body_a),
                                        "_size": len(body_a)}
    assert b["request"]["postData"]["_sha256"] == sha(chunk_marker) and b["request"]["postData"]["_size"] == 15
    header_lines_a = head_a[head_a.index(b"\r\n") + 2:]
    assert a["request"]["_headers_sha256"] == sha(header_lines_a)
    assert a["request"]["headers"] == [] and a["response"]["headers"] == []
    assert a["response"]["content"]["_sha256"] == sha(response_marker)
    assert a["response"]["content"]["_size"] == len(response_marker)
    assert "text" not in a["response"]["content"] and "text" not in a["request"]["postData"]
    for entry in (a, b):
        for key in ("startedDateTime", "time", "request", "response", "cache", "timings"):
            assert key in entry
    counts = log["_proxy"]["counts"]
    assert counts["requests_forwarded"] == 2 and counts["upstream_connections"] == 2
    assert counts["bytes_to_target"] == upstream.bytes_read


# K5, condition C5, unit part: 127.0.0.1 alone, and no abstract socket.


def test_there_is_no_argument_for_the_listening_address(relay_mod):
    assert relay_mod.LISTEN_HOST == "127.0.0.1"
    with pytest.raises(SystemExit):
        relay_mod.parse_args(["--address", "192.0.2.10", "--port", "80", "--name", NAME, "--scheme", "http",
                              "--listen-host", "0.0.0.0"])


def socket_inodes(pid: int) -> set[str]:
    inodes = set()
    for fd in os.listdir(f"/proc/{pid}/fd"):
        try:
            target = os.readlink(f"/proc/{pid}/fd/{fd}")
        except OSError:
            continue
        if target.startswith("socket:["):
            inodes.add(target[8:-1])
    return inodes


def table(pid: int, name: str) -> list[list[str]]:
    path = Path(f"/proc/{pid}/net/{name}")
    if not path.exists():
        return []
    return [line.split() for line in path.read_text().splitlines()[1:]]


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="reads the process's sockets from /proc")
def test_the_program_listens_on_loopback_alone_and_holds_no_abstract_socket(upstream, tmp_path):
    proc = spawn(tmp_path, [sys.executable, str(RELAY), "--address", LOOPBACK, "--port", str(upstream.port), "--name",
                            NAME, "--scheme", "http", "--pass-credentials", "--listen-port", "0"], bufsize=-1)
    try:
        deadline = time.monotonic() + 15
        listening = []
        while time.monotonic() < deadline and not listening:
            assert proc.poll() is None, proc.stderr.read()
            inodes = socket_inodes(proc.pid)
            listening = [row for row in table(proc.pid, "tcp") if row[9] in inodes and row[3] == "0A"]
            time.sleep(0.05)
        inodes = socket_inodes(proc.pid)
        row, = listening
        address, port = row[1].split(":")
        assert address == "0100007F"  # 127.0.0.1, little-endian
        for other in ("tcp6", "udp", "udp6", "raw", "raw6"):
            assert not [r for r in table(proc.pid, other) if len(r) > 9 and r[9] in inodes], other
        unix = [r for r in table(proc.pid, "unix") if len(r) > 6 and r[6] in inodes]
        assert unix == [], "the proxy holds a unix socket"
        answer = talk(int(port, 16), b"GET http://" + f"{NAME}:{upstream.port}".encode() + b"/k5 HTTP/1.1\r\nHost: "
                      + f"{NAME}:{upstream.port}".encode() + b"\r\n\r\n")
        assert status(answer) == 200
    finally:
        # The relay stops once its standard input closes, and hands its capture on in its frames.
        out, err = proc.communicate(timeout=15)
    assert proc.returncode == 0, err
    assert err == b""
    har = json.loads(b"".join(body for kind, body in frames(out) if kind == b"C"))
    assert har["log"]["entries"][0]["request"]["url"].endswith("/k5")


# A read-only relay refuses, before it dials, any request
# but a plain GET with no body, no Cookie, no Authorization, no upgrade and no marker bytes in its head, so a page that
# beats the browser's own wall still sends nothing forged. Each case below failed before the mode was built.

MARKER = "eyJhbGciOiJub25lIn0.knightfake"


def read_only(relay_mod, upstream: Upstream, tmp_path: Path, markers: tuple[str, ...] = (MARKER,)) -> Proxy:
    out = io.BytesIO()
    relay = relay_mod.Relay(relay_mod.Origin("http", NAME, upstream.port), LOOPBACK, listen_port=0,
                            read_only=True, markers=markers, out=out)
    relay.start()
    return Proxy(relay, out)


def k6_cases(port: int) -> list[tuple[str, str, bytes]]:
    host = f"{NAME}:{port}"
    url = f"http://{host}"
    return [
        ("post", "method", f"POST {url}/api HTTP/1.1\r\nHost: {host}\r\nContent-Length: 0\r\n\r\n".encode()),
        ("delete", "method", f"DELETE {url}/api HTTP/1.1\r\nHost: {host}\r\n\r\n".encode()),
        ("get_with_a_body", "body", f"GET {url}/ HTTP/1.1\r\nHost: {host}\r\nContent-Length: 2\r\n\r\n{{}}".encode()),
        ("get_chunked", "body",
         f"GET {url}/ HTTP/1.1\r\nHost: {host}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".encode()),
        ("cookie", "cookie", f"GET {url}/ HTTP/1.1\r\nHost: {host}\r\nCookie: session=1\r\n\r\n".encode()),
        ("authorization", "authorization",
         f"GET {url}/ HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer x\r\n\r\n".encode()),
        ("marker_in_the_url", "marker", f"GET {url}/avatar?token={MARKER} HTTP/1.1\r\nHost: {host}\r\n\r\n".encode()),
        ("marker_in_a_header", "marker", f"GET {url}/ HTTP/1.1\r\nHost: {host}\r\nX-Token: {MARKER}\r\n\r\n".encode()),
        ("marker_in_the_content_type", "marker",
         f"GET {url}/ HTTP/1.1\r\nHost: {host}\r\nContent-Type: text/{MARKER}\r\n\r\n".encode()),
        # Refused for its method first: the body's type, which the capture keeps, holds the marker too.
        ("marker_in_the_type_of_a_body", "method", (f"POST {url}/api HTTP/1.1\r\nHost: {host}\r\n"
                                                   f"Content-Type: text/{MARKER}\r\nContent-Length: 2\r\n\r\n{{}}").encode()),
        ("websocket", "upgrade", (f"GET {url}/ws HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\n"
                                  "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                                  "Sec-WebSocket-Version: 13\r\n\r\n").encode()),
    ]


@pytest.mark.parametrize("case", range(11), ids=[c[0] for c in k6_cases(1)])
def test_a_read_only_relay_refuses_a_forged_or_writing_request_before_it_dials(relay_mod, upstream, tmp_path, case):
    name, shape, data = k6_cases(upstream.port)[case]
    proxy = read_only(relay_mod, upstream, tmp_path)
    try:
        answer = talk(proxy.port, data)
    finally:
        har = proxy.har()
    assert status(answer) == 403, name
    assert len(upstream.connections) == 0, name
    refusal, = refusals(har)
    assert (refusal["refusal"], refusal["who"], refusal["shape"], refusal["direction"]) == (
        "read_only_refused", "knight", shape, "browser"), name
    assert har["log"]["_proxy"]["failed"] is None and har["log"]["_proxy"]["read_only"] is True
    # The refusal is kept by its fixed words: the marker's bytes are nowhere in the capture.
    assert MARKER not in proxy.capture_text()


def k6_early_cases(port: int) -> list[tuple[str, bytes]]:
    """Requests refused before the read-only check runs, each holding the marker in what the capture keeps."""
    host = f"{NAME}:{port}"
    url = f"http://{host}"
    return [
        ("another_authority", f"GET http://other.example.test/?t={MARKER} HTTP/1.1\r\nHost: other.example.test\r\n\r\n".encode()),
        ("a_host_that_does_not_match", f"GET {url}/?t={MARKER} HTTP/1.1\r\nHost: other.example.test\r\n\r\n".encode()),
        ("http_1_0", f"GET {url}/?t={MARKER} HTTP/1.0\r\nHost: {host}\r\n\r\n".encode()),
        ("a_connect_to_another_authority", f"CONNECT {MARKER}.example.test:443 HTTP/1.1\r\nHost: {host}\r\n\r\n".encode()),
        ("the_method_word", f"{MARKER} {url}/ HTTP/1.1\r\nHost: {host}\r\n\r\n".encode()),
        ("the_type_of_another_authority", (f"GET http://other.example.test/ HTTP/1.1\r\nHost: other.example.test\r\n"
                                           f"Content-Type: text/{MARKER}\r\n\r\n").encode()),
    ]


@pytest.mark.parametrize("case", range(6), ids=[c[0] for c in k6_early_cases(1)])
def test_a_request_refused_before_the_read_only_check_leaves_no_marker_in_the_capture(relay_mod, upstream, tmp_path,
                                                                                         case):
    # `begin` wrote the raw target, type and method into the entry, and only the
    # read-only check wrote a marker as [marker], so a request refused before it (another authority, a Host that does
    # not match, HTTP 1.0, a `CONNECT` elsewhere) kept the marker's bytes. It failed before on those.
    name, data = k6_early_cases(upstream.port)[case]
    proxy = read_only(relay_mod, upstream, tmp_path)
    try:
        answer = talk(proxy.port, data)
    finally:
        proxy.har()
    assert 400 <= status(answer) < 500, name
    assert len(upstream.connections) == 0, name
    assert MARKER not in proxy.capture_text(), name


def test_a_read_only_relay_refuses_inside_a_tunnel_too(relay_mod, upstream, tmp_path):
    proxy = read_only(relay_mod, upstream, tmp_path)
    try:
        s = tunnel(proxy, upstream)
        s.sendall(f"GET /x HTTP/1.1\r\nHost: {NAME}:{upstream.port}\r\nCookie: a=b\r\n\r\n".encode())
        answer = read_all(s)
        s.close()
    finally:
        har = proxy.har()
    assert status(answer) == 403
    assert len(upstream.connections) == 0
    refusal, = refusals(har)
    assert (refusal["refusal"], refusal["shape"], refusal["tunnel"]) == ("read_only_refused", "cookie", True)


def test_a_plain_get_passes_a_read_only_relay_and_is_captured_as_before(relay_mod, tmp_path):
    upstream = Upstream([reply(b"page"), reply(b"empty")])
    try:
        proxy = read_only(relay_mod, upstream, tmp_path)
        try:
            first = talk(proxy.port, get(proxy, upstream, "/app.js"))
            # A Content-Length of zero carries no body, so it passes.
            second = talk(proxy.port, get(proxy, upstream, "/style.css", extra=b"Content-Length: 0\r\n"))
        finally:
            har = proxy.har()
    finally:
        upstream.close()
    assert status(first) == 200 and status(second) == 200
    assert [head.split(b" ")[1] for head, _ in upstream.requests] == [b"/app.js", b"/style.css"]
    assert refusals(har) == []
    assert [e["request"]["url"].rsplit("/", 1)[1] for e in har["log"]["entries"]] == ["app.js", "style.css"]
    assert har["log"]["_proxy"]["counts"]["requests_forwarded"] == 2


def test_with_pass_credentials_the_relay_passes_what_part_b1_passed(relay_mod, upstream, tmp_path):
    # In the other mode, which a command line names with --pass-credentials since W1b, a POST with a cookie and a body
    # reaches the target as part B1 built it.
    proxy = start(relay_mod, upstream, tmp_path)
    host = f"{NAME}:{upstream.port}"
    data = f"POST http://{host}/api HTTP/1.1\r\nHost: {host}\r\nCookie: a=b\r\nContent-Length: 2\r\n\r\n{{}}".encode()
    try:
        answer = talk(proxy.port, data)
    finally:
        har = proxy.har()
    assert status(answer) == 200
    assert len(upstream.connections) == 1 and refusals(har) == []
    assert har["log"]["_proxy"]["read_only"] is False


# W1b of the relay wiring plan: read-only is the relay's default, it says on standard
# output, in the egress proxy's frames, that it is ready and in which mode, then each refusal, and once its standard
# input closes its hash-only capture and a done event, or the error that ended it; and its caps are named. Each test
# below failed before W1b: the relay ran read-only only with --read-only, wrote its capture to a --capture file, said
# nothing on standard output, and had no cap.

GOOD = ["--address", "192.0.2.10", "--port", "8080", "--name", NAME, "--scheme", "http"]


def frames(data: bytes) -> list[tuple[bytes, bytes]]:
    """The frames a relay wrote, each (kind, body), as relaycall's reader cuts them."""
    found, at = [], 0
    while at < len(data):
        length = int.from_bytes(data[at:at + 4], "big")
        found.append((data[at + 4:at + 5], data[at + 5:at + 4 + length]))
        at += 4 + length
    assert at == len(data)
    return found


def events(data: bytes) -> list[dict]:
    return [json.loads(body) for kind, body in frames(data) if kind == b"E"]


def test_read_only_is_the_default_and_pass_credentials_names_the_other_mode(relay_mod):
    args = relay_mod.parse_args(GOOD)
    assert (args.pass_credentials, args.marker) == (False, [])
    args = relay_mod.parse_args([*GOOD, "--marker", MARKER, "--marker", "knightfake.part2"])
    assert (args.pass_credentials, args.marker) == (False, [MARKER, "knightfake.part2"])
    assert relay_mod.parse_args([*GOOD, "--pass-credentials"]).pass_credentials is True
    for extra in (["--pass-credentials", "--marker", MARKER], ["--read-only"], ["--capture", "/tmp/x.har"],
                  ["--marker", "short"], ["--marker", "x" * 513], ["--help"],
                  [w for i in range(relay_mod.MAX_MARKERS + 1) for w in ("--marker", f"knightfake.part{i}")]):
        with pytest.raises(SystemExit):
            relay_mod.parse_args([*GOOD, *extra])
    # A relay built with no word for its mode is read-only, as the command line's is.
    relay = relay_mod.Relay(relay_mod.Origin("http", NAME, 8080), "192.0.2.10", listen_port=0)
    assert relay.read_only is True and relay.mode == "read_only"
    assert relay_mod.Relay(relay_mod.Origin("http", NAME, 8080), "192.0.2.10", read_only=False).mode == "pass_credentials"


def test_a_relay_with_no_mode_word_refuses_a_cookie_before_it_dials(relay_mod, upstream):
    relay = relay_mod.Relay(relay_mod.Origin("http", NAME, upstream.port), LOOPBACK, listen_port=0)
    relay.start()
    try:
        host = f"{NAME}:{upstream.port}".encode()
        answer = talk(relay.port, b"GET http://" + host + b"/ HTTP/1.1\r\nHost: " + host + b"\r\nCookie: s=1\r\n\r\n")
    finally:
        relay.stop()
    assert status(answer) == 403 and upstream.connections == []


def test_the_relays_limits_and_words_are_the_harness_readers(relay_mod):
    from knight import relaycall

    assert relay_mod.MODES[0] == relaycall.MODE == "read_only"
    assert relay_mod.ERRORS == relaycall.ERRORS
    assert (relay_mod.MAX_MARKERS, relay_mod.MAX_REQUESTS, relay_mod.CAPTURE_MAX, relay_mod.CHUNK, relay_mod.EVENT_MAX) == \
        (relaycall.MAX_MARKERS, relaycall.MAX_REQUESTS, relaycall.CAPTURE_MAX, relaycall.CHUNK, relaycall.EVENT_MAX)
    # A thread for each of the browser's connections, and room in the container's process limit for the relay's own.
    assert relay_mod.MAX_THREADS + 8 <= int(relaycall.PIDS)


def child(tmp_path: Path, *words: str) -> subprocess.Popen:
    return spawn(tmp_path, [sys.executable, str(RELAY), *words])


def free_port() -> int:
    with socket.socket() as s:
        s.bind((LOOPBACK, 0))
        return s.getsockname()[1]


def harness(relay_mod, upstream: Upstream, tmp_path: Path, *extra: str):
    """The relay as a program, read by relaycall's own reader (the frames written a third time, held to one
    table). Returns the reader's handle and the port the relay listens on."""
    from knight import daemons, relaycall

    port = free_port()
    proc = child(tmp_path, "--address", LOOPBACK, "--port", str(upstream.port), "--name", NAME, "--scheme", "http",
                 "--listen-port", str(port), "--marker", MARKER, *extra)
    spec = relaycall.Spec(address="192.0.2.10", port=upstream.port, name=NAME, markers=(MARKER,))
    handle = relaycall.Handle(proc, "knight-test-relay", daemons.Daemon("test", "unix:///knight-test/none.sock"), spec)
    handle._begin()
    relaycall._await_ready(handle, "the test relay")
    return handle, port, proc


def test_the_relay_says_ready_each_refusal_then_its_capture_and_done_once_its_input_closes(relay_mod, tmp_path):
    upstream = Upstream([reply(b"RESPONSEBODYMARKER")])
    try:
        handle, port, proc = harness(relay_mod, upstream, tmp_path)
        host = f"{NAME}:{upstream.port}".encode()
        assert status(talk(port, b"GET http://" + host + b"/ok HTTP/1.1\r\nHost: " + host + b"\r\n\r\n")) == 200
        assert status(talk(port, b"GET http://" + host + b"/c HTTP/1.1\r\nHost: " + host + b"\r\nCookie: a=b\r\n\r\n")) == 403
        assert status(talk(port, b"POST http://" + host + b"/p HTTP/1.1\r\nHost: " + host
                           + b"\r\nContent-Length: 1\r\n\r\nx")) == 403
        report = handle.close()
        assert proc.returncode == 0
    finally:
        upstream.close()
    assert report.complete and not report.garbled and not report.unstopped and report.error is None
    assert report.refused == {"read_only_refused:cookie": 1, "read_only_refused:method": 1}
    assert report.counts["requests_forwarded"] == 1 and report.counts["requests_refused"] == 2
    har = json.loads(report.capture)
    # Each request keeps its entry, a refused one with its word, and only the plain GET reached the target.
    assert [(e["request"]["url"].rsplit("/", 1)[1], e.get("_refused")) for e in har["log"]["entries"]] == \
        [("ok", None), ("c", "read_only_refused"), ("p", "read_only_refused")]
    assert len(upstream.requests) == 1
    assert har["log"]["_proxy"]["read_only"] is True and har["log"]["_proxy"]["markers"] == 1
    assert b"RESPONSEBODYMARKER" not in report.capture and MARKER.encode() not in report.capture


def test_a_relay_whose_call_failed_hands_its_capture_on_and_ends_with_call_failed(relay_mod, tmp_path):
    upstream = Upstream()
    try:
        handle, port, proc = harness(relay_mod, upstream, tmp_path)
        host = f"{NAME}:{upstream.port}".encode()
        # Two Content-Length values: framing two readers read differently, which fails the call.
        talk(port, b"GET http://" + host + b"/ HTTP/1.1\r\nHost: " + host
             + b"\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n")
        report = handle.close()
        assert proc.returncode == 1
    finally:
        upstream.close()
    assert report.error == "call_failed" and not report.complete and report.capture
    assert json.loads(report.capture)["log"]["_proxy"]["failed"] == "browser_framing_ambiguous"


def test_a_relay_named_another_mode_is_killed_before_any_tool_starts(relay_mod, tmp_path):
    from knight import relaycall

    upstream = Upstream()
    try:
        with pytest.raises(relaycall.RelayError):
            harness(relay_mod, upstream, tmp_path, "--pass-credentials")
    finally:
        upstream.close()


def run_frames(relay_mod, upstream: Upstream, **kwargs):
    out = io.BytesIO()
    relay = relay_mod.Relay(relay_mod.Origin("http", NAME, upstream.port), LOOPBACK, listen_port=0, out=out, **kwargs)
    relay.start()
    return relay, out


def test_the_request_cap_counts_refused_requests_and_ends_the_relay_with_request_cap(relay_mod, upstream, monkeypatch):
    monkeypatch.setattr(relay_mod, "MAX_REQUESTS", 3)
    relay, out = run_frames(relay_mod, upstream, markers=(MARKER,))
    try:
        relay.ready()
        for _ in range(5):
            talk(relay.port, b"GET / HTTP/1.1\r\nHost: " + NAME.encode() + b"\r\n\r\n")  # not in absolute form: refused
    finally:
        relay.stop()
    said = events(out.getvalue())
    assert said[0] == {"ready": True, "mode": "read_only", "markers": 1, "max_requests": 3, "call_max": relay_mod.CALL_MAX}
    assert len([e for e in said if "refused" in e]) == 3 and said[-1] == {"error": "request_cap"}
    assert relay.failed == "request_cap"


def test_a_thread_the_relay_cannot_start_ends_it_with_thread_refused(relay_mod, upstream, monkeypatch):
    relay, out = run_frames(relay_mod, upstream)
    real = threading.Thread.start

    def refuse(self):
        if self.name == "proxy-session":
            raise RuntimeError("can't start new thread")
        real(self)

    monkeypatch.setattr(threading.Thread, "start", refuse)
    try:
        relay.ready()
        with socket.create_connection((LOOPBACK, relay.port), timeout=WAIT) as s:
            s.settimeout(WAIT)
            assert s.recv(1) == b""
    finally:
        relay.stop()
    assert events(out.getvalue())[-1] == {"error": "thread_refused"}


def test_a_capture_past_its_cap_is_not_handed_on_and_ends_the_relay_with_capture_cap(relay_mod, monkeypatch):
    # A request is taken only while the capture has room for it, so under a 64 byte cap the
    # first request is refused before it is dialled; the capture, its envelope alone, still passes the cap, so it is
    # not handed on and the relay ends with capture_cap.
    monkeypatch.setattr(relay_mod, "CAPTURE_MAX", 64)
    upstream = Upstream([reply(b"x")])
    try:
        relay, out = run_frames(relay_mod, upstream, read_only=False)
        relay.ready()
        host = f"{NAME}:{upstream.port}".encode()
        assert status(talk(relay.port, b"GET http://" + host + b"/ HTTP/1.1\r\nHost: " + host + b"\r\n\r\n")) == 502
        relay.stop()
    finally:
        upstream.close()
    assert upstream.requests == []
    found = frames(out.getvalue())
    assert [kind for kind, _ in found] == [b"E", b"E"] and json.loads(found[-1][1]) == {"error": "capture_cap"}


def test_the_capture_comes_in_chunks_after_every_refusal_and_its_done_event_names_its_size(relay_mod, monkeypatch):
    monkeypatch.setattr(relay_mod, "CHUNK", 100)
    upstream = Upstream([reply(b"x")])
    try:
        relay, out = run_frames(relay_mod, upstream, read_only=False)
        relay.ready()
        host = f"{NAME}:{upstream.port}".encode()
        talk(relay.port, b"GET http://" + host + b"/ HTTP/1.1\r\nHost: " + host + b"\r\n\r\n")
        talk(relay.port, b"GET http://" + OTHER.encode() + b"/ HTTP/1.1\r\nHost: " + OTHER.encode() + b"\r\n\r\n")
        relay.stop()
    finally:
        upstream.close()
    found = frames(out.getvalue())
    kinds = b"".join(kind for kind, _ in found)
    assert kinds.startswith(b"EE") and kinds.endswith(b"E") and set(kinds[2:-1]) == {ord("C")}
    capture = b"".join(body for kind, body in found if kind == b"C")
    assert all(len(body) <= 100 for kind, body in found if kind == b"C")
    done = json.loads(found[-1][1])
    assert list(done) == ["done", "capture_bytes", *relay_mod.COUNTS] and done["capture_bytes"] == len(capture)
    assert all(len(body) <= relay_mod.EVENT_MAX for kind, body in found if kind == b"E")
    assert json.loads(capture)["log"]["_proxy"]["counts"]["requests_forwarded"] == 1


# Each limit sandbox/proxy/relay.py and src/knight/relaycall.py both hold is written in both files, so each
# pair is pinned equal by name here, the relay imported by its path (load_relay). A changed copy of any one, on either
# side, fails its case.
@pytest.mark.parametrize("name", ["MAX_REQUESTS", "CAPTURE_MAX", "REPLY_MAX", "CALL_MAX", "CHUNK", "MAX_MARKERS", "EVENT_MAX", "ERRORS", "COUNTS", "CALL_MOST", "OVER_SHAPES"])
def test_each_limit_the_relay_and_its_reader_both_hold_is_one_value(relay_mod, name):
    from knight import relaycall

    assert getattr(relay_mod, name) == getattr(relaycall, name), name


# The relay as it is wired. Each test below failed before W1c.


def test_w1c_a_reply_cut_by_a_timeout_is_refused_as_timeout_and_never_ended_for_the_browser(relay_mod, tmp_path,
                                                                                           monkeypatch):
    # Session.recv read every OSError as an empty read, so a timeout in a reply framed until close ended it as if
    # whole, and the browser got the end marker. A timeout is its own refusal now, on the cut path.
    monkeypatch.setattr(relay_mod, "IO_TIMEOUT", 0.5)
    staged = Staged(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nhalf", b"rest")
    upstream = Upstream([staged])
    try:
        proxy = start(relay_mod, upstream, tmp_path)
        with connect(proxy.port) as s:
            s.sendall(get(proxy, upstream, "/slow"))
            answer = read_all(s)
        staged.go.set()
        har = proxy.har()
    finally:
        upstream.close()
    assert answer.startswith(b"HTTP/1.1 200 ") and b"half" in answer
    assert not answer.endswith(b"0\r\n\r\n"), answer
    assert [(r["refusal"], r["shape"], r["direction"]) for r in refusals(har)] == [("upstream_failed", "timeout", "target")]


# Two cut replies were recorded as whole. Each test below failed before the fold.


def test_a_reply_with_no_length_the_target_resets_is_refused_as_reset_and_never_ended(relay_mod, tmp_path):
    # Session.recv read a reset of the target as an end of stream, so a reply framed until close ended as if whole:
    # h11 took the end of its body, the browser got the end marker, and the entry said 200 with nothing refused. W1c
    # fixed this for a timeout alone. A reset while the reply is read is upstream_failed with shape reset now.
    staged = Reset(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nhalf")
    upstream = Upstream([staged])
    try:
        proxy = start(relay_mod, upstream, tmp_path)
        with connect(proxy.port) as s:
            s.sendall(get(proxy, upstream, "/reset"))
            seen = bytearray()
            while b"half" not in seen:
                chunk = s.recv(65536)
                if not chunk:
                    break
                seen += chunk
            staged.go.set()
            seen += read_all(s)
        har = proxy.har()
    finally:
        upstream.close()
    assert bytes(seen).startswith(b"HTTP/1.1 200 ") and b"half" in seen
    assert not bytes(seen).endswith(b"0\r\n\r\n"), bytes(seen)
    assert [(r["refusal"], r["shape"], r["direction"]) for r in refusals(har)] == [("upstream_failed", "reset", "target")]
    entry, = har["log"]["entries"]
    assert (entry["response"]["status"], entry["_refused"]) == (200, "upstream_failed")


def test_a_browser_that_hangs_up_in_the_middle_of_a_reply_leaves_its_entry_browser_gone(relay_mod, tmp_path):
    # The browser hung up in the middle of a reply, after its status was set, so the entry was not marked browser_gone
    # and read as a reply the browser took whole. An exchange that Gone ends before its reply's end is browser_gone now,
    # with the status it was sent, and no refusal: the browser left, the target did nothing wrong.
    size = 4 * 1024 * 1024
    staged = Staged(b"HTTP/1.1 200 OK\r\nContent-Length: " + str(4 + size).encode() + b"\r\n\r\nhalf", b"x" * size)
    upstream = Upstream([staged])
    try:
        proxy = start(relay_mod, upstream, tmp_path)
        s = connect(proxy.port)
        s.sendall(get(proxy, upstream, "/big"))
        seen = bytearray()
        while b"half" not in seen:
            chunk = s.recv(65536)
            if not chunk:
                break
            seen += chunk
        # Closed with bytes unread, so the browser's side resets and the relay's next write fails.
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        s.close()
        staged.go.set()
        # The relay records the exchange when its session ends; wait for that before it is stopped.
        deadline = time.monotonic() + WAIT
        while time.monotonic() < deadline and not proxy.relay.entries:
            time.sleep(0.01)
        har = proxy.har()
    finally:
        upstream.close()
    assert b"half" in seen
    entry, = har["log"]["entries"]
    assert (entry["response"]["status"], entry["_refused"]) == (200, "browser_gone")
    assert refusals(har) == []


def test_w1c_a_request_refused_on_its_head_while_its_body_still_comes_gets_its_whole_403(relay_mod, upstream, tmp_path):
    # The relay closed at once after a refusal, so a request whose body was still arriving got a reset in place of
    # the 403, and Chromium may send it again. The close is staged now: the answer, the write side shut, what is left
    # read and dropped within a bound of time and bytes, then the close. The browser reads the whole 403 and an end of
    # stream, and the rest of its body is taken, not reset.
    proxy = read_only(relay_mod, upstream, tmp_path)
    host = f"{NAME}:{upstream.port}".encode()
    try:
        with connect(proxy.port) as s:
            s.sendall(b"POST " + proxy.url(upstream, "/up") + b" HTTP/1.1\r\nHost: " + host
                      + b"\r\nContent-Length: %d\r\n\r\n" % (8 * 1024 * 1024) + b"x" * 65536)
            answer = b""
            while len(answer) < len(relay_mod.ANSWERS[403]):
                chunk = s.recv(65536)
                assert chunk, answer
                answer += chunk
            assert s.recv(1) == b""  # the relay's write side is shut: an end of stream, never a reset
            time.sleep(0.2)
            for _ in range(4):
                s.sendall(b"x" * 65536)  # still taken and dropped, within the bound
            s.shutdown(socket.SHUT_WR)
    finally:
        proxy.relay.stop()
    assert answer == relay_mod.ANSWERS[403] and upstream.connections == []


HOP = (b"Keep-Alive: timeout=5\r\nTE: trailers\r\nTrailer: X-Sum\r\nProxy-Authenticate: Basic\r\n"
       b"Proxy-Authentication-Info: x\r\nX-Hop: 1\r\nConnection: x-hop, keep-alive\r\n")


def test_w1c_hop_by_hop_headers_are_removed_in_both_directions(relay_mod, tmp_path):
    # The relay passed every hop-by-hop header on, both ways, and every name a Connection header lists.
    origin_hop = HOP.replace(b"Connection: x-hop, keep-alive\r\n", b"")
    upstream = Upstream([b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n" + origin_hop + b"Connection: close, x-hop\r\n\r\nok"])
    try:
        proxy = start(relay_mod, upstream, tmp_path)
        answer = talk(proxy.port, get(proxy, upstream, "/h", extra=HOP))
        proxy.relay.stop()
    finally:
        upstream.close()
    sent = upstream.requests[0][0].lower()
    told = answer.split(b"\r\n\r\n", 1)[0].lower()
    for name in (b"keep-alive:", b"te:", b"trailer:", b"proxy-authenticate:", b"proxy-authentication-info:", b"x-hop:"):
        assert name not in sent, name
        assert name not in told, name
    assert b"\r\nconnection: x-hop" not in sent and b"connection: close, x-hop" not in told
    assert status(answer) == 200 and answer.endswith(b"ok")


def test_w1c_an_origins_407_reaches_the_browser_as_a_502_with_its_own_shape(relay_mod, tmp_path):
    # Chromium must never read a target's proxy challenge as the relay's.
    upstream = Upstream([reply(b"", b"407 Proxy Authentication Required", b"Proxy-Authenticate: Basic realm=x\r\n")])
    try:
        proxy = start(relay_mod, upstream, tmp_path)
        answer = talk(proxy.port, get(proxy, upstream, "/p"))
        har = proxy.har()
    finally:
        upstream.close()
    assert answer == relay_mod.ANSWERS[502]
    assert [(r["refusal"], r["shape"], r["direction"]) for r in refusals(har)] == \
        [("upstream_failed", "proxy_challenge", "target")]


def test_w1c_in_read_only_mode_each_request_takes_its_own_upstream_connection(relay_mod, tmp_path):
    # Bytes an origin sends after a reply were read as the reply to the next request on the same connection, so
    # the capture could pair a reply with the wrong request. In read-only mode a request says Connection: close and
    # the relay closes after its reply, so a reply can answer its own request alone.
    ahead = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\none" + b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nforged"
    upstream = Upstream([ahead, reply(b"two")])
    try:
        proxy = read_only(relay_mod, upstream, tmp_path)
        host = f"{NAME}:{upstream.port}".encode()
        with connect(proxy.port) as s:
            for path in (b"/1", b"/2"):
                s.sendall(b"GET " + proxy.url(upstream, path.decode()) + b" HTTP/1.1\r\nHost: " + host + b"\r\n\r\n")
                time.sleep(0.3)
            s.shutdown(socket.SHUT_WR)
            answer = read_all(s)
        har = proxy.har()
    finally:
        upstream.close()
    assert b"forged" not in answer and answer.endswith(b"two")
    assert len(upstream.connections) == 2
    assert all(b"\r\nconnection: close\r\n" in head.lower() for head, _ in upstream.requests)
    assert [e["response"]["content"]["_size"] for e in har["log"]["entries"]] == [3, 3]
    assert har["log"]["_proxy"]["counts"]["upstream_connections"] == 2


# The mutation slot of W1a to W1c: each test below kills a survivor of that run, named by its line.


def test_w1c_a_browser_that_goes_quiet_beside_an_open_upstream_ends_its_session_and_refuses_nothing(relay_mod, tmp_path,
                                                                                                  monkeypatch):
    # recv's timeout rule is the target's alone: the browser's side timing out, while the session still holds an
    # upstream connection, is an end of its stream, never a refusal and never a thread that dies.
    monkeypatch.setattr(relay_mod, "IO_TIMEOUT", 0.5)
    died = []
    monkeypatch.setattr(threading, "excepthook", lambda args: died.append(args.exc_type))
    upstream = Upstream([b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"])  # keep-alive: the relay keeps it
    try:
        proxy = start(relay_mod, upstream, tmp_path)
        with connect(proxy.port) as s:
            s.sendall(get(proxy, upstream, "/idle"))
            head = read_head(s)
            assert status(head) == 200 and s.recv(2) == b"ok"
            s.settimeout(WAIT)
            assert s.recv(1) == b""  # the relay ends the quiet browser's session
        har = proxy.har()
    finally:
        upstream.close()
    assert refusals(har) == [] and died == []


def test_a_request_past_the_cap_is_refused_before_it_is_forwarded(relay_mod, tmp_path, monkeypatch):
    # The cap counts forwarded requests too: the one past it never reaches the target.
    monkeypatch.setattr(relay_mod, "MAX_REQUESTS", 2)
    upstream = Upstream([reply(), reply(), reply()])
    try:
        proxy = start(relay_mod, upstream, tmp_path)
        answers = [status(talk(proxy.port, get(proxy, upstream, f"/{i}"))) for i in range(3)]
        proxy.relay.stop()
    finally:
        upstream.close()
    assert answers == [200, 200, 502] and len(upstream.requests) == 2
    assert proxy.relay.failed == "request_cap"
    assert events(proxy.out.getvalue())[-1] == {"error": "request_cap"}


def test_w1c_a_websocket_upgrade_keeps_its_upgrade_and_connection_headers_both_ways(relay_mod, tmp_path):
    # Hop-by-hop removal spares the two headers a websocket upgrade the relay honours needs, on the request and on the
    # 101, which no browser takes as an upgrade without them.
    upstream = Upstream([WEBSOCKET])
    proxy = start(relay_mod, upstream, tmp_path)
    host = f"{NAME}:{upstream.port}".encode()
    try:
        with connect(proxy.port) as s:
            s.sendall(b"GET " + proxy.url(upstream, "/ws") + b" HTTP/1.1\r\nHost: " + host + b"\r\nConnection: Upgrade\r\n"
                      b"Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
            raw = read_head(s)
    finally:
        proxy.relay.stop()
        upstream.close()
    head = raw.lower()
    assert status(raw) == 101 and b"\r\nupgrade: websocket\r\n" in head and b"\r\nconnection: upgrade\r\n" in head
    sent = upstream.requests[0][0].lower()
    assert b"\r\nupgrade: websocket\r\n" in sent and b"\r\nconnection: upgrade\r\n" in sent


def test_w1c_with_pass_credentials_a_closed_upstream_is_dialled_again_for_the_browsers_next_request(relay_mod, tmp_path,
                                                                                                    monkeypatch):
    # In the other mode an upstream connection is kept only when both its sides are done; one the target closes is
    # closed, and the browser's next request on the same connection takes a new one, with no thread dying.
    died = []
    monkeypatch.setattr(threading, "excepthook", lambda args: died.append(args.exc_type))
    upstream = Upstream([reply(b"one"), reply(b"two")])  # each says Connection: close
    try:
        proxy = start(relay_mod, upstream, tmp_path)
        with connect(proxy.port) as s:
            s.sendall(get(proxy, upstream, "/1"))
            first = read_head(s)
            assert status(first) == 200 and s.recv(3) == b"one"
            s.sendall(get(proxy, upstream, "/2"))
            second = read_all(s)
        proxy.relay.stop()
    finally:
        upstream.close()
    assert status(second) == 200 and second.endswith(b"two")
    assert len(upstream.connections) == 2 and died == []


def test_w1c_the_staged_close_stops_reading_at_its_byte_bound(relay_mod, upstream, tmp_path, monkeypatch):
    # The drain reads at most DRAIN_BYTES of what the browser still sends, then closes, well before DRAIN_SECONDS.
    monkeypatch.setattr(relay_mod, "DRAIN_BYTES", 4096)
    monkeypatch.setattr(relay_mod, "DRAIN_SECONDS", 20.0)
    proxy = read_only(relay_mod, upstream, tmp_path)
    host = f"{NAME}:{upstream.port}".encode()
    try:
        with connect(proxy.port) as s:
            s.sendall(b"POST " + proxy.url(upstream, "/up") + b" HTTP/1.1\r\nHost: " + host
                      + b"\r\nContent-Length: %d\r\n\r\n" % (64 * 1024 * 1024))
            assert s.recv(len(relay_mod.ANSWERS[403])) == relay_mod.ANSWERS[403]
            began = time.monotonic()
            with pytest.raises(OSError):
                while time.monotonic() - began < 10:
                    s.sendall(b"x" * 65536)
            assert time.monotonic() - began < 5
    finally:
        proxy.relay.stop()


def refused_post(proxy: Proxy, upstream: Upstream, s: socket.socket) -> None:
    host = f"{NAME}:{upstream.port}".encode()
    s.sendall(b"POST " + proxy.url(upstream, "/up") + b" HTTP/1.1\r\nHost: " + host
              + b"\r\nContent-Length: %d\r\n\r\n" % (64 * 1024 * 1024))
    answer = b""
    while not answer.endswith(b"\r\n\r\n"):
        chunk = s.recv(1024)
        assert chunk, answer
        answer += chunk
    assert answer.startswith(b"HTTP/1.1 403 ")


def test_w1c_the_staged_close_ends_at_its_time_bound_with_no_thread_dying(relay_mod, upstream, tmp_path, monkeypatch):
    # A browser that sends nothing more and keeps its connection open is closed once DRAIN_SECONDS pass, the drain's
    # quiet reads waited out, its last one past the bound.
    monkeypatch.setattr(relay_mod, "DRAIN_SECONDS", 0.5)
    died = []
    monkeypatch.setattr(threading, "excepthook", lambda args: died.append(args.exc_type))
    proxy = read_only(relay_mod, upstream, tmp_path)
    try:
        with connect(proxy.port) as s:
            refused_post(proxy, upstream, s)
            deadline = time.monotonic() + WAIT
            while proxy.relay.sockets and time.monotonic() < deadline:
                time.sleep(0.05)
            assert not proxy.relay.sockets  # the relay let the connection go
    finally:
        proxy.relay.stop()
    assert died == []


def test_w1c_the_staged_close_ends_at_once_when_the_browser_ends_its_side(relay_mod, upstream, tmp_path, monkeypatch):
    monkeypatch.setattr(relay_mod, "DRAIN_SECONDS", 20.0)
    proxy = read_only(relay_mod, upstream, tmp_path)
    try:
        with connect(proxy.port) as s:
            refused_post(proxy, upstream, s)
            s.shutdown(socket.SHUT_WR)
            began = time.monotonic()
            while proxy.relay.sockets and time.monotonic() - began < 5:
                time.sleep(0.02)
            assert not proxy.relay.sockets and time.monotonic() - began < 2
    finally:
        proxy.relay.stop()


@pytest.mark.parametrize("read_only, markers", [
    (False, (MARKER,)),                                           # a marker beside the other mode
    (True, tuple(f"knightfake.part{i}" for i in range(5))),       # past MAX_MARKERS
    (True, ("short",)),                                            # not a marker's shape
])
def test_a_relay_built_with_markers_it_cannot_take_refuses_to_start(relay_mod, read_only, markers):
    # The relay holds its own markers to the rules its command line holds them to, each rule alone.
    with pytest.raises(ValueError):
        relay_mod.Relay(relay_mod.Origin("http", NAME, 8080), "192.0.2.10", read_only=read_only, markers=markers)


def test_a_connection_past_max_threads_is_not_served_and_ends_the_relay_with_thread_refused(relay_mod, upstream,
                                                                                               monkeypatch):
    # The relay's own cap on its connection threads, under the container's process limit: one past it is closed
    # unserved, and the call fails.
    monkeypatch.setattr(relay_mod, "MAX_THREADS", 1)
    relay, out = run_frames(relay_mod, upstream)
    try:
        relay.ready()
        with connect(relay.port) as first:
            time.sleep(0.3)  # its session thread runs, waiting on the browser
            with connect(relay.port) as second:
                assert second.recv(1) == b""
            assert relay.failed == "thread_refused"
            first.sendall(get(Proxy(relay, out), upstream, "/"))
            assert status(read_all(first)) == 502  # the failed call refuses what is left
    finally:
        relay.stop()
    assert events(out.getvalue())[-1] == {"error": "thread_refused"}


def test_an_error_is_the_relays_last_frame_and_no_event_passes_its_size(relay_mod):
    out = io.BytesIO()
    relay = relay_mod.Relay(relay_mod.Origin("http", NAME, 8080), "192.0.2.10", out=out)
    with pytest.raises(ValueError):
        relay.event({"refused": "x" * relay_mod.EVENT_MAX, "shape": "body"})
    assert out.getvalue() == b""
    relay.ready()
    relay.end("request_cap")
    relay.event({"refused": "read_only_refused", "shape": "cookie"})
    relay.frame(b"C", b"capture")
    relay.end("call_failed")
    assert events(out.getvalue()) == [{"ready": True, "mode": "read_only", "markers": 0, "max_requests": relay_mod.MAX_REQUESTS, "call_max": relay_mod.CALL_MAX},
                                      {"error": "request_cap"}]


def test_the_done_event_is_the_relays_last_frame_too(relay_mod, upstream):
    relay, out = run_frames(relay_mod, upstream)
    relay.ready()
    relay.stop()
    before = out.getvalue()
    assert events(before)[-1]["done"] is True
    relay.end("call_failed")
    relay.frame(b"C", b"late")
    assert out.getvalue() == before


def test_the_relay_takes_no_abbreviation_of_its_words(relay_mod):
    # An abbreviation would let a short word name the other mode, past a check that reads the full one.
    for extra in (["--pass"], ["--pass-cred"], ["--mark", MARKER], ["--listen", "3128"]):
        with pytest.raises(SystemExit):
            relay_mod.parse_args([*GOOD, *extra])


def test_a_relay_that_cannot_listen_ends_with_call_failed_and_exits_1_at_once(relay_mod, tmp_path):
    # Before its ready event: the harness reads the error as the start's end and starts no tool.
    with socket.socket() as taken:
        taken.bind((LOOPBACK, 0))
        taken.listen(1)
        port = taken.getsockname()[1]
        proc = child(tmp_path, *GOOD, "--listen-port", str(port))
        killer = threading.Timer(WAIT * 2, proc.kill)  # its standard input stays open: it must end by itself
        killer.start()
        try:
            out = proc.stdout.read()
            err = proc.stderr.read()
            proc.wait(WAIT)
        finally:
            killer.cancel()
            killer.join()
            if proc.poll() is None:
                proc.kill()
            proc.stdin.close()
    assert proc.returncode == 1 and err == b""
    assert frames(out) == [(b"E", b'{"error":"call_failed"}')]


def test_the_relay_ends_on_sigterm_with_its_standard_input_still_open(relay_mod, tmp_path):
    # Its standard input watcher never holds the process open: a signal ends it, its capture and done handed on.
    import signal

    proc = child(tmp_path, *GOOD, "--listen-port", str(free_port()))
    killer = threading.Timer(WAIT * 2, proc.kill)
    killer.start()
    try:
        length = int.from_bytes(proc.stdout.read(4), "big")
        assert json.loads(proc.stdout.read(length)[1:])["ready"] is True
        proc.send_signal(signal.SIGTERM)
        out = proc.stdout.read()
        proc.wait(WAIT)
    finally:
        killer.cancel()
        killer.join()
        if proc.poll() is None:
            proc.kill()
        proc.stdin.close()
        proc.stderr.close()
    assert proc.returncode == 0 and events(out)[-1]["done"] is True


# Runs the relay with a SIGTERM landing where it once hung: the main thread is in its event's wait and holds the event's lock.
HELD = """import os, runpy, signal, sys, threading
real, sent = threading.Condition.wait, []
def wait(self, timeout=None):
    if timeout is not None and not sent and threading.current_thread() is threading.main_thread():
        sent.append(1)
        os.write(2, b"held")
        os.kill(os.getpid(), signal.SIGTERM)
    return real(self, timeout)
threading.Condition.wait = wait
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
"""


def test_a_sigterm_that_lands_while_the_relay_holds_its_events_lock_ends_it(relay_mod, tmp_path):
    """A signal's handler runs in the main thread, between two of its steps. It set the event that thread waits on, so a
    signal landing in the moment the wait holds the event's lock waited for that lock for ever: the relay outlived its
    stop, and closing its standard input did not end it either. It was seen once in thousands of runs."""
    proc = spawn(tmp_path, [sys.executable, "-c", HELD, str(RELAY), *GOOD, "--listen-port", str(free_port())])
    killer = threading.Timer(WAIT * 2, proc.kill)
    killer.start()
    try:
        out = proc.stdout.read()
        proc.wait(WAIT)
        err = proc.stderr.read()
    finally:
        killer.cancel()
        killer.join()
        if proc.poll() is None:
            proc.kill()
        proc.stdin.close()
        proc.stderr.close()
    assert err == b"held", err  # the signal landed there, and nowhere else
    said = events(out)
    assert proc.returncode == 0 and said[0]["ready"] is True and said[-1]["done"] is True, (proc.returncode, said)


CLOSE = b"Connection: close\r\n"  # the browser's own: the relay ends its connection after the reply


def test_a_request_taken_before_the_cap_and_ended_after_it_is_in_the_capture(relay_mod, tmp_path, monkeypatch):
    # Every request the relay took is recorded, whatever the cap's state; the cap stops new requests
    # alone, at take(). Failed before: record() dropped an entry once the cap was hit.
    monkeypatch.setattr(relay_mod, "MAX_REQUESTS", 2)
    staged = Staged(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nsl", b"ow")
    upstream = Upstream([staged, reply(), reply()])
    try:
        proxy = start(relay_mod, upstream, tmp_path)
        answers = {}
        slow = threading.Thread(target=lambda: answers.update(slow=talk(proxy.port, get(proxy, upstream, "/slow", extra=CLOSE))))
        slow.start()
        deadline = time.monotonic() + WAIT
        while not upstream.requests and time.monotonic() < deadline:
            time.sleep(0.02)
        assert status(talk(proxy.port, get(proxy, upstream, "/second", extra=CLOSE))) == 200
        assert status(talk(proxy.port, get(proxy, upstream, "/third", extra=CLOSE))) == 502  # past the cap
        assert proxy.relay.failed == "request_cap"
        staged.go.set()
        slow.join(WAIT)
        har = proxy.har()
    finally:
        staged.go.set()
        upstream.close()
    assert status(answers["slow"]) == 200 and answers["slow"].endswith(b"slow")
    urls = [e["request"]["url"].rsplit("/", 1)[1] for e in har["log"]["entries"]]
    assert sorted(urls) == ["second", "slow"]


# A mutant that broke the relay's own stop left relay processes listening after their tests, since
# the tests ended a relay only by asking it to. Every relay process a test starts is now ended by its pid once the test
# ends: its standard input closed, a bounded wait, then SIGKILL, whatever it does.
STUBBORN = ("import signal, sys, time\nsignal.signal(signal.SIGTERM, signal.SIG_IGN)\nsys.stdin.close()\n"
            "sys.stdout.write('r')\nsys.stdout.flush()\nwhile True:\n    time.sleep(1)")


def test_a_relay_process_that_ignores_its_stop_is_gone_once_its_test_ends(tmp_path):
    import signal

    stubborn = spawn(tmp_path, [sys.executable, "-c", STUBBORN])
    assert stubborn in SPAWNED
    assert stubborn.stdout.read(1) == b"r"  # its handler is in place
    stubborn.send_signal(signal.SIGTERM)
    time.sleep(0.3)
    assert stubborn.poll() is None  # it ignores its stop, as a broken relay may
    reap([stubborn], seconds=0.5)
    assert stubborn.returncode == -signal.SIGKILL
    with pytest.raises(ProcessLookupError):
        os.kill(stubborn.pid, 0)


# Four small faults of the relay, each mended.

# A 205 (Reset Content) has no body, so a browser reads whatever follows its head as the next reply on a reused
# connection; h11 frames a 205 that names a body as any reply, so a target could smuggle a whole reply as its "body".
# A 205 that names no length is read until the connection closes, so
# it carries a body as well; only a 205 with a length of 0 and no coding passes.
@pytest.mark.parametrize("framing", ["length", "chunked", "no_length"])
def test_a_205_reply_that_names_a_body_is_refused_and_its_body_never_reaches_the_browser(relay_mod, tmp_path,
                                                                                            framing):
    smuggled = reply(b"SMUGGLED")
    if framing == "length":
        head = b"HTTP/1.1 205 Reset Content\r\nContent-Length: %d\r\n\r\n" % len(smuggled)
        body = smuggled
    elif framing == "no_length":
        head = b"HTTP/1.1 205 Reset Content\r\nConnection: close\r\n\r\n"
        body = smuggled
    else:
        head = b"HTTP/1.1 205 Reset Content\r\nTransfer-Encoding: chunked\r\n\r\n"
        body = b"%x\r\n" % len(smuggled) + smuggled + b"\r\n0\r\n\r\n"
    upstream = Upstream([head + body])
    proxy = start(relay_mod, upstream, tmp_path)
    try:
        answer = talk(proxy.port, get(proxy, upstream, "/reset"))
        har = proxy.har()
    finally:
        proxy.relay.stop()
        upstream.close()
    assert status(answer) == 502 and b"SMUGGLED" not in answer, answer
    refusal, = refusals(har)
    assert (refusal["refusal"], refusal["who"], refusal["shape"]) == ("target_framing_ambiguous", "knight",
                                                                      "reset_content_body")
    entry, = har["log"]["entries"]
    assert (entry["response"]["status"], entry["_refused"]) == (0, "target_framing_ambiguous")


def test_a_205_reply_with_no_body_passes(relay_mod, tmp_path):
    upstream = Upstream([b"HTTP/1.1 205 Reset Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"])
    proxy = start(relay_mod, upstream, tmp_path)
    try:
        answer = talk(proxy.port, get(proxy, upstream, "/reset"))
        har = proxy.har()
    finally:
        proxy.relay.stop()
        upstream.close()
    assert status(answer) == 205 and refusals(har) == []


# The method is cut as the URL is, so no entry grows past a bound.
def test_a_long_method_is_cut_in_the_capture(relay_mod, proxy, upstream):
    host = f"{NAME}:{upstream.port}".encode()
    method = b"X" * 3000
    answer = talk(proxy.port, method + b" " + proxy.url(upstream, "/m") + b" HTTP/1.1\r\nHost: " + host + b"\r\n\r\n")
    assert status(answer) == 200
    entry, = proxy.har()["log"]["entries"]
    assert entry["request"]["method"] == "X" * 64
    assert relay_mod.METHOD_MAX == 64


# MAX_REQUESTS and CAPTURE_MAX disagreed, so past the smaller the whole capture was dropped after its requests went
# out. The relay counts the capture's bytes as it records, stops taking requests before the capture is full, and hands
# on what it holds before its error: every request that went out keeps its entry.
def test_at_the_capture_cap_the_relay_stops_taking_and_hands_on_what_it_holds(relay_mod, tmp_path, monkeypatch):
    monkeypatch.setattr(relay_mod, "CAPTURE_MAX", 256 * 1024)
    upstream = Upstream()
    proxy = start(relay_mod, upstream, tmp_path)
    answers = []
    try:
        for i in range(400):
            answers.append(status(talk(proxy.port, get(proxy, upstream, f"/{i:04}/" + "a" * 1900,
                                                       b"Connection: close\r\n"))))
            if answers[-1] != 200:
                break
        proxy.relay.stop()
        out = proxy.out.getvalue()
    finally:
        proxy.relay.stop()
        upstream.close()
    assert answers[-1] == 502 and answers.count(200) == len(answers) - 1, answers
    capture = b"".join(body for kind, body in frames(out) if kind == b"C")
    assert 0 < len(capture) <= 256 * 1024
    said = events(out)
    assert said[-1] == {"error": "capture_cap"}, said[-3:]
    har = json.loads(capture)
    assert len(har["log"]["entries"]) == len(upstream.requests) == answers.count(200)
    assert har["log"]["_proxy"]["failed"] == "capture_cap"


# The mutant "capture room ignores pending": take() keeps room in the capture for every request taken
# and not yet recorded, so requests in flight together can never record past CAPTURE_MAX. With room for one entry, a
# second request that comes while the first is still pending is refused unrecorded and never reaches the target.
def test_a_request_taken_while_another_is_pending_needs_room_for_both(relay_mod, tmp_path, monkeypatch):
    monkeypatch.setattr(relay_mod, "CAPTURE_MAX", relay_mod.ENVELOPE + relay_mod.entry_max() + 1)
    staged = Staged(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nfi", b"rs")
    upstream = Upstream([staged])
    proxy = start(relay_mod, upstream, tmp_path)
    try:
        with connect(proxy.port) as first:
            first.sendall(get(proxy, upstream, "/first"))
            assert read_head(first).startswith(b"HTTP/1.1 200 "), "the first request's head never came back"
            second = talk(proxy.port, get(proxy, upstream, "/second"))
            staged.go.set()
            first_rest = read_all(first)
        proxy.relay.stop()
        out = proxy.out.getvalue()
    finally:
        staged.go.set()
        proxy.relay.stop()
        upstream.close()
    assert status(second) == 502 and first_rest.endswith(b"rs"), (second, first_rest)
    assert [head.split(b" ")[1] for head, _ in upstream.requests] == [b"/first"]
    assert events(out)[-1] == {"error": "capture_cap"}
    har = json.loads(b"".join(body for kind, body in frames(out) if kind == b"C"))
    entry, = har["log"]["entries"]
    assert entry["request"]["url"].endswith("/first") and har["log"]["_proxy"]["failed"] == "capture_cap"


# `Connection: host` names Host as hop-by-hop, so the head sent up had no Host and h11 refused to build it, outside
# send_up's try: the thread died after the dial with no entry and no refusal while the relay said done.
def test_a_request_whose_host_its_connection_header_drops_is_refused_and_recorded(proxy, upstream):
    answer = talk(proxy.port, get(proxy, upstream, "/c", b"Connection: host\r\n"))
    out_har = proxy.har()
    assert status(answer) == 400, answer
    refusal, = refusals(out_har)
    assert (refusal["refusal"], refusal["shape"]) == ("request_refused", "not_sendable")
    entry, = out_har["log"]["entries"]
    assert entry["_refused"] == "request_refused"
    assert upstream.requests == []
    assert events(proxy.out.getvalue())[-1].get("done") is True


def test_an_error_the_session_does_not_expect_is_recorded_and_fails_the_call(relay_mod, upstream, tmp_path,
                                                                               monkeypatch):
    def broken(headers, keep_upgrade=False):
        raise RuntimeError("an error no check names")

    monkeypatch.setattr(relay_mod, "end_to_end", broken)
    proxy = start(relay_mod, upstream, tmp_path)
    try:
        talk(proxy.port, get(proxy, upstream, "/e"))
        har = proxy.har()
    finally:
        proxy.relay.stop()
    entry, = har["log"]["entries"]
    assert entry["request"]["url"].endswith("/e")
    assert har["log"]["_proxy"]["failed"] == "call_failed"
    assert events(proxy.out.getvalue())[-1] == {"error": "call_failed"}


# A request refused after its head went up was taken a second time by the refusal, and at the
# request cap that second take returned before the entry was recorded, so a POST with a Cookie reached the target and
# the capture held nothing of it. A request is taken once, and once taken it is recorded.
def test_a_request_refused_after_its_head_went_up_is_taken_once_and_recorded(relay_mod, upstream, tmp_path,
                                                                                monkeypatch):
    monkeypatch.setattr(relay_mod, "MAX_REQUESTS", 1)
    proxy = start(relay_mod, upstream, tmp_path)
    host = f"{NAME}:{upstream.port}".encode()
    head = (b"POST " + proxy.url(upstream, "/p") + b" HTTP/1.1\r\nHost: " + host
            + b"\r\nCookie: sid=1\r\nTransfer-Encoding: chunked\r\n\r\n")
    try:
        with connect(proxy.port) as s:
            s.sendall(head + b"3\r\nabc\r\n")
            deadline = time.monotonic() + WAIT
            while time.monotonic() < deadline and not any(b"abc" in bytes(c) for c in upstream.connections):
                time.sleep(0.01)
            s.sendall(b"3;x=1\r\ndef\r\n0\r\n\r\n")
            read_all(s)
        har = proxy.har()
    finally:
        proxy.relay.stop()
    assert any(b"Cookie: sid=1" in bytes(c) for c in upstream.connections)
    entry, = har["log"]["entries"]
    assert (entry["request"]["method"], entry["_refused"]) == ("POST", "browser_framing_ambiguous")
    refusal, = refusals(har)
    assert refusal["entry"] == 0


# The relay's docstring says it exits 1 when it ended with an error, but a capture that passed
# its cap with no request refused left `failed` unset, so main returned 0 after the capture_cap error. Its error and its
# exit now agree.
def test_f_a_capture_past_its_cap_with_no_request_taken_fails_the_relay(relay_mod, upstream, monkeypatch):
    monkeypatch.setattr(relay_mod, "CAPTURE_MAX", 64)
    relay, out = run_frames(relay_mod, upstream, read_only=False)
    relay.ready()
    relay.stop()
    assert events(out.getvalue())[-1] == {"error": "capture_cap"}
    assert relay.failed == "capture_cap"


# The reply's Content-Type is the target's text, so in
# read-only mode a marker in it is written as [marker] in the capture, as a request's is.
def test_a_marker_in_a_replys_content_type_never_enters_a_read_only_capture(relay_mod, tmp_path):
    upstream = Upstream([b"HTTP/1.1 200 OK\r\nContent-Type: text/" + MARKER.encode() + b"\r\nContent-Length: 2\r\n"
                         b"Connection: close\r\n\r\nok"])
    proxy = read_only(relay_mod, upstream, tmp_path)
    try:
        assert status(talk(proxy.port, get(proxy, upstream, "/t"))) == 200
        text = proxy.capture_text()
    finally:
        proxy.relay.stop()
        upstream.close()
    assert MARKER not in text
    entry, = json.loads(text)["log"]["entries"]
    assert entry["response"]["content"]["mimeType"] == "text/[marker]"


# A CONNECT is held to the read-only check too, before its tunnel opens, so a CONNECT carrying a credential opens
# nothing; and a request whose head h11 will not build is refused before any connection to the target is opened.
def test_a_connect_with_a_credential_is_refused_by_a_read_only_relay_before_its_tunnel(relay_mod, upstream,
                                                                                             tmp_path):
    proxy = read_only(relay_mod, upstream, tmp_path)
    authority = f"{NAME}:{upstream.port}".encode()
    try:
        answer = talk(proxy.port, b"CONNECT " + authority + b" HTTP/1.1\r\nHost: " + authority + b"\r\nCookie: a=b\r\n\r\n")
        har = proxy.har()
    finally:
        proxy.relay.stop()
    assert status(answer) == 403, answer
    refusal, = refusals(har)
    assert (refusal["refusal"], refusal["shape"]) == ("read_only_refused", "cookie")
    assert har["log"]["_proxy"]["counts"]["tunnels"] == 0 and upstream.connections == []
    # A CONNECT read-only mode refuses is counted as a tunnel refused.
    assert har["log"]["_proxy"]["counts"]["tunnels_refused"] == 1


def test_a_head_h11_will_not_build_opens_no_connection_to_the_target(proxy, upstream):
    assert status(talk(proxy.port, get(proxy, upstream, "/c", b"Connection: host\r\n"))) == 400
    time.sleep(0.3)
    assert upstream.connections == [] and proxy.har()["log"]["_proxy"]["counts"]["upstream_connections"] == 0


# More of the relay's edges. The cases named "read_only" run in the mode a browser map really uses.


def test_a_url_past_its_cut_keeps_the_digest_and_the_size_of_the_whole(relay_mod, tmp_path):
    # The URL was cut at URL_MAX and kept with no mark, so a request past the cut read as one whole URL. The entry now
    # keeps the whole URL's SHA-256 and length beside the cut one, and a URL at the cut keeps neither. Failed before:
    # no _url_sha256.
    upstream = Upstream([reply(b"long"), reply(b"exact")])
    base = f"http://{NAME}:{upstream.port}"
    past = "/" + "a" * relay_mod.URL_MAX
    exact = "/" + "b" * (relay_mod.URL_MAX - len(base) - 1)
    try:
        proxy = read_only(relay_mod, upstream, tmp_path)
        try:
            assert status(talk(proxy.port, get(proxy, upstream, past))) == 200
            assert status(talk(proxy.port, get(proxy, upstream, exact))) == 200
        finally:
            har = proxy.har()
    finally:
        upstream.close()
    long_entry, exact_entry = har["log"]["entries"]
    whole = base + past
    assert long_entry["request"]["url"] == whole[:relay_mod.URL_MAX]
    assert (long_entry["request"]["_url_sha256"], long_entry["request"]["_url_size"]) == (sha(whole.encode()), len(whole))
    assert exact_entry["request"]["url"] == base + exact and "_url_sha256" not in exact_entry["request"]


def test_the_relay_takes_the_request_cap_the_harness_hands_it(relay_mod, upstream):
    # The relay took MAX_REQUESTS (4,096) requests whatever the call, where the mapper lets 512 through. The harness
    # hands it a cap of its own (--max-requests), never past MAX_REQUESTS. Failed before: no such argument.
    args = relay_mod.parse_args(["--address", LOOPBACK, "--port", "80", "--name", NAME, "--scheme", "http",
                                 "--marker", MARKER, "--max-requests", "576"])
    assert args.max_requests == 576
    for bad in ("0", str(relay_mod.MAX_REQUESTS + 1), "-1", "x"):
        with pytest.raises(SystemExit):
            relay_mod.parse_args(["--address", LOOPBACK, "--port", "80", "--name", NAME, "--scheme", "http",
                                  "--max-requests", bad])
    relay, out = run_frames(relay_mod, upstream, markers=(MARKER,), max_requests=2)
    try:
        relay.ready()
        answers = [status(talk(relay.port, get(Proxy(relay, out), upstream, f"/{n}"))) for n in range(3)]
    finally:
        relay.stop()
    assert answers[:2] == [200, 200] and answers[2] == 502
    assert events(out.getvalue())[-1] == {"error": "request_cap"}


def test_a_targets_101_is_refused_by_a_read_only_relay_itself(relay_mod, upstream, tmp_path, monkeypatch):
    # Read-only mode sends no upgrade, and a target's 101 was held off by h11 alone. The relay refuses it itself now, in
    # Session.reply, before any of it is passed on. Failed before: the 101 went to the browser.
    switched = relay_mod.h11.InformationalResponse(status_code=101, headers=[(b"Upgrade", b"websocket"),
                                                                             (b"Connection", b"Upgrade")])
    monkeypatch.setattr(relay_mod.Session, "target_batch",
                        lambda self, up: [(switched, b"HTTP/1.1 101 Switching Protocols\r\n\r\n")])
    proxy = read_only(relay_mod, upstream, tmp_path)
    try:
        answer = talk(proxy.port, get(proxy, upstream, "/"))
    finally:
        har = proxy.har()
    assert status(answer) == 502 and b"Switching" not in answer
    refusal, = refusals(har)
    # Filed as upstream_failed, so a map it thins says so.
    assert (refusal["refusal"], refusal["who"], refusal["shape"], refusal["direction"]) == (
        "upstream_failed", "knight", "target_switch", "target")


def test_read_only_an_informational_reply_before_the_final_one_passes_and_the_entry_keeps_the_final(relay_mod, tmp_path):
    upstream = Upstream([b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n" + reply(b"final")])
    try:
        proxy = read_only(relay_mod, upstream, tmp_path)
        try:
            answer = talk(proxy.port, get(proxy, upstream, "/hints"))
        finally:
            har = proxy.har()
    finally:
        upstream.close()
    assert answer.startswith(b"HTTP/1.1 103 ") and b"HTTP/1.1 200 " in answer and answer.endswith(b"final")
    entry, = har["log"]["entries"]
    assert (entry["response"]["status"], entry["_refused"]) == (200, None) and refusals(har) == []


def test_a_target_that_breaks_off_after_an_early_reply_leaves_the_browser_no_answer_and_the_relay_a_word(relay_mod, tmp_path):
    # What changelog._kept_back rests on: once a 103 is passed on, the relay sends no 502 of its own, so its word alone tells of the request.
    upstream = Upstream([b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n"])
    try:
        proxy = start(relay_mod, upstream, tmp_path)
        host = f"{NAME}:{upstream.port}"
        try:
            answer = talk(proxy.port, f"POST http://{host}/order HTTP/1.1\r\nHost: {host}\r\nContent-Length: 2\r\n\r\n{{}}".encode())
        finally:
            har = proxy.har()
    finally:
        upstream.close()
    assert answer.startswith(b"HTTP/1.1 103 ") and answer.count(b"HTTP/1.1 ") == 1
    assert len(upstream.connections) == 1
    refusal, = refusals(har)
    assert (refusal["refusal"], refusal["shape"], refusal["direction"]) == ("upstream_failed", "incomplete", "target")


@pytest.mark.parametrize("early", [b"", b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n"])
def test_an_answer_that_comes_after_the_browser_left_leaves_no_word_with_the_relay(relay_mod, tmp_path, early):
    # Why changelog._kept_back asks for the target's final answer and not for the relay's word: the target took the request and answered it
    # whole, so the relay refused nothing, and the browser that left holds no answer.
    staged = Staged(early, reply(b"late"))
    upstream = Upstream([staged])
    try:
        proxy = start(relay_mod, upstream, tmp_path)
        host = f"{NAME}:{upstream.port}"
        with connect(proxy.port) as s:
            s.sendall(f"POST http://{host}/order HTTP/1.1\r\nHost: {host}\r\nContent-Length: 2\r\n\r\n{{}}".encode())
            deadline = time.monotonic() + WAIT
            while time.monotonic() < deadline and not upstream.requests:
                time.sleep(0.01)
        staged.go.set()
        while time.monotonic() < deadline and not proxy.relay.entries:
            time.sleep(0.01)
        har = proxy.har()
    finally:
        staged.go.set()
        upstream.close()
    assert len(upstream.requests) == 1 and refusals(har) == []
    entry, = har["log"]["entries"]
    assert entry["request"]["method"] == "POST" and entry["_refused"] in (None, "browser_gone")


def read_only_cases(port: int) -> list[tuple[str, str, bytes]]:
    host = f"{NAME}:{port}"
    url = f"http://{host}"
    return [
        ("head", "method", f"HEAD {url}/ HTTP/1.1\r\nHost: {host}\r\n\r\n".encode()),
        ("options", "method", f"OPTIONS {url}/ HTTP/1.1\r\nHost: {host}\r\n\r\n".encode()),
        ("trace", "method", f"TRACE {url}/ HTTP/1.1\r\nHost: {host}\r\n\r\n".encode()),
        ("http2_settings_alone", "upgrade", f"GET {url}/ HTTP/1.1\r\nHost: {host}\r\nHTTP2-Settings: AAMAAABk\r\n\r\n".encode()),
        ("http2_settings_lower", "upgrade", f"GET {url}/ HTTP/1.1\r\nHost: {host}\r\nhttp2-settings: AAMAAABk\r\n\r\n".encode()),
        ("cookie_upper", "cookie", f"GET {url}/ HTTP/1.1\r\nHost: {host}\r\nCOOKIE: a=b\r\n\r\n".encode()),
        ("authorization_mixed", "authorization", f"GET {url}/ HTTP/1.1\r\nHost: {host}\r\nAuThOrIzAtIoN: Bearer x\r\n\r\n".encode()),
        ("upgrade_upper", "upgrade", (f"GET {url}/ws HTTP/1.1\r\nHost: {host}\r\nUPGRADE: websocket\r\n"
                                      "CONNECTION: Upgrade\r\n\r\n").encode()),
    ]


@pytest.mark.parametrize("case", range(8), ids=[c[0] for c in read_only_cases(1)])
def test_read_only_a_method_an_upgrade_or_a_credential_in_any_case_is_refused_before_any_dial(relay_mod, upstream,
                                                                                                tmp_path, case):
    name, shape, data = read_only_cases(upstream.port)[case]
    proxy = read_only(relay_mod, upstream, tmp_path)
    try:
        answer = talk(proxy.port, data)
    finally:
        har = proxy.har()
    assert status(answer) == 403, name
    assert len(upstream.connections) == 0, name
    refusal, = refusals(har)
    assert (refusal["refusal"], refusal["shape"], refusal["direction"]) == ("read_only_refused", shape, "browser"), name


@pytest.mark.parametrize("case", range(13))
def test_read_only_another_authority_or_host_outside_a_tunnel_is_refused_and_nothing_is_dialled(relay_mod, upstream,
                                                                                                    tmp_path, case):
    name, data = k1_outside(upstream.port)[case]
    proxy = read_only(relay_mod, upstream, tmp_path)
    try:
        answer = talk(proxy.port, data)
    finally:
        har = proxy.har()
    assert status(answer) == 403, name
    assert len(upstream.connections) == 0, name
    refusal, = refusals(har)
    assert (refusal["refusal"], refusal["direction"]) == ("authority_refused", "browser"), name


@pytest.mark.parametrize("shape", SHAPES, ids=SHAPE_IDS)
def test_read_only_a_browser_request_framed_two_ways_fails_the_call_and_reaches_no_target(relay_mod, upstream,
                                                                                              tmp_path, shape):
    tid, who, name, framing, body = shape
    proxy = read_only(relay_mod, upstream, tmp_path)
    host = f"{NAME}:{upstream.port}".encode()
    head = b"GET " + proxy.url(upstream, "/p") + b" HTTP/1.1\r\nHost: " + host + b"\r\n" + framing + b"\r\n"
    try:
        answer = talk(proxy.port, head + body)
    finally:
        har = proxy.har()
    assert status(answer) == 400, tid
    assert len(upstream.connections) == 0 and upstream.bytes_read == 0, tid
    refusal, = refusals(har)
    assert (refusal["refusal"], refusal["who"], refusal["shape"]) == ("browser_framing_ambiguous", who, name), tid
    assert har["log"]["_proxy"]["failed"] == "browser_framing_ambiguous"


@pytest.mark.parametrize("shape", SHAPES, ids=SHAPE_IDS)
def test_read_only_a_target_reply_framed_two_ways_never_reaches_the_browser(relay_mod, tmp_path, shape):
    tid, who, name, framing, body = shape
    head = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n" + framing + b"Connection: close\r\n\r\n"
    upstream = Upstream([head + body + b"TARGETBODYMARKER"])
    try:
        proxy = read_only(relay_mod, upstream, tmp_path)
        try:
            answer = talk(proxy.port, get(proxy, upstream, "/r"))
        finally:
            har = proxy.har()
    finally:
        upstream.close()
    assert status(answer) == 502 and b"TARGETBODYMARKER" not in answer, tid
    refusal, = refusals(har)
    assert (refusal["refusal"], refusal["who"], refusal["shape"], refusal["direction"]) == (
        "target_framing_ambiguous", who, name, "target"), tid


@pytest.mark.parametrize("inside", [False, True], ids=["outside", "tunnel"])
@pytest.mark.parametrize("case", range(5))
def test_read_only_every_upgrade_is_refused_by_the_mode_and_the_target_sees_nothing(relay_mod, upstream, tmp_path,
                                                                                         case, inside):
    # In read-only mode an upgrade meets the mode's own check first, so it is read_only_refused, the websocket
    # included; an upgrade on a POST is refused for its method.
    name, data = upgrade_cases(upstream.port)[case]
    proxy = read_only(relay_mod, upstream, tmp_path)
    try:
        if inside:
            with tunnel(proxy, upstream) as s:
                s.sendall(data)
                answer = read_all(s)
        else:
            answer = talk(proxy.port, data)
    finally:
        har = proxy.har()
    assert status(answer) == 403, name
    assert len(upstream.connections) == 0, name
    refusal, = refusals(har)
    assert (refusal["refusal"], refusal["shape"], refusal["tunnel"]) == (
        "read_only_refused", "method" if name == "websocket_on_post" else "upgrade", inside), name


def test_u1_an_error_after_a_request_was_recorded_settles_nothing_a_second_time(relay_mod, upstream, tmp_path,
                                                                               monkeypatch):
    # A request recorded had its room freed by record(); its session kept `took`, so an error after that (here the
    # browser connection's next cycle) settled it again, freeing the room another request held. Failed before: one
    # settle.
    settled = []
    real = relay_mod.Relay.settle
    monkeypatch.setattr(relay_mod.Relay, "settle", lambda self: [settled.append(1), real(self)][1])

    def boom(self):
        raise RuntimeError("the next cycle failed")

    monkeypatch.setattr(relay_mod.h11.Connection, "start_next_cycle", boom)
    proxy = read_only(relay_mod, upstream, tmp_path)
    try:
        talk(proxy.port, get(proxy, upstream, "/once"))
    finally:
        har = proxy.har()
    assert len(har["log"]["entries"]) == 1 and settled == []
    assert har["log"]["_proxy"]["failed"] == "call_failed"


# The last cut before 17B's slot.


def test_an_error_while_a_reply_is_read_cuts_it_and_one_outside_a_reply_ends_the_stream(relay_mod):
    # A reset was refused, and any other error while the reply was read (an unreachable host or network)
    # was still taken for its end, so a reply with no length ended as if whole. Failed before: no refusal.
    import errno

    session = relay_mod.Session.__new__(relay_mod.Session)
    session.up = None

    class Broken:
        def recv(self, size):
            raise OSError(errno.EHOSTUNREACH, "No route to host")

    with pytest.raises(relay_mod.Refused) as raised:
        session.recv(Broken(), reply=True)
    assert (raised.value.refusal, raised.value.shape, raised.value.direction) == ("upstream_failed", "error", "target")
    assert session.recv(Broken()) == b""


def test_a_dial_that_fails_is_counted_as_one_attempt(relay_mod, tmp_path):
    # The guard counts each connection it lets out, a refused dial's too; the relay counted only the dials that
    # connected, so one honest refused dial set guard_disagrees. It counts each attempt now. Failed before: 0.
    closed = Upstream()
    port = closed.port
    closed.close()
    upstream = types.SimpleNamespace(port=port)
    proxy = read_only(relay_mod, upstream, tmp_path)
    try:
        answer = talk(proxy.port, get(proxy, upstream, "/gone"))
    finally:
        har = proxy.har()
    assert status(answer) == 502
    refusal, = refusals(har)
    assert (refusal["refusal"], refusal["shape"]) == ("upstream_failed", "dial")
    assert har["log"]["_proxy"]["counts"]["upstream_connections"] == 1


def test_the_ready_event_names_the_request_cap(relay_mod, upstream):
    relay, out = run_frames(relay_mod, upstream, markers=(MARKER,), max_requests=576)
    try:
        relay.ready()
    finally:
        relay.stop()
    assert events(out.getvalue())[0] == {"ready": True, "mode": "read_only", "markers": 1, "max_requests": 576, "call_max": relay_mod.CALL_MAX}


# The relay counted the bytes a target sends and capped none, so a target could send without end to a
# browser lane. One reply brings back at most REPLY_MAX bytes now and one call CALL_MAX; what is past either is cut or refused
# as reply_over_max, a word of Knight's own that says nothing of the target. Each test below failed before.

BIG = 200_000


def small_caps(relay_mod, monkeypatch, reply_max: int = BIG, call_max: int = 10 * BIG) -> None:
    monkeypatch.setattr(relay_mod, "REPLY_MAX", reply_max, raising=False)
    monkeypatch.setattr(relay_mod, "CALL_MAX", call_max, raising=False)


def cut(har: dict) -> list[tuple[str, str, str, str]]:
    return [(r["refusal"], r["who"], r["shape"], r["direction"]) for r in refusals(har)]


def test_the_caps_are_the_harnesss_own_and_a_call_holds_more_than_one_reply(relay_mod):
    from knight import relaycall

    assert (relay_mod.REPLY_MAX, relay_mod.CALL_MAX) == (relaycall.REPLY_MAX, relaycall.CALL_MAX) == (32 * 1024 * 1024, 256 * 1024 * 1024)
    assert relay_mod.RECV < relay_mod.REPLY_MAX < relay_mod.CALL_MAX


@pytest.mark.parametrize("wall", [True, False], ids=["read only", "pass credentials"])
def test_a_reply_that_says_it_is_too_long_is_refused_before_a_byte_of_it_is_passed_on(relay_mod, tmp_path, monkeypatch, wall):
    small_caps(relay_mod, monkeypatch)
    upstream = Upstream([reply(b"x" * (BIG + 1)), reply(b"fine")])
    proxy = (read_only if wall else start)(relay_mod, upstream, tmp_path)
    try:
        answer = talk(proxy.port, get(proxy, upstream, "/big"))
        after = talk(proxy.port, get(proxy, upstream, "/next"))
        har = proxy.har()
    finally:
        proxy.relay.stop()
        upstream.close()
    # The relay's own answer, as for every reply it refuses in its head, and the call goes on.
    assert answer == relay_mod.ANSWERS[502] and status(after) == 200 and after.endswith(b"fine")
    assert cut(har) == [("reply_over_max", "knight", "length", "target")]
    first, second = har["log"]["entries"]
    assert (first["response"]["status"], first["response"]["bodySize"], first["_refused"]) == (0, 0, "reply_over_max")
    assert (second["response"]["status"], second["_refused"]) == (200, None) and har["log"]["_proxy"]["failed"] is None


@pytest.mark.parametrize("chunked", [True, False], ids=["in chunks", "until it closes"])
def test_a_reply_with_no_length_is_cut_at_the_cap_and_never_ended_for_the_browser(relay_mod, tmp_path, monkeypatch, chunked):
    small_caps(relay_mod, monkeypatch)
    piece = b"#" * 1000
    body = (b"3e8\r\n" + piece + b"\r\n") * 1000 if chunked else piece * 1000
    head = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n" + (b"Transfer-Encoding: chunked\r\n" if chunked else b"") + b"\r\n"
    upstream = Upstream([head + body + (b"0\r\n\r\n" if chunked else b"")])
    proxy = read_only(relay_mod, upstream, tmp_path)
    try:
        answer = talk(proxy.port, get(proxy, upstream, "/endless"))
        har = proxy.har()
    finally:
        proxy.relay.stop()
        upstream.close()
    assert answer.startswith(b"HTTP/1.1 200 ") and not answer.endswith(b"0\r\n\r\n") and 0 < answer.count(b"#") <= BIG
    assert cut(har) == [("reply_over_max", "knight", "reply", "target")]
    entry, = har["log"]["entries"]
    # What was passed on is in the entry, as for every reply cut in its body, and the count says what was read.
    assert (entry["response"]["status"], entry["response"]["bodySize"], entry["_refused"]) == (200, answer.count(b"#"), "reply_over_max")
    assert BIG < har["log"]["_proxy"]["counts"]["bytes_from_target"] <= BIG + relay_mod.RECV


def test_a_reply_at_the_cap_passes_whole_and_a_length_that_brings_no_body_is_no_long_reply(relay_mod, tmp_path, monkeypatch):
    whole = reply(b"z" * BIG)
    small_caps(relay_mod, monkeypatch, reply_max=len(whole))
    long = b"Content-Length: %d\r\n" % (10 * BIG)
    upstream = Upstream([whole, b"HTTP/1.1 200 OK\r\n" + long + b"Connection: close\r\n\r\n", b"HTTP/1.1 304 Not Modified\r\n" + long + b"Connection: close\r\n\r\n"])
    proxy = start(relay_mod, upstream, tmp_path)
    try:
        full = talk(proxy.port, get(proxy, upstream, "/full"))
        asked = talk(proxy.port, get(proxy, upstream, "/head").replace(b"GET ", b"HEAD ", 1))
        same = talk(proxy.port, get(proxy, upstream, "/same"))
        har = proxy.har()
    finally:
        proxy.relay.stop()
        upstream.close()
    assert full.count(b"z") == BIG and (status(asked), status(same)) == (200, 304) and refusals(har) == []


def test_a_call_past_its_own_cap_is_refused_every_further_request_and_ends_done(relay_mod, upstream, monkeypatch):
    small_caps(relay_mod, monkeypatch, reply_max=BIG, call_max=int(1.5 * BIG))
    upstream.replies = [reply(b"#" * (BIG - 500)), reply(b"#" * (BIG - 500))]
    relay, out = run_frames(relay_mod, upstream, markers=(MARKER,))
    proxy = Proxy(relay, out)
    try:
        first, second, third = (talk(proxy.port, get(proxy, upstream, path)) for path in ("/1", "/2", "/3"))
    finally:
        har = proxy.har()
    assert first.count(b"#") == BIG - 500 and 0 < second.count(b"#") < BIG - 500 and third == relay_mod.ANSWERS[502]
    assert cut(har) == [("reply_over_max", "knight", "call", "target"), ("reply_over_max", "knight", "unsent", "browser")]
    # Nothing was dialled for the third, its entry stands, and the relay says it is done: what came back whole is kept.
    assert len(upstream.requests) == 2 and len(har["log"]["entries"]) == 3 and har["log"]["_proxy"]["failed"] is None
    said = events(out.getvalue())
    assert said[-1]["done"] is True and (said[-1]["requests_forwarded"], said[-1]["requests_refused"]) == (2, 1)
    # A request never sent has a shape of its own: nothing of the target's was cut there.
    assert [e for e in said if "refused" in e] == [{"refused": "reply_over_max", "shape": "call"}, {"refused": "reply_over_max", "shape": "unsent"}]


def test_a_websocket_that_brings_back_too_much_is_cut_too(relay_mod, tmp_path, monkeypatch):
    small_caps(relay_mod, monkeypatch, reply_max=5000)
    upstream = Upstream([WEBSOCKET])
    proxy = start(relay_mod, upstream, tmp_path)
    try:
        with connect(proxy.port) as s:
            s.sendall(b"GET " + proxy.url(upstream, "/ws") + b" HTTP/1.1\r\nHost: " + f"{NAME}:{upstream.port}".encode() + b"\r\nConnection: Upgrade\r\n"
                      b"Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
            assert status(read_head(s)) == 101
            s.sendall(b"w" * 20_000)
            back = read_all(s)
        har = proxy.har()
    finally:
        proxy.relay.stop()
        upstream.close()
    assert len(back) <= 5000 and cut(har) == [("reply_over_max", "knight", "reply", "target")]
    entry, = har["log"]["entries"]
    assert (entry["response"]["status"], entry["_refused"]) == (101, "reply_over_max") and set(entry["_stream"]) == {"sent", "received"}


def test_the_relay_takes_the_calls_own_cap_on_bytes_and_names_it_when_it_is_ready(relay_mod, upstream):
    # A variant call runs its flow twice behind one relay, so the harness hands it twice the bytes, as it does the requests. Failed
    # before: one number for every call.
    words = ["--address", LOOPBACK, "--port", "3000", "--name", NAME, "--scheme", "http"]
    assert relay_mod.parse_args(words).call_max is None and relay_mod.CALL_MOST == 2 * relay_mod.CALL_MAX
    assert relay_mod.parse_args([*words, "--call-max", str(relay_mod.CALL_MOST)]).call_max == relay_mod.CALL_MOST
    for bad in ("0", str(relay_mod.CALL_MOST + 1), "-1", "many"):
        with pytest.raises(SystemExit):
            relay_mod.parse_args([*words, "--call-max", bad])
    for bad in (0, relay_mod.CALL_MOST + 1):
        with pytest.raises(ValueError, match="the bytes a call may bring back"):
            relay_mod.Relay(relay_mod.Origin("http", NAME, 3000), LOOPBACK, listen_port=0, call_max=bad)
    upstream.replies = [reply(b"#" * 3000), reply(b"#" * 3000)]
    relay, out = run_frames(relay_mod, upstream, markers=(MARKER,), call_max=4000)
    proxy = Proxy(relay, out)
    relay.ready()
    try:
        first, second = (talk(proxy.port, get(proxy, upstream, path)) for path in ("/1", "/2"))
    finally:
        relay.stop()
    assert events(out.getvalue())[0]["call_max"] == 4000 and first.count(b"#") == 3000 and second.count(b"#") < 3000
