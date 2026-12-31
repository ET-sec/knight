"""Knight's egress proxy, `sandbox/egress/serve.py`.

The proxy runs in a container of its own inside one proxied call's egress guard. It reads the call's one leaf
certificate, the leaf's key and the upstream trust once from standard input, serves the tool on loopback one
connection and one request at a time, ends Transport Layer Security (TLS) for the call's one name under that leaf,
and forwards the request to the one address and port the gate approved, writing the bytes of every exchange to its
standard output as bounded frames. Each test here failed before this commit: `sandbox/egress/serve.py` did not exist.

The tests run `serve.main` in a thread of the test process with two seams the command line cannot reach: a listener
bound on a free loopback port in place of PORT, and an upstream connector that dials a stand-in server on a free
loopback port in place of the approved address and port. `serve.harden` is replaced, since it sets the process
undumpable and the test process is pytest's own. The leaf comes from `knight.egress.issue`, as the harness makes it,
and the stand-in's certificate goes in as the lab trust, so the proxy's own trust loading runs. Every wait is on an
event or a socket's end of file, with a ceiling only so a broken proxy fails its test instead of hanging it.
"""

from __future__ import annotations

import ast
import errno
import importlib.util
import io
import ipaddress
import json
import os
import re
import socket
import ssl
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import types
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

import childenv
from knight import egress, layout, tools
from test_packaging import bundled

pytestmark = pytest.mark.usefixtures("threads_end_with_their_test")

ROOT = Path(__file__).resolve().parents[1]
# The reason a test of code that only ever runs inside a Linux container (its image is Linux) is skipped elsewhere,
# as on macOS, where it fails for want of what only Linux has.
CONTAINER_ONLY = "container-only code, runs on Linux"
HOST = "tls.lab.test"
OTHER = "juice.lab.test"
ADDRESS = "192.0.2.10"
ENGAGEMENT = "agent-5e1f0c2a9b7d"
CALL = "0123456789abcdef0123456789abcdef"
UNTIL = 2_000_000_000
CEILING = 15  # seconds a wait may take before its test fails; never a bound the proxy is held to
MARKER = b"KNIGHTEGRESSMARKER7f3a9c2e"
# A canary marker of the AI lab's shape (src/knight/canary.py), made up for these tests.
CANARY = b"knight-ai-canary-" + b"5e1f0c2a9b7d" * 2
# The proxy's done event when it counted no canary marker.
DONE = {"done": True, "markers_refused": 0, "markers_sent": 0}


def reply_with(body: bytes) -> bytes:
    return (b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s"
            % (len(body), body))


OK_REPLY = reply_with(b'{"ok": true}')
# The fixed codes, written once in sandbox/egress/serve.py and held to this table (the broker's method, tests/test_broker.py).
REFUSALS = {"call_ended", "malformed", "http2", "target", "host", "port", "host_header", "chunked", "length",
            "body_cap", "upgrade", "second_request", "sni", "handshake", "upstream", "certificate", "reply_cap",
            "form", "stopped", "cut_403", "cut_429"}
ERRORS = {"arguments", "undumpable_failed", "leaf_frame", "leaf_load", "trust_load", "listen_failed", "refusal_cap",
          "exchange_cap", "log_bytes_cap", "internal"}


def load_serve():
    spec = importlib.util.spec_from_file_location("knight_egress_serve", ROOT / "sandbox/egress" / "serve.py")
    mod = importlib.util.module_from_spec(spec)
    # No __pycache__ in the build folder: the image hash would leave it out, so a build refuses it.
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = before
    return mod


@pytest.fixture
def serve(monkeypatch):
    # Every test that takes this fixture runs the proxy's code, which runs only in its Linux container.
    if sys.platform != "linux":
        pytest.skip(CONTAINER_ONLY)
    mod = load_serve()
    monkeypatch.setattr(mod, "harden", lambda: None)
    return mod


def _until() -> datetime:
    return datetime.now(UTC) + timedelta(minutes=10)


def _certificate(tmp_path: Path, names: tuple[str, ...]) -> tuple[Path, Path]:
    """A self-signed certificate for `names` (host names, or addresses written as such), as a lab target holds."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    def general(name: str) -> x509.GeneralName:
        try:
            return x509.IPAddress(ipaddress.ip_address(name))
        except ValueError:
            return x509.DNSName(name)

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])])
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(UTC) - timedelta(days=1))
            .not_valid_after(datetime.now(UTC) + timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([general(n) for n in names]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    folder = Path(tempfile.mkdtemp(dir=tmp_path))
    cert_path, key_path = folder / "cert.pem", folder / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    return cert_path, key_path


def _read_request(sock: socket.socket) -> bytes:
    """One request's head and its Content-Length body, as a server reads it."""
    data = bytearray()
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(65536)
        if not chunk:
            return bytes(data)
        data += chunk
    head = data[: data.index(b"\r\n\r\n")]
    found = re.search(rb"(?im)^content-length:[ \t]*([0-9]+)[ \t]*$", bytes(head))
    want = len(head) + 4 + (int(found.group(1)) if found else 0)
    while len(data) < want:
        chunk = sock.recv(65536)
        if not chunk:
            break
        data += chunk
    return bytes(data)


class Upstream:
    """A server on a free loopback port standing in for the call's target, over TLS or plain: it records the bytes of
    each request it is sent, answers `reply` and closes. `seen()` stops it and returns what it recorded. With `hold`
    set to an event, it keeps the connection open after `reply` until the event is set."""

    def __init__(self, tmp_path: Path, *, tls: bool = True, names: tuple[str, ...] = (HOST,)) -> None:
        self.reply = OK_REPLY
        self.pieces: list[bytes] | None = None  # when set, the reply is sent in these pieces, each after a short sleep
        self.hold: threading.Event | None = None
        self.stall: threading.Event | None = None  # when set, accept the connection but never answer the TLS handshake
        # When set, called with the connection once the reply is sent, before `hold` and the close: how the target ends
        # the connection in the orderly close tests.
        self.after: Callable[[socket.socket], None] | None = None
        self.requests: list[bytes] = []
        self.cafile: Path | None = None
        self._ctx: ssl.SSLContext | None = None
        if tls:
            cert, key = _certificate(tmp_path, names)
            self.cafile = cert
            self._ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self._ctx.load_cert_chain(cert, key)
        self._sock = socket.create_server(("127.0.0.1", 0))
        self._sock.settimeout(0.05)
        self.port = self._sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, name="test-egress-upstream", daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except TimeoutError:
                continue
            conn.settimeout(CEILING)
            if self.stall is not None:
                # Hold the accepted connection open without the server-side handshake and never let go on our own: the
                # stall ends only when the test sets the event in its teardown, so the proxy's own open timeout, and
                # nothing else, is what ends the exchange. A CEILING wait here would let a proxy whose dial is back on
                # the long timeout still refuse just in time, hiding the regression.
                self.stall.wait()
                conn.close()
                continue
            try:
                sock = self._ctx.wrap_socket(conn, server_side=True) if self._ctx else conn
            except (ssl.SSLError, OSError):
                conn.close()
                continue
            try:
                self.requests.append(_read_request(sock))
                if self.pieces is not None:
                    for piece in self.pieces:
                        sock.sendall(piece)
                        time.sleep(0.01)  # a gap between reads, so the proxy sees the reply arrive across several recvs
                else:
                    sock.sendall(self.reply)
                if self.after is not None:
                    self.after(sock)
                if self.hold is not None:
                    self.hold.wait(CEILING)
            except (ssl.SSLError, OSError):
                pass
            finally:
                sock.close()

    @property
    def trust(self) -> bytes:
        return self.cafile.read_bytes() if self.cafile else b""

    def seen(self) -> list[bytes]:
        self._stop.set()
        self._thread.join(CEILING)
        self._sock.close()
        return self.requests


def frames_of(data: bytes) -> list[tuple[bytes, bytes]]:
    """Each whole frame in `data`: (its kind byte, its body)."""
    out, at = [], 0
    while at + 4 <= len(data):
        n = int.from_bytes(data[at:at + 4], "big")
        if n < 1 or at + 4 + n > len(data):
            break
        out.append((data[at + 4:at + 5], data[at + 5:at + 4 + n]))
        at += 4 + n
    return out


class Out:
    """The proxy's standard output, a binary stream of frames, with a condition a test waits on."""

    def __init__(self) -> None:
        self.data = bytearray()
        self.cond = threading.Condition()

    def write(self, b) -> int:
        with self.cond:
            self.data += b
            self.cond.notify_all()
        return len(b)

    def flush(self) -> None:
        pass

    def frames(self) -> list[tuple[bytes, bytes]]:
        with self.cond:
            return frames_of(bytes(self.data))

    def events(self) -> list[dict]:
        return [json.loads(body) for kind, body in self.frames() if kind == b"E"]

    def of(self, kind: bytes) -> bytes:
        return b"".join(body for k, body in self.frames() if k == kind)

    def wait_for(self, pred: Callable[[list[dict]], bool]) -> None:
        with self.cond:
            ok = self.cond.wait_for(lambda: pred([json.loads(b) for k, b in frames_of(bytes(self.data)) if k == b"E"]),
                                    CEILING)
        assert ok, self.events()


def frame(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def argv(*, host=HOST, address=ADDRESS, port=443, scheme=None, max_exchanges=4, max_log_bytes=1 << 20, max_body=4096,
         max_reply=1 << 20, until=UNTIL, extra=()) -> list[str]:
    # The call's scheme: http for the plain listener's port 80, https for every other, unless a test names it.
    scheme = scheme or ("http" if port == 80 else "https")
    return ["--listen-port", "9488", "--host", host, "--address", address, "--port", str(port), "--scheme", scheme,
            "--max-exchanges", str(max_exchanges), "--max-log-bytes", str(max_log_bytes), "--max-body", str(max_body),
            "--max-reply", str(max_reply), "--until", str(until), *extra]


class Running:
    """One proxy serving in a thread of the test, with its standard input a pipe the test holds open."""

    def __init__(self, serve, args: list[str], stdin_bytes: bytes, upstream: Upstream) -> None:
        r, w = os.pipe()
        self._w = os.fdopen(w, "wb", buffering=0)
        self._r = os.fdopen(r, "rb", buffering=0)
        self._w.write(stdin_bytes)
        self.out = Out()
        self.dialled: list[tuple[str, int]] = []
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.result: list[int] = []

        def dial(address: str, port: int, timeout: float) -> socket.socket:
            self.dialled.append((address, port))
            return socket.create_connection(("127.0.0.1", upstream.port), timeout)

        self._thread = threading.Thread(
            target=lambda: self.result.append(serve.main(args, self._r, self.out, connect=dial,
                                                         listener=self.listener)),
            name="test-egress-proxy", daemon=True)
        self._thread.start()

    def wait_ready(self) -> None:
        self.out.wait_for(lambda ev: {"ready": True} in ev or any("error" in e for e in ev))
        assert {"ready": True} in self.out.events(), self.out.events()

    def close_stdin(self) -> None:
        if not self._w.closed:
            self._w.close()

    def join(self) -> int:
        self._thread.join(CEILING)
        assert not self._thread.is_alive()
        return self.result[0]

    def end(self) -> None:
        self.close_stdin()
        self._thread.join(CEILING)
        for t in threading.enumerate():
            if t.name == "knight-egress-stdin":
                t.join(CEILING)
        self._r.close()


@pytest.fixture
def start(serve, tmp_path):
    running: list[Running] = []
    upstreams: list[Upstream] = []

    def go(args: list[str] | None = None, *, tls: bool = True, names: tuple[str, ...] | None = None,
           name: str = HOST, trust: bytes | None = None, stdin: bytes | None = None, ready: bool = True):
        upstream = Upstream(tmp_path, tls=tls, names=names or (name,))
        upstreams.append(upstream)
        issued = egress.issue(ENGAGEMENT, CALL, name, _until())
        if stdin is None:
            stdin = (frame(issued.leaf.certificate) + frame(bytes(issued.leaf.key))
                     + frame(upstream.trust if trust is None else trust))
        issued.leaf.zero()
        proxy = Running(serve, args if args is not None else argv(host=name), stdin, upstream)
        proxy.upstream = upstream
        proxy.authority = issued.authority.certificate
        running.append(proxy)
        if ready:
            proxy.wait_ready()
        else:
            proxy.close_stdin()  # a proxy that ends early must not wait on bytes no one will write
        return proxy

    yield go
    for proxy in running:
        proxy.close_stdin()
    for proxy in running:
        proxy.end()
    for upstream in upstreams:
        upstream.seen()


def read_all(sock: socket.socket) -> bytes:
    data = bytearray()
    sock.settimeout(CEILING)
    while True:
        try:
            chunk = sock.recv(65536)
        except (ConnectionResetError, ssl.SSLError):
            break
        if not chunk:
            break
        data += chunk
    return bytes(data)


def plain(proxy: Running, data: bytes) -> bytes:
    """Send `data` to the proxy on a connection of its own and read the answer to its end."""
    with socket.create_connection(("127.0.0.1", proxy.port), CEILING) as s:
        s.sendall(data)
        return read_all(s)


def client_context(authority: bytes) -> ssl.SSLContext:
    """A tool's context: the call's authority as its one trust, TLS 1.2 or later, the name checked."""
    context = ssl.create_default_context(cadata=authority.decode("ascii"))
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def connect_head(authority: str = f"{HOST}:443", host: str | None = None) -> bytes:
    return f"CONNECT {authority} HTTP/1.1\r\nHost: {host or authority}\r\n\r\n".encode()


def tunnel(proxy: Running, *, head: bytes | None = None, sni: str | None = HOST,
           context: ssl.SSLContext | None = None) -> ssl.SSLSocket:
    """A tool's tunnel request, then its TLS handshake with the proxy under `context` (the call's authority by default)."""
    s = socket.create_connection(("127.0.0.1", proxy.port), CEILING)
    try:
        s.sendall(head or connect_head())
        got = bytearray()
        while b"\r\n\r\n" not in got:
            chunk = s.recv(1)
            assert chunk, bytes(got)
            got += chunk
        assert got == b"HTTP/1.1 200 Connection established\r\n\r\n", bytes(got)
        return (context or client_context(proxy.authority)).wrap_socket(s, server_hostname=sni)
    except BaseException:
        s.close()
        raise


def through(proxy: Running, request: bytes, **kw) -> bytes:
    with tunnel(proxy, **kw) as tls:
        tls.sendall(request)
        return read_all(tls)


def refused_with(answer: bytes, code: str) -> None:
    status = b"502 Bad Gateway" if code in ("upstream", "certificate", "cut_403", "cut_429") else b"421 Misdirected Request"
    assert answer.startswith(b"HTTP/1.1 " + status + b"\r\n"), answer
    assert b"\r\nX-Knight-Egress: " + code.encode() + b"\r\n" in answer, answer


def get(path: str = "/", *, host: str = HOST, extra: str = "Connection: close\r\n") -> bytes:
    return f"GET {path} HTTP/1.1\r\nHost: {host}\r\n{extra}\r\n".encode()


# --- refusals on the proxy's own listener, before any tunnel ----------------------------------------------------


@pytest.mark.parametrize("port, data, code", [
    (443, connect_head(f"{OTHER}:443"), "host"),
    (443, connect_head(f"{ADDRESS}:443"), "host"),
    (443, connect_head(f"user@{HOST}:443"), "host"),
    (443, connect_head(f"{HOST}:8443"), "port"),
    (443, connect_head(HOST), "port"),
    (443, connect_head(f"{HOST}:443", host=f"{OTHER}:443"), "host_header"),
    (443, connect_head(f"{HOST}:443") + b"\x16\x03\x01", "malformed"),
    (80, f"GET http://{OTHER}/ HTTP/1.1\r\nHost: {OTHER}\r\nConnection: close\r\n\r\n".encode(), "host"),
    (80, f"GET http://{HOST}:8080/ HTTP/1.1\r\nHost: {HOST}:8080\r\nConnection: close\r\n\r\n".encode(), "port"),
    (443, f"GET http://{HOST}/ HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n".encode(), "port"),
    (80, f"GET https://{HOST}/ HTTP/1.1\r\nHost: {HOST}\r\n\r\n".encode(), "target"),
    (80, f"GET http://{HOST}?q=1 HTTP/1.1\r\nHost: {HOST}\r\n\r\n".encode(), "target"),
    (80, get("/"), "target"),
    (80, b"OPTIONS * HTTP/1.1\r\nHost: tls.lab.test\r\n\r\n", "target"),
    (443, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", "http2"),
    (443, b"\x16\x03\x01\x00\xa5\x01\x00\x00\xa1\x03\x03" + bytes(32), "malformed"),
    (443, b"SSH-2.0-OpenSSH_9.6\r\n\r\n", "malformed"),
    (443, b"GET / HTTP/1.1\nHost: tls.lab.test\n\n", "malformed"),
    (443, b"GET / HTTP/1.1\r\n Host: tls.lab.test\r\n\r\n", "malformed"),
])
def test_a_request_the_listener_refuses_gets_its_fixed_code_and_nothing_is_sent_upstream(start, port, data, code):
    proxy = start(argv(port=port), tls=port == 443)
    answer = plain(proxy, data)
    refused_with(answer, code)
    assert proxy.out.events()[1:] == [{"refused": code}]
    assert proxy.dialled == [] and proxy.upstream.seen() == []
    assert proxy.out.of(b"Q") == b"" and proxy.out.of(b"A") == b""


# --- refusals inside the tunnel ----------------------------------------------------------------------------------


INNER = {
    "another host": (get(host=OTHER), "host_header"),
    "another port": (get(host=f"{HOST}:8443"), "host_header"),
    "no host": (b"GET / HTTP/1.1\r\nConnection: close\r\n\r\n", "host_header"),
    "two hosts": (get(extra=f"Host: {HOST}\r\nConnection: close\r\n"), "host_header"),
    "chunked": (f"POST / HTTP/1.1\r\nHost: {HOST}\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n".encode(),
                "chunked"),
    "no content-length": (f"POST / HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n".encode(), "length"),
    "two content-lengths": (f"POST / HTTP/1.1\r\nHost: {HOST}\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx".encode(),
                            "length"),
    "a signed content-length": (f"POST / HTTP/1.1\r\nHost: {HOST}\r\nContent-Length: +1\r\n\r\nx".encode(), "length"),
    "over the body cap": (f"POST / HTTP/1.1\r\nHost: {HOST}\r\nContent-Length: 4097\r\n\r\n".encode(), "body_cap"),
    "websocket": (get(extra="Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"), "upgrade"),
    "h2c": (get(extra="Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\n"),
            "upgrade"),
    "a second request": (get() + get("/again"), "second_request"),
    "a body then a second request": (f"POST / HTTP/1.1\r\nHost: {HOST}\r\nContent-Length: 2\r\n\r\nhi".encode() + get(),
                                     "second_request"),
    "absolute form inside": (f"GET https://{HOST}/ HTTP/1.1\r\nHost: {HOST}\r\n\r\n".encode(), "target"),
    "connect inside": (connect_head(), "target"),
    "an http/2 preface": (b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", "http2"),
    "non-http bytes": (b"\x00\x01\x02\x03binary\r\n\r\n", "malformed"),
    # A header line that ends in a bare carriage return, the region's last byte, so the old BAD_HEAD
    # (\r[^\n], which needs a byte after the carriage return) let it pass and a lenient upstream could read the tail as
    # a second, unframed request. BAD_HEAD now uses \r(?!\n), which catches a carriage return at the end too.
    "a bare carriage return ending the head": (f"GET / HTTP/1.1\r\nHost: {HOST}\r\nX-A: v\r\r\n\r\n".encode(), "malformed"),
}


def test_a_head_whose_crlf_falls_across_two_reads_is_not_refused(start, serve):
    # The bare-CR fix must not refuse an honest head whose line break is split across two reads. The head
    # is sent in two writes with a carriage return the last byte of the first; the proxy does not check that trailing one
    # until the next read brings its line feed, so the request forwards. The old \r(?!\n) refused the first read.
    import time as _t
    proxy = start(argv(port=80), tls=False)
    head = b"GET http://tls.lab.test/ HTTP/1.1\r\nHost: tls.lab.test\r\nConnection: close\r\n\r\n"
    at = head.index(b"\r\n\r\n") + 1  # split just after the first carriage return of the blank-line sequence
    with socket.create_connection(("127.0.0.1", proxy.port), CEILING) as s:
        s.sendall(head[:at])
        _t.sleep(0.2)
        s.sendall(head[at:])
        answer = read_all(s)
    assert b"X-Knight-Egress: malformed" not in answer
    assert {"refused": "malformed"} not in proxy.out.events(), proxy.out.events()
    assert proxy.dialled == [(ADDRESS, 80)]  # the request reached the upstream


@pytest.mark.parametrize("case", sorted(INNER))
def test_a_request_inside_the_tunnel_the_proxy_refuses_gets_its_fixed_code_and_nothing_is_sent_upstream(start, case):
    data, code = INNER[case]
    proxy = start()
    refused_with(through(proxy, data), code)
    assert proxy.out.events()[1:] == [{"refused": code}]
    assert proxy.dialled == [] and proxy.upstream.seen() == []


def test_an_sni_that_is_not_the_calls_name_is_refused_in_the_handshake(start):
    proxy = start()
    context = client_context(proxy.authority)
    context.check_hostname = False
    for sni in (OTHER, None):
        with pytest.raises((ssl.SSLError, OSError)):
            through(proxy, get(), sni=sni, context=context)
    proxy.out.wait_for(lambda ev: ev.count({"refused": "sni"}) == 2)
    assert proxy.out.events()[1:] == [{"refused": "sni"}, {"refused": "sni"}]
    assert proxy.dialled == [] and proxy.upstream.seen() == []


def test_a_tool_that_trusts_another_authority_gets_no_session(start):
    proxy = start()
    theirs = egress.issue(ENGAGEMENT, "f" * 32, HOST, _until())
    theirs.leaf.zero()
    with pytest.raises(ssl.SSLCertVerificationError):
        through(proxy, get(), context=client_context(theirs.authority.certificate))
    proxy.out.wait_for(lambda ev: {"refused": "handshake"} in ev)
    assert proxy.dialled == [] and proxy.upstream.seen() == []


def test_an_h2_only_client_gets_no_protocol_and_its_preface_is_refused(start):
    proxy = start()
    context = client_context(proxy.authority)
    context.set_alpn_protocols(["h2"])
    with tunnel(proxy, context=context) as tls:
        assert tls.selected_alpn_protocol() is None
        tls.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + bytes(9))
        refused_with(read_all(tls), "http2")
    # The control: a client that offers both is given http/1.1.
    context = client_context(proxy.authority)
    context.set_alpn_protocols(["h2", "http/1.1"])
    with tunnel(proxy, context=context) as tls:
        assert tls.selected_alpn_protocol() == "http/1.1"
        tls.sendall(get())
        assert read_all(tls) == OK_REPLY
    assert len(proxy.upstream.seen()) == 1


@pytest.mark.filterwarnings("ignore:ssl.TLSVersion.TLSv1_1 is deprecated:DeprecationWarning")
def test_tls_below_1_2_is_refused_on_both_sides(serve, start):
    issued = egress.issue(ENGAGEMENT, CALL, HOST, _until())
    server = serve.server_context(bytearray(issued.leaf.certificate), bytearray(issued.leaf.key))
    issued.leaf.zero()
    upstream = serve.upstream_context(bytearray())
    assert server.minimum_version == ssl.TLSVersion.TLSv1_3 and upstream.minimum_version == ssl.TLSVersion.TLSv1_2
    assert upstream.verify_mode == ssl.CERT_REQUIRED and upstream.check_hostname
    proxy = start()
    old = client_context(proxy.authority)
    old.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    old.maximum_version = ssl.TLSVersion.TLSv1_1
    with pytest.raises((ssl.SSLError, OSError)):
        through(proxy, get(), context=old)
    proxy.out.wait_for(lambda ev: {"refused": "handshake"} in ev)
    assert proxy.dialled == []


def test_the_tools_side_refuses_tls_1_2_and_serves_tls_1_3(serve, start):
    # It failed before the TLS 1.3 floor: the tool's side took TLS 1.2. Knight is both ends of
    # this link (the leaf is the call's own), so its floor is TLS 1.3; the upstream side, to a target, stays 1.2.
    proxy = start()
    old = client_context(proxy.authority)
    old.maximum_version = ssl.TLSVersion.TLSv1_2
    with pytest.raises((ssl.SSLError, OSError)):
        through(proxy, get(), context=old)
    proxy.out.wait_for(lambda ev: {"refused": "handshake"} in ev)
    assert proxy.dialled == [] and proxy.upstream.seen() == []
    # The control: a TLS 1.3 client is served.
    proxy = start()
    with tunnel(proxy) as tls:
        assert tls.version() == "TLSv1.3"
        tls.sendall(get())
        assert read_all(tls) == OK_REPLY
    assert len(proxy.upstream.seen()) == 1
    issued = egress.issue(ENGAGEMENT, CALL, HOST, _until())
    server = serve.server_context(bytearray(issued.leaf.certificate), bytearray(issued.leaf.key))
    issued.leaf.zero()
    assert server.minimum_version == ssl.TLSVersion.TLSv1_3
    assert serve.upstream_context(bytearray()).minimum_version == ssl.TLSVersion.TLSv1_2


# --- forwarding --------------------------------------------------------------------------------------------------


def test_tls_through_the_leaf_is_ended_and_the_request_forwarded_as_the_tool_sent_it(start):
    proxy = start()
    request = (f"GET /rest/products?q={MARKER.decode()} HTTP/1.1\r\nHost: {HOST}\r\n"
               "User-Agent: knight-replay (authorized security test)\r\nAccept: */*\r\nConnection: close\r\n\r\n"
               ).encode()
    with tunnel(proxy) as tls:
        assert tls.version() in ("TLSv1.2", "TLSv1.3") and tls.selected_alpn_protocol() in (None, "http/1.1")
        assert tls.getpeercert()["subjectAltName"] == (("DNS", HOST),)
        tls.sendall(request)
        assert read_all(tls) == OK_REPLY
    assert proxy.upstream.seen() == [request]
    assert proxy.dialled == [(ADDRESS, 443)]
    assert proxy.out.of(b"Q") == request and proxy.out.of(b"A") == OK_REPLY
    assert proxy.out.events()[1:] == [
        {"exchange": 1, "scheme": "https"},
        {"exchanged": 1, "request_bytes": len(request), "response_bytes": len(OK_REPLY), "status": 200}]


def test_a_host_with_the_port_and_a_body_with_its_length_are_forwarded(start):
    proxy = start()
    body = b"name=" + MARKER
    request = (f"POST /login HTTP/1.1\r\nHost: {HOST}:443\r\nContent-Type: application/x-www-form-urlencoded\r\n"
               f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode() + body
    assert through(proxy, request) == OK_REPLY
    assert proxy.upstream.seen() == [request] and proxy.out.of(b"Q") == request


def test_a_request_without_connection_close_goes_upstream_with_it_in_place_of_its_own(start):
    proxy = start()
    sent = get(extra="Connection: keep-alive\r\nKeep-Alive: timeout=5\r\nAccept: */*\r\n")
    assert through(proxy, sent) == OK_REPLY
    forwarded = f"GET / HTTP/1.1\r\nHost: {HOST}\r\nAccept: */*\r\nConnection: close\r\n\r\n".encode()
    assert proxy.upstream.seen() == [forwarded] and proxy.out.of(b"Q") == forwarded


@pytest.mark.parametrize("target, host", [(f"http://{HOST}/a?b=1", HOST), (f"http://{HOST}:80/a?b=1", f"{HOST}:80"),
                                          (f"HTTP://{HOST.upper()}/a?b=1", HOST)])
def test_plain_http_to_the_approved_port_is_forwarded_and_logged(start, target, host):
    proxy = start(argv(port=80), tls=False)
    answer = plain(proxy, f"GET {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
    assert answer == OK_REPLY
    forwarded = f"GET /a?b=1 HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
    assert proxy.upstream.seen() == [forwarded]
    assert proxy.dialled == [(ADDRESS, 80)]
    assert proxy.out.of(b"Q") == forwarded and proxy.out.of(b"A") == OK_REPLY
    assert proxy.out.events()[1:] == [
        {"exchange": 1, "scheme": "http"},
        {"exchanged": 1, "request_bytes": len(forwarded), "response_bytes": len(OK_REPLY), "status": 200}]


def test_an_address_target_has_no_sni_and_its_host_is_the_address(start):
    proxy = start(argv(host=ADDRESS), name=ADDRESS)
    request = get(host=ADDRESS)
    assert through(proxy, request, head=connect_head(f"{ADDRESS}:443"), sni=ADDRESS) == OK_REPLY
    assert proxy.upstream.seen() == [request] and proxy.dialled == [(ADDRESS, 443)]


def test_the_upstream_certificate_is_checked_against_the_calls_name(start):
    # A lab certificate for the name, given as the trust, passes; that is the control for the two refusals.
    proxy = start()
    assert through(proxy, get()) == OK_REPLY
    assert len(proxy.upstream.seen()) == 1
    # A certificate for another name, trusted all the same, is refused, and so is the name's own certificate when
    # the trust is the image's store, which never signed it.
    for proxy in (start(names=(OTHER,)), start(trust=b"")):
        refused_with(through(proxy, get()), "certificate")
        assert proxy.out.events()[1:] == [{"refused": "certificate"}]
        assert proxy.dialled == [(ADDRESS, 443)] and proxy.upstream.seen() == []
        assert proxy.out.of(b"Q") == b""


def test_an_upstream_that_cannot_be_reached_is_refused_as_upstream(start, serve):
    proxy = start()
    proxy.upstream.seen()  # its listener is closed, so the dial fails
    refused_with(through(proxy, get()), "upstream")
    assert proxy.out.events()[1:] == [{"refused": "upstream"}]


TRUNCATED = {
    # The head promises 100 body bytes, the upstream sends 7 and closes: the reply never reached the end it gave.
    "a body cut short": b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\npartial",
    "a head cut short": b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n",
    "a status line that is not HTTP": b"SSH-2.0-OpenSSH_9.6\r\n\r\n",
    # A chunked reply the upstream closes before its terminating zero chunk is not whole, as a short
    # Content-Length is not: it is refused upstream, never framed as if the partial body were the reply.
    "a chunked body cut before its zero chunk": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n4\r\nKNIG\r\n",
}


@pytest.mark.parametrize("scheme", ["https", "http"])
@pytest.mark.parametrize("case", sorted(TRUNCATED))
def test_an_upstream_reply_that_is_not_whole_is_refused_as_upstream_and_never_framed(start, case, scheme):
    # The upstream closes with no hold, so the proxy reads its end of file before the reply is whole. A
    # reply cut short of its Content-Length is refused upstream; it is never framed or sent as if it were the reply.
    request = get()  # as it goes upstream, from the tunnel or from the absolute form on plain http
    proxy = start() if scheme == "https" else start(argv(port=80), tls=False)
    proxy.upstream.reply = TRUNCATED[case]
    if scheme == "https":
        answer = through(proxy, request)
    else:
        answer = plain(proxy, f"GET http://{HOST}/ HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n".encode())
    refused_with(answer, "upstream")
    assert b"partial" not in answer
    assert proxy.out.events()[1:] == [{"exchange": 1, "scheme": scheme}, {"refused": "upstream"}]
    assert not [e for e in proxy.out.events() if "exchanged" in e]
    assert proxy.out.of(b"Q") == request and proxy.out.of(b"A") == b""
    assert proxy.upstream.seen() == [request]


def test_a_whole_chunked_reply_is_accepted_and_framed(start):
    # The accept side of _chunked_whole, the counterpart to the truncated cases above. A chunked
    # reply that reaches its terminating zero chunk within the grammar is whole: the proxy frames it and sends it on, it
    # is not refused. This pins the two boundaries of the chunk-size scan in serve.py _chunked_whole: a line end must be
    # found and the chunk-size line must be within the 8 KiB cap. A mutant that flips either boundary refuses every
    # valid chunked reply, so only a reply the proxy accepts whole catches it.
    proxy = start()
    reply = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
    proxy.upstream.reply = reply
    assert through(proxy, get()) == reply  # read to the upstream close and framed whole, not refused
    assert proxy.out.of(b"A") == reply
    assert [e for e in proxy.out.events() if "exchanged" in e]


def test_a_whole_chunked_reply_is_framed_even_when_the_target_holds_the_connection_open(start, serve, monkeypatch):
    # A target that sends a whole chunked reply and then holds the connection open is framed at once, not
    # read to the reply clock. The clock is cut below the upstream's hold so that, before the fix (which read a chunked
    # reply to the upstream's close), the held connection timed the exchange out and nothing was framed; the fix stops
    # once the zero chunk and the trailer's empty line are in the buffer, so the reply is framed while still held open.
    monkeypatch.setattr(serve, "REPLY_SECONDS", 2.0)
    proxy = start()
    proxy.upstream.hold = threading.Event()  # the upstream holds the connection open well past the cut reply clock
    reply = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
    proxy.upstream.reply = reply
    try:
        answer = through(proxy, get())
        assert answer == reply, answer
        assert proxy.out.of(b"A") == reply
        assert [e for e in proxy.out.events() if "exchanged" in e]
    finally:
        proxy.upstream.hold.set()  # let the upstream thread close and end so teardown does not wait on it


def test_the_whole_chunked_check_reads_the_stop_on_a_fixed_cadence(serve):
    # The one whole-reply check at the close reads the stop once every CHUNKS_PER_STOP chunks, so a body
    # near the reply cap does not block a halt or the window end for the seconds a single pass takes, and does not read
    # it on every chunk either. A stop already set ends the check; with none set the same body is whole.
    chunks = 3 * serve.CHUNKS_PER_STOP
    body = b"1\r\nx\r\n" * chunks + b"0\r\n\r\n"
    reads = {"n": 0}

    def not_stopped() -> bool:
        reads["n"] += 1
        return False

    assert serve._chunked_whole(body, not_stopped) is True
    assert reads["n"] == chunks // serve.CHUNKS_PER_STOP  # read once per CHUNKS_PER_STOP chunks, never every chunk
    with pytest.raises(serve.Refused) as refused:
        serve._chunked_whole(body, lambda: True)
    assert refused.value.code == "call_ended"
    assert serve._chunked_whole(body) is True  # the stop callback stays optional, as the harness-side guard needs none


def test_the_whole_chunked_check_bounds_the_trailer_without_materialising_it(serve):
    # The trailer after the zero chunk is walked one line at a time with no copy. A `.split(b"\r\n")` there
    # built one object per trailer line, ~12 to 19x the trailer's bytes, enough for a target's trailer of tiny lines to
    # drive the proxy's resident memory past its 128 MiB cgroup. The accept and refuse behaviour is unchanged, and the stop is read on
    # the CHUNKS_PER_STOP cadence here too, which the old `.split` pass did not do.
    trailer = b"xy\r\n" * (3 * serve.CHUNKS_PER_STOP)  # many two-byte trailer lines after the zero chunk
    whole = b"0\r\n" + trailer + b"\r\n"
    assert serve._chunked_whole(whole) is True  # many tiny trailer lines are whole, not refused
    over = b"0\r\n" + b"x" * (serve.REPLY_LINE_MAX + 1) + b"\r\n"
    assert serve._chunked_whole(over) is False  # one trailer line past the 8 KiB cap is not whole
    with pytest.raises(serve.Refused) as refused:
        serve._chunked_whole(whole, lambda: True)  # the stop is read while the trailer is walked
    assert refused.value.code == "call_ended"


def test_the_whole_chunked_check_reads_the_trailer_stop_on_the_cadence_not_every_line(serve):
    # Inside the trailer walk the stop is read once every CHUNKS_PER_STOP trailer lines, the same cadence
    # as the chunk loop, not on every line. A trailer near the reply cap is many lines; reading the stop on each would be
    # the cost the cadence exists to avoid. The bounds test above pins that the stop is read in the trailer at all; this pins how
    # often, so the mutant dropping `seen % CHUNKS_PER_STOP == 0 and` (reading it on every line) is caught.
    lines = 3 * serve.CHUNKS_PER_STOP
    body = b"0\r\n" + b"t\r\n" * lines + b"\r\n"  # a zero chunk, then many tiny trailer lines, then the empty line
    reads = {"n": 0}

    def not_stopped() -> bool:
        reads["n"] += 1
        return False

    assert serve._chunked_whole(body, not_stopped) is True
    assert reads["n"] == 3  # once per CHUNKS_PER_STOP lines across the trailer, never once per line (which would be `lines`)


def test_both_trailer_walks_agree_at_the_line_cap_and_a_cut(serve):
    # The proxy's _chunked_whole and the harness's _dechunk walk a chunked trailer by the same rule, so
    # they accept and refuse the same trailers. Pinned at the boundaries that tell the walk's comparisons apart: a trailer
    # line of exactly the 8 KiB cap is whole, one past it is not, and a final line with no `\r\n` is whole at the cap but
    # not past it. The last-line case covers both sides of its `<=` (an unterminated line of exactly the cap is whole),
    # which cap+1 alone cannot. A cap-length line that is not first (preceded by a short line)
    # pins the per-line advance: a `nl + 1` advance would start the later line on its `\n` and measure it one byte long,
    # refusing a cap-length line only when it is not first.
    assert serve.REPLY_LINE_MAX == egress.REPLY_LINE_MAX  # the two copies share the one canonical line cap
    cap = egress.REPLY_LINE_MAX
    cases = {
        "at the cap, whole": (b"0\r\n" + b"x" * cap + b"\r\n\r\n", True),
        "past the cap": (b"0\r\n" + b"x" * (cap + 1) + b"\r\n\r\n", False),
        "cut at the cap, whole": (b"0\r\n" + b"x" * cap, True),
        "cut mid-line over the cap": (b"0\r\n" + b"x" * (cap + 1), False),
        "cap line after a short line, whole": (b"0\r\na\r\n" + b"x" * cap + b"\r\n\r\n", True),
        "cap line after a short line, cut": (b"0\r\na\r\n" + b"x" * cap, True),
        "past the cap after a short line": (b"0\r\na\r\n" + b"x" * (cap + 1) + b"\r\n\r\n", False),
    }
    for name, (body, expected) in cases.items():
        assert serve._chunked_whole(body) is expected, f"proxy: {name}"
        assert (egress._dechunk(body, egress.REPLY_BODY_CAP) is not None) is expected, f"harness: {name}"


def test_the_reply_cap_is_tied_to_the_proxys_memory():
    # The reply cap is one conservative eighth of the proxy's own 128 MiB cgroup, not a bare literal. With the
    # allocation-free trailer walk the proxy's peak is about two to three times the reply plus its TLS baseline, so one
    # eighth of its memory stays well under the limit. MEMORY_BYTES is the MEMORY string the container runs with, as a
    # number, so a change to one that leaves the other behind is caught here.
    assert egress.MEMORY_BYTES == int(egress.MEMORY.rstrip("m")) * 1024 * 1024
    assert egress.MAX_REPLY == egress.MEMORY_BYTES // 8
    # The worst-case peak is about three times the reply plus the proxy's fixed baseline (interpreter, the loaded TLS
    # stack and the trust store: measured ~17 to 22 MiB resident before any reply). Counting that baseline, the cap still
    # fits under the cgroup, so the bound stays a guarantee even if MEMORY is lowered, not just a margin at today's value.
    baseline = 32 * 1024 * 1024  # conservative, above the measured ~22 MiB
    assert 3 * egress.MAX_REPLY + baseline <= egress.MEMORY_BYTES


def test_chunked_end_locates_a_whole_message_and_resumes_across_reads(serve):
    # The resumable scanner that lets read_reply stop once a chunked reply is whole. It returns
    # (at, trailer_at, end): end is the index just past the zero chunk and the trailer's empty line when the whole
    # message is in, else None; at and trailer_at are how far the whole data chunks and the whole trailer lines reach,
    # so each chunk and each trailer line is walked once and nothing before them is read again.
    end = serve._chunked_end
    whole = b"5\r\nhello\r\n0\r\n\r\n"
    assert end(whole, 0, 0) == (10, 13, len(whole))  # past the data chunk, the trailer start, end past the empty line
    binary = b"4\r\na\r\nb\r\n0\r\n\r\n"  # chunk data may hold a carriage return and line feed: the size, not a scan for them, bounds the chunk
    assert end(binary, 0, 0) == (9, 12, len(binary))
    two = b"2\r\nab\r\n3\r\ncde\r\n0\r\n\r\n"  # two data chunks then the zero chunk: each whole chunk is walked once
    assert end(two, 0, 0) == (15, 18, len(two))
    trailer = b"0\r\nX-T: v\r\n\r\n"  # a trailer line before the empty line is part of the message's end
    assert end(trailer, 0, 0) == (0, 11, len(trailer))
    ext = b"5;name=v\r\nhello\r\n0\r\n\r\n"  # a chunk extension after the size is allowed
    assert end(ext, 0, 0) == (17, 20, len(ext))
    # Not yet whole: the data chunk is short, the trailer's empty line is missing, or the size line has no end.
    assert end(b"5\r\nhel", 0, 0) == (0, 0, None)             # the data chunk has not all arrived
    assert end(b"5\r\nhello\r\n0\r\n", 0, 0) == (10, 13, None)  # the trailer's empty line has not arrived; resume at the trailer
    assert end(b"5", 0, 0) == (0, 0, None)                     # the size line has no end yet
    assert end(b"zz\r\nxx\r\n", 0, 0) == (0, 0, None)          # a size that is not canonical hex is left to the close
    assert end(b"\r\nxx\r\n", 0, 0) == (0, 0, None)            # an empty size line is not a chunk size, left to the close
    assert end(b"5\r\nhelloXX0\r\n\r\n", 0, 0) == (0, 0, None)  # a data chunk whose trailing two bytes are not a carriage return and line feed is not whole
    # Resuming the data chunk: the half-arrived body completes when the empty line comes, resuming at the trailer.
    half = b"5\r\nhello\r\n0\r\n"
    at, trailer_at, hit = end(half, 0, 0)
    assert hit is None and (at, trailer_at) == (10, 13)
    assert end(half + b"\r\n", at, trailer_at) == (10, 13, len(half) + 2)  # resumes at the trailer, not from the start
    # The trailer is walked once. A first read ends mid-trailer, advancing trailer_at past the whole lines; the
    # next read resumes there and never re-reads the lines already seen (a mutant that returns the zero chunk re-scans).
    at, trailer_at, hit = end(b"0\r\nX: a\r\n", 0, 0)
    assert hit is None and (at, trailer_at) == (0, 9)  # trailer_at advanced past the first whole trailer line
    assert end(b"0\r\nX: a\r\nY: b\r\n\r\n", 0, trailer_at) == (0, 15, 17)  # resumes at Y, not re-reading X
    # Resume on a buffer whose bytes before `at` are not valid chunk grammar; the end is still found, which a
    # scan that ignored `at` and restarted from 0 would not find (it would choke on the leading bytes).
    assert end(b"GARBAGE!!!0\r\n\r\n", 10, 0) == (10, 13, 15)


def test_the_upstream_send_stops_mid_send_when_the_socket_is_full(serve, monkeypatch):
    # A stop landing while a slow upstream is being written to ends the send, not only one set before it.
    # Fill a small send buffer with a payload the peer never reads so send blocks; a stop turning true during the write
    # refuses call_ended well under UPSTREAM_SECONDS, with fewer bytes than the payload drained.
    monkeypatch.setattr(serve, "POLL_SECONDS", 0.02)
    left, right = socket.socketpair()
    left.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
    right.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    payload = b"x" * (8 * 1024 * 1024)
    checks = [0]

    class Caller:
        a = type("A", (), {"until": serve.now() + 100})()

        def ended(self) -> bool:
            checks[0] += 1
            return checks[0] >= 2  # false on the first check (one send happens), true while the next send blocks

    began = time.monotonic()
    try:
        with pytest.raises(serve.Refused) as refused:
            serve.Proxy.send_all(Caller(), left, payload, time.monotonic() + serve.UPSTREAM_SECONDS)
        assert refused.value.code == "call_ended"
        assert time.monotonic() - began < serve.UPSTREAM_SECONDS  # the stop landed, not the whole-send timeout
        right.setblocking(False)
        drained = 0
        try:
            while piece := right.recv(1 << 20):
                drained += len(piece)
        except (BlockingIOError, OSError):
            pass
        assert 0 < drained < len(payload)  # a send moved bytes, but not the whole payload
    finally:
        left.close()
        right.close()


def test_forward_sends_the_request_upstream_through_send_all(start, serve, monkeypatch):
    # Forward sends the request upstream through send_all (the poll loop that reads the stop), not a bare
    # up.sendall. Reverting the call site to up.sendall is caught here: send_all is never called for the request then.
    sent = []
    real = serve.Proxy.send_all

    def spy(self, sock, data, deadline):
        sent.append(data)
        return real(self, sock, data, deadline)

    monkeypatch.setattr(serve.Proxy, "send_all", spy)
    proxy = start()
    assert through(proxy, get()) == OK_REPLY
    assert len(sent) == 1 and sent[0] == proxy.out.of(b"Q")  # the one upstream send is the request, through send_all


def test_read_reply_reads_the_stop_in_the_whole_check_at_the_close(serve):
    # read_reply hands self.ended to the whole-reply check, so a stop landing while that check walks a
    # large chunked body at the close ends the call. A chunked reply of more than CHUNKS_PER_STOP data chunks that never
    # reaches its zero chunk, then an upstream close with the stop set: the call ends call_ended, not upstream.
    body = b"1\r\nx\r\n" * (serve.CHUNKS_PER_STOP + 1)  # many chunks, no zero chunk: not whole
    reply = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n" + body
    stop = [False]

    class FakeSock:
        def __init__(self) -> None:
            self.reads = 0

        def settimeout(self, _: float) -> None:
            pass

        def recv(self, _: int) -> bytes:
            self.reads += 1
            if self.reads == 1:
                return reply
            stop[0] = True  # the stop lands as the upstream closes
            return b""

    class FakeProxy:
        a = type("A", (), {"max_reply": 32 * 1024 * 1024})()
        reply_shape = serve.Proxy.reply_shape
        stop_reply = re.compile(rb"HTTP/1\.[01] (403|429)(?![0-9])")  # as a proxy with the default stops holds it

        def ended(self) -> bool:
            return stop[0]

    with pytest.raises(serve.Refused) as refused:
        serve.Proxy.read_reply(FakeProxy(), FakeSock(), b"GET")
    assert refused.value.code == "call_ended"


def test_a_chunked_reply_arriving_in_pieces_is_framed_whole(start, serve, monkeypatch):
    # A chunked reply split across several reads (head, half a chunk, the rest, a trailer line, the empty
    # line) is framed whole on a held connection, pinning the chunk_at and trailer_at threading across reads, not only
    # one-shot delivery.
    monkeypatch.setattr(serve, "REPLY_SECONDS", 3.0)
    proxy = start()
    proxy.upstream.hold = threading.Event()
    head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
    reply = head + b"5\r\nhello\r\n3\r\nabc\r\n0\r\nX-T: v\r\n\r\n"
    proxy.upstream.pieces = [head + b"5\r\nhel", b"lo\r\n3\r\na", b"bc\r\n0\r\n", b"X-T: v\r\n", b"\r\n"]
    try:
        assert through(proxy, get()) == reply
        assert proxy.out.of(b"A") == reply
    finally:
        proxy.upstream.hold.set()


def test_bytes_past_a_held_chunked_reply_are_trimmed_from_the_frame(start, serve, monkeypatch):
    # The del buf[end:] trim drops bytes past the framed message on a held connection, so the A record is
    # exactly the reply. A mutant that keeps them frames the trailing junk into the record.
    monkeypatch.setattr(serve, "REPLY_SECONDS", 3.0)
    proxy = start()
    proxy.upstream.hold = threading.Event()
    reply = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
    proxy.upstream.reply = reply + b"JUNKJUNKJUNK"
    try:
        assert through(proxy, get()) == reply
        assert proxy.out.of(b"A") == reply
    finally:
        proxy.upstream.hold.set()


def test_the_upstream_send_reads_the_stop_and_otherwise_sends_every_byte(serve):
    # The request goes upstream through the same poll loop recv uses, so a stop lands on the send path
    # too, not only after the whole send timeout. A stop already set refuses before a byte is sent; with none set, all
    # the bytes arrive.
    class Caller:
        def __init__(self, stopped: bool) -> None:
            self._stopped, self.a = stopped, type("A", (), {"until": serve.now() + 100})()

        def ended(self) -> bool:
            return self._stopped

    stopped_left, stopped_right = socket.socketpair()
    going_left, going_right = socket.socketpair()
    try:
        with pytest.raises(serve.Refused) as refused:
            serve.Proxy.send_all(Caller(True), stopped_left, b"x" * 10, time.monotonic() + 30)
        assert refused.value.code == "call_ended"
        serve.Proxy.send_all(Caller(False), going_left, b"knight", time.monotonic() + 30)
        assert going_right.recv(64) == b"knight"
        # the deadline, not only the stop, ends the send: one already past refuses upstream before a byte goes
        with pytest.raises(serve.Refused) as past:
            serve.Proxy.send_all(Caller(False), going_left, b"x" * 10, time.monotonic() - 1)
        assert past.value.code == "upstream"
    finally:
        for s in (stopped_left, stopped_right, going_left, going_right):
            s.close()


# The proxy half of the one canonical reply grammar (reply_shape, read_reply, _chunked_whole) must
# refuse upstream, before framing, every reply the harness reads as no reply, so the record says a refusal and never a
# reply the three readers would disagree on. The table of refused replies is the harness's own (one shared source, so a
# case added to one reaches both), driven here through the real proxy.
from test_run_egress import REPLY_FAIL_CLOSED  # noqa: E402 - the one shared table of refused replies


@pytest.mark.parametrize("name", sorted(REPLY_FAIL_CLOSED))
def test_the_proxy_refuses_every_reply_the_harness_fails_closed_on(start, name):
    method, reply = REPLY_FAIL_CLOSED[name]
    proxy = start()
    proxy.upstream.reply = reply
    # The method the proxy framed the reply for: a bodiless reply (a HEAD reply, or a 204/304/101) must be refused by the
    # same head checks, not framed. GET entries drive with GET; a HEAD entry with a HEAD request.
    request = f"{method.decode()} / HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n".encode()
    answer = through(proxy, request)
    refused_with(answer, "upstream")
    assert proxy.out.of(b"A") == b"", name  # nothing was framed
    assert not [e for e in proxy.out.events() if "exchanged" in e], name


def test_the_proxy_refuses_a_reply_head_past_the_cap(start, serve):
    # A reply head past REPLY_HEAD_MAX is refused upstream, the ceiling the harness parser also holds, so
    # a huge head is never framed, even when no one line is past the 8 KiB line cap. max_reply is well above the head cap,
    # so this is the head cap, not the reply cap.
    proxy = start()
    head = b"\r\n".join(b"X-%d: " % i + b"a" * (7 * 1024) for i in range(10))  # ten lines, each under 8 KiB, over 64 KiB total
    proxy.upstream.reply = b"HTTP/1.1 200 OK\r\n" + head + b"\r\nConnection: close\r\n\r\n"
    assert len(proxy.upstream.reply) > serve.REPLY_HEAD_MAX
    refused_with(through(proxy, get()), "upstream")
    assert proxy.out.of(b"A") == b""


def test_the_proxy_frames_a_101_head_only_and_pins_the_head_line_ceiling(start, serve):
    # The proxy's half of the two framing rules. A 101 carrying a Content-Length body is framed head only
    # (its body not read), as the harness and http.client read it. The head-line ceiling is pinned on both sides: a head
    # of exactly 99 lines is framed, one of exactly 100 is refused upstream, so REPLY_HEADERS_MAX is 99 exactly (a looser
    # or tighter ceiling fails one arm), the count http.client takes before it raises.
    assert serve.REPLY_HEADERS_MAX == 99
    proxy = start()
    proxy.upstream.reply = b"HTTP/1.1 101 Switching Protocols\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
    answer = through(proxy, get())
    assert answer.startswith(b"HTTP/1.1 101"), answer
    assert proxy.out.of(b"A").startswith(b"HTTP/1.1 101") and b"ok" not in proxy.out.of(b"A")  # head only, body not framed
    proxy = start()
    at_99 = b"".join(b"X-%d: v\r\n" % i for i in range(98)) + b"Connection: close\r\n"  # 98 + Connection = 99 head lines
    proxy.upstream.reply = b"HTTP/1.1 200 OK\r\n" + at_99 + b"\r\nbody"
    assert through(proxy, get()).startswith(b"HTTP/1.1 200 OK")
    assert proxy.out.of(b"A").startswith(b"HTTP/1.1 200 OK") and b"body" in proxy.out.of(b"A")  # 99 head lines framed
    proxy = start()
    at_100 = b"".join(b"X-%d: v\r\n" % i for i in range(99)) + b"Connection: close\r\n"  # 99 + Connection = 100 head lines
    proxy.upstream.reply = b"HTTP/1.1 200 OK\r\n" + at_100 + b"\r\nbody"
    refused_with(through(proxy, get()), "upstream")
    assert proxy.out.of(b"A") == b""


def test_the_request_header_parser_is_linear_on_a_long_whitespace_value(serve):
    # The request-head parser splits the value off the first colon and strips it in code, never
    # with the old backtracking `(.*?)[ \t]*` that was quadratic on a long whitespace run ending in a non-space (about
    # 20 s for a 64 KiB run; a run with nothing after it the old pattern read linearly, so the non-space is the catch).
    # The request head takes no 8 KiB line cap, so parse reads a 64 KiB value in well under a second.
    import time
    head = b"GET / HTTP/1.1\r\nHost: tls.lab.test\r\nX-Pad: a" + b" " * (64 * 1024) + b"b"
    began = time.thread_time()
    method, target, lines, headers = serve.Proxy.parse(None, head)
    took = time.thread_time() - began
    assert method == b"GET" and (b"x-pad", b"a" + b" " * (64 * 1024) + b"b") in headers, headers[:1]
    assert took < 2.0, took


def test_an_interim_1xx_reply_is_skipped_and_the_real_reply_is_framed(start, serve):
    # A 100 Continue (any 1xx but a 101 upgrade) carries no body and is not the reply; the proxy drops
    # its head and frames the real reply that follows, so the interim status is never taken as the reply's.
    proxy = start()
    proxy.upstream.reply = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
    answer = through(proxy, get())
    assert b"HTTP/1.1 200 OK" in answer and b"100 Continue" not in answer
    exchanged = [e for e in proxy.out.events() if "exchanged" in e]
    assert exchanged and exchanged[0]["status"] == 200, proxy.out.events()
    assert proxy.out.of(b"A").startswith(b"HTTP/1.1 200 OK")  # the framed reply is the real one, not the 1xx


def test_the_upstream_dial_and_tls_handshake_share_one_open_timeout(start, serve, monkeypatch):
    # The dial and the TLS handshake share one OPEN_SECONDS deadline, so a target that answers the SYN
    # late and then stalls the handshake is refused within OPEN_SECONDS, under the parent's CLOSE_SECONDS, not within
    # dial + OPEN_SECONDS. OPEN_SECONDS is shortened and the dial made to answer late (most of it); the stalled
    # handshake is then refused in well under dial + OPEN_SECONDS. Before the fix the handshake got a fresh
    # OPEN_SECONDS and the two could total twice the bound, past the parent's kill window.
    assert serve.OPEN_SECONDS < egress.CLOSE_SECONDS
    # The close of the stalled socket takes its bound from what the open left, so it adds nothing here.
    # Its own bound is made four times longer with the open's, so a close that took it whole would
    # end past the limit below too, at 8 s.
    monkeypatch.setattr(serve, "OPEN_SECONDS", 4.0)
    monkeypatch.setattr(serve, "UPSTREAM_CLOSE_SECONDS", 4.0)
    proxy = start()
    up_port = proxy.upstream.port
    real_connect = socket.create_connection

    def slow(address, timeout=None, *a, **k):
        if address[1] == up_port:
            time.sleep(3.2)  # the dial answers the SYN late, consuming most of OPEN_SECONDS
        return real_connect(address, timeout, *a, **k)

    monkeypatch.setattr(socket, "create_connection", slow)
    proxy.upstream.stall = threading.Event()
    try:
        began = time.monotonic()
        answer = through(proxy, get())
        took = time.monotonic() - began
        refused_with(answer, "upstream")
        # The shared deadline makes the total about OPEN_SECONDS (dial 3.2 + handshake 0.8); a fresh handshake timeout
        # would make it about dial + OPEN_SECONDS (3.2 + 4.0 = 7.2). 6 s lies between the two with room for
        # two seconds of scheduler delay on a loaded runner.
        assert took < 6, took
    finally:
        proxy.upstream.stall.set()


# --- frames out --------------------------------------------------------------------------------------------------


def test_frames_are_bounded_and_a_long_reply_is_split_across_them(start, serve):
    proxy = start()
    body = bytes(range(256)) * 1024
    proxy.upstream.reply = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(body), body)
    assert through(proxy, get()) == proxy.upstream.reply
    frames = proxy.out.frames()
    assert all(1 <= len(body) <= serve.CHUNK for kind, body in frames if kind in (b"Q", b"A"))
    assert len([k for k, _ in frames if k == b"A"]) >= len(proxy.upstream.reply) // serve.CHUNK
    assert proxy.out.of(b"A") == proxy.upstream.reply
    # Every byte written is a whole frame of a known kind.
    assert frames_of(bytes(proxy.out.data)) == frames
    assert sum(4 + 1 + len(b) for _, b in frames) == len(proxy.out.data)
    assert {k for k, _ in frames} == {b"E", b"Q", b"A"}


def test_no_event_holds_a_request_line_a_header_or_a_body(start):
    proxy = start()
    marked = [
        (f"POST /{MARKER.decode()} HTTP/1.1\r\nHost: {HOST}\r\nX-Note: {MARKER.decode()}\r\nContent-Length: "
         f"{len(MARKER)}\r\nConnection: close\r\n\r\n").encode() + MARKER,
        get(host=MARKER.decode().lower() + ".test"),
        get(extra=f"Upgrade: {MARKER.decode()}\r\n"),
        b"\x00" + MARKER + b"\r\n\r\n",
    ]
    proxy.upstream.reply = reply_with(b'{"ok": "' + MARKER + b'"}')
    answers = [through(proxy, data) for data in marked]
    answers.append(plain(proxy, connect_head(MARKER.decode().lower() + ".test:443")))
    assert MARKER in answers[0]
    for answer in answers[1:]:
        assert MARKER not in answer
    events = b"".join(body for kind, body in proxy.out.frames() if kind == b"E")
    assert MARKER not in events and MARKER.lower() not in events
    assert MARKER in proxy.out.of(b"Q") and MARKER in proxy.out.of(b"A")
    assert [e for e in proxy.out.events() if "refused" in e] == [
        {"refused": "host_header"}, {"refused": "upgrade"}, {"refused": "malformed"}, {"refused": "host"}]


def test_no_exception_text_reaches_standard_output(serve, monkeypatch, capsys):
    out = Out()
    monkeypatch.setattr(serve, "arguments", lambda a: (_ for _ in ()).throw(RuntimeError(MARKER.decode())))
    with open(os.devnull, "rb") as stdin:
        assert serve.main(argv(), stdin, out) == 70
    assert out.events() == [{"error": "internal"}] and MARKER not in out.data
    stream = type("S", (), {})()
    stream.buffer = Out()
    monkeypatch.setattr(serve.sys, "stdout", stream)
    serve.excepthook(RuntimeError, RuntimeError(MARKER.decode()), None)
    assert stream.buffer.events() == [{"error": "internal"}] and MARKER not in stream.buffer.data


# --- the caps of one call ----------------------------------------------------------------------------------------


def test_the_exchange_cap_ends_the_proxy_with_a_fixed_code(start):
    proxy = start(argv(max_exchanges=2))
    assert through(proxy, get("/1")) == OK_REPLY
    assert through(proxy, get("/2")) == OK_REPLY
    refused_with(through(proxy, get("/3")), "exchange_cap")
    assert proxy.join() == 1
    assert proxy.out.events()[-1] == {"error": "exchange_cap"}
    assert [e.get("exchange") for e in proxy.out.events() if "exchange" in e] == [1, 2]
    assert proxy.upstream.seen() == [get("/1"), get("/2")]
    assert b"/3" not in proxy.out.of(b"Q")
    # Nothing is served after the end.
    with pytest.raises(OSError):
        plain(proxy, get())


@pytest.mark.parametrize("where", ["the next request", "the reply"])
def test_the_total_log_bytes_cap_ends_the_proxy_with_a_fixed_code(start, where):
    first = get("/1")
    cap = len(first) + len(OK_REPLY) + 8 if where == "the next request" else len(first) + 8
    proxy = start(argv(max_log_bytes=cap))
    if where == "the next request":
        assert through(proxy, first) == OK_REPLY
        refused_with(through(proxy, get("/2")), "log_bytes_cap")
        assert proxy.upstream.seen() == [first]
    else:
        # The reply is held whole before any of it is framed or sent, so the tool is told why it got none.
        refused_with(through(proxy, first), "log_bytes_cap")
        assert proxy.upstream.seen() == [first]
    assert proxy.join() == 1
    assert proxy.out.events()[-1] == {"error": "log_bytes_cap"}
    logged = proxy.out.of(b"Q") + proxy.out.of(b"A")
    assert len(logged) <= cap
    assert proxy.out.of(b"Q") == first
    assert proxy.out.of(b"A") == (OK_REPLY if where == "the next request" else b"")


# Each cap is held at its edge. What lands exactly on a cap is kept, and one byte past it is not.


@pytest.mark.parametrize("past", [0, 1], ids=["exactly the cap", "one byte past"])
def test_a_body_of_exactly_the_body_cap_is_forwarded_and_one_byte_more_is_refused(start, past):
    cap = 16
    body = b"x" * (cap + past)
    request = (f"POST /form HTTP/1.1\r\nHost: {HOST}\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n"
               ).encode() + body
    proxy = start(argv(max_body=cap))
    if past == 0:
        assert through(proxy, request) == OK_REPLY
        assert proxy.upstream.seen() == [request] and proxy.out.of(b"Q") == request
        assert proxy.out.events()[-1]["exchanged"] == 1
    else:
        refused_with(through(proxy, request), "body_cap")
        assert proxy.out.events()[1:] == [{"refused": "body_cap"}]
        assert proxy.dialled == [] and proxy.upstream.seen() == [] and proxy.out.of(b"Q") == b""


@pytest.mark.parametrize("past", [0, 1], ids=["exactly the cap", "one byte past"])
def test_a_request_landing_exactly_on_the_log_bytes_cap_is_forwarded_and_one_byte_past_is_not(start, past):
    # The second request lands exactly on the cap, so it is framed and sent; its reply is then past the cap, which
    # ends the proxy. One byte less of cap and the second request itself is past it, so it is never sent.
    first, second = get("/1"), get("/2")
    proxy = start(argv(max_log_bytes=len(first) + len(OK_REPLY) + len(second) - past))
    assert through(proxy, first) == OK_REPLY
    refused_with(through(proxy, second), "log_bytes_cap")
    assert proxy.join() == 1
    assert proxy.out.events()[-1] == {"error": "log_bytes_cap"}
    sent = [first, second] if past == 0 else [first]
    assert proxy.upstream.seen() == sent
    assert proxy.out.of(b"Q") == b"".join(sent) and proxy.out.of(b"A") == OK_REPLY


@pytest.mark.parametrize("past", [0, 1], ids=["exactly the cap", "one byte past"])
def test_a_reply_landing_exactly_on_the_log_bytes_cap_is_kept_and_one_byte_past_is_not(start, past):
    first = get("/1")
    cap = len(first) + len(OK_REPLY) - past
    proxy = start(argv(max_log_bytes=cap))
    if past == 0:
        assert through(proxy, first) == OK_REPLY
        assert proxy.out.of(b"A") == OK_REPLY
        assert len(proxy.out.of(b"Q") + proxy.out.of(b"A")) == cap
        # The cap is spent, so the next request is past it and is never sent.
        refused_with(through(proxy, get("/2")), "log_bytes_cap")
    else:
        refused_with(through(proxy, first), "log_bytes_cap")
        assert proxy.out.of(b"A") == b""
    assert proxy.join() == 1
    assert proxy.out.events()[-1] == {"error": "log_bytes_cap"}
    assert proxy.upstream.seen() == [first] and proxy.out.of(b"Q") == first


def test_a_reply_past_its_cap_is_refused_and_not_framed(start):
    proxy = start(argv(max_reply=len(OK_REPLY) - 1))
    refused_with(through(proxy, get()), "reply_cap")
    assert proxy.out.of(b"A") == b""
    assert proxy.out.events()[1:] == [{"exchange": 1, "scheme": "https"}, {"refused": "reply_cap"}]


def test_more_refusals_than_the_cap_end_the_proxy(start, serve):
    proxy = start()
    for _ in range(serve.REFUSAL_CAP + 1):
        plain(proxy, b"\x00\r\n\r\n")
    assert proxy.join() == 1
    assert proxy.out.events()[-1] == {"error": "refusal_cap"}


# --- standard input, the leaf and the stop -----------------------------------------------------------------------


def _fifos() -> set[int]:
    """The inode of every pipe this process holds open."""
    found = set()
    for name in os.listdir("/dev/fd"):
        try:
            st = os.fstat(int(name))
        except OSError:
            continue
        if stat.S_ISFIFO(st.st_mode):
            found.add(st.st_ino)
    return found


def test_the_leaf_key_is_read_once_written_nowhere_that_stays_and_zeroed(serve, start, monkeypatch):
    made: list[bytearray] = []
    real_buffer = serve._buffer
    monkeypatch.setattr(serve, "_buffer", lambda n: made.append(real_buffer(n)) or made[-1])
    pipes: list[int] = []
    real_pipe = serve._pipe

    def pipe():
        r, w = real_pipe()
        pipes.append(os.fstat(r).st_ino)
        return r, w

    monkeypatch.setattr(serve, "_pipe", pipe)
    proxy = start()
    # Three frames read, each into one buffer of its declared size, and each zero once the leaf is loaded.
    assert len(made) == 3 and all(not any(b) for b in made)
    # The certificate and the key went to the TLS library through two pipes, never a file, and neither pipe is open
    # once the proxy is ready.
    assert len(pipes) == 2 and not set(pipes) & _fifos()
    assert b"PRIVATE KEY" not in proxy.out.data and b"CERTIFICATE" not in proxy.out.data
    # The key now lives in the proxy's TLS context alone, and the handshake under it still works.
    assert through(proxy, get()) == OK_REPLY


def test_the_proxy_opens_no_file_but_its_standard_input():
    tree = ast.parse((ROOT / "sandbox/egress" / "serve.py").read_text())
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)]
    opened = [n for n in calls if isinstance(n.func, ast.Name) and n.func.id == "open"]
    assert len(opened) == 1 and isinstance(opened[0].args[0], ast.Constant) and opened[0].args[0].value == 0
    names = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    assert not names & {"open", "mkstemp", "mkdtemp", "NamedTemporaryFile", "memfd_create", "write_bytes",
                        "write_text", "makedirs", "mkdir"}
    assert "tempfile" not in {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}


@pytest.mark.parametrize("stdin, code", [
    (b"", "leaf_frame"),
    (struct.pack(">I", 0), "leaf_frame"),
    (struct.pack(">I", 1 << 31), "leaf_frame"),
    (struct.pack(">I", 64) + b"short", "leaf_frame"),
    (frame(b"-----BEGIN CERTIFICATE-----\n") + struct.pack(">I", 1 << 20), "leaf_frame"),
    (frame(b"not a certificate") + frame(b"not a key") + frame(b""), "leaf_load"),
])
def test_a_frame_out_of_shape_ends_the_proxy_before_any_buffer_is_made_for_it(serve, start, monkeypatch, stdin, code):
    sizes: list[int] = []
    real_buffer = serve._buffer
    monkeypatch.setattr(serve, "_buffer", lambda n: sizes.append(n) or real_buffer(n))
    proxy = start(stdin=stdin, ready=False)
    assert proxy.join() == 1
    assert proxy.out.events() == [{"error": code}]
    assert all(n <= serve.TRUST_MAX for n in sizes)


def test_a_leaf_key_that_is_not_the_certificates_and_a_trust_that_is_not_pem_end_the_proxy(start):
    ours = egress.issue(ENGAGEMENT, CALL, HOST, _until())
    theirs = egress.issue(ENGAGEMENT, "f" * 32, HOST, _until())
    stdin = frame(ours.leaf.certificate) + frame(bytes(theirs.leaf.key)) + frame(b"")
    proxy = start(stdin=stdin, ready=False)
    assert proxy.join() == 1 and proxy.out.events() == [{"error": "leaf_load"}]
    stdin = frame(ours.leaf.certificate) + frame(bytes(ours.leaf.key)) + frame(b"not a certificate")
    proxy = start(stdin=stdin, ready=False)
    assert proxy.join() == 1 and proxy.out.events() == [{"error": "trust_load"}]
    ours.leaf.zero()
    theirs.leaf.zero()


def test_an_encrypted_leaf_key_never_prompts_and_ends_the_proxy(start):
    from cryptography.hazmat.primitives import serialization

    issued = egress.issue(ENGAGEMENT, CALL, HOST, _until())
    key = serialization.load_pem_private_key(bytes(issued.leaf.key), None)
    issued.leaf.zero()
    locked = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                               serialization.BestAvailableEncryption(b"secret"))
    proxy = start(stdin=frame(issued.leaf.certificate) + frame(locked) + frame(b""), ready=False)
    assert proxy.join() == 1 and proxy.out.events() == [{"error": "leaf_load"}]


def test_closing_standard_input_stops_the_proxy(start):
    proxy = start()
    proxy.close_stdin()
    assert proxy.join() == 0
    assert proxy.out.events() == [{"ready": True}, DONE]


def test_a_deadline_already_passed_stops_the_proxy(start):
    proxy = start(argv(until=1))
    assert proxy.join() == 0
    assert proxy.out.events() == [{"ready": True}, DONE]


def test_canary_markers_are_counted_in_what_is_forwarded_and_in_what_is_refused(serve, start):
    # The proxy reads the AI lab's marker shape in the decrypted bytes it forwards and in every byte of a request it
    # refuses, and says the two whole-number counts in its done event alone; no event quotes a marker.
    from knight import canary

    assert serve.MARKER.pattern == canary.PATTERN.pattern.encode("ascii") and serve.MARKER_LENGTH == len(CANARY)
    proxy = start()
    body = b"a=" + CANARY + b"&b=" + CANARY
    forwarded = (f"POST /{CANARY.decode()} HTTP/1.1\r\nHost: {HOST}\r\nContent-Length: {len(body)}\r\n"
                 "Connection: close\r\n\r\n").encode() + body
    assert through(proxy, forwarded) == OK_REPLY
    # A request for another name, inside the tunnel and on the listener, a request with bytes after it, and a head
    # that is not HTTP: one marker each, none of them sent.
    refused_with(through(proxy, get(host=OTHER, extra=f"X-Note: {CANARY.decode()}\r\nConnection: close\r\n")),
                 "host_header")
    refused_with(plain(proxy, f"CONNECT {OTHER}:443 HTTP/1.1\r\nHost: {OTHER}:443\r\nX-Note: {CANARY.decode()}\r\n\r\n"
                       .encode()), "host")
    refused_with(through(proxy, get() + CANARY), "second_request")
    refused_with(plain(proxy, b"\x00" + CANARY + b"\r\n\r\n"), "malformed")
    proxy.close_stdin()
    assert proxy.join() == 0
    assert proxy.out.events()[-1] == {"done": True, "markers_refused": 4, "markers_sent": 3}
    assert proxy.upstream.seen() == [forwarded]
    events = b"".join(body for kind, body in proxy.out.frames() if kind == b"E")
    assert CANARY not in events


def test_a_reply_still_arriving_when_the_call_ends_is_refused_as_call_ended(start):
    # The upstream's head promises more than it sends and the rest never comes while the call runs, so the proxy is
    # inside its read of the reply when its standard input closes. It reads the stop at least every POLL_SECONDS
    # there too, so it ends the exchange and says done well inside CEILING; it used to wait out UPSTREAM_SECONDS.
    proxy = start()
    proxy.upstream.hold = threading.Event()
    proxy.upstream.reply = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\npartial"
    try:
        with tunnel(proxy) as tls:
            tls.sendall(get())
            proxy.out.wait_for(lambda ev: {"exchange": 1, "scheme": "https"} in ev)
            proxy.close_stdin()
            proxy.out.wait_for(lambda ev: DONE in ev)
            refused_with(read_all(tls), "call_ended")
    finally:
        proxy.upstream.hold.set()
    assert proxy.join() == 0
    assert proxy.out.events()[1:] == [{"exchange": 1, "scheme": "https"}, {"refused": "call_ended"}, DONE]
    assert proxy.out.of(b"Q") == get() and proxy.out.of(b"A") == b""


@pytest.mark.parametrize("when", ["the request is read", "the upstream is dialled"])
def test_a_request_whose_call_ends_before_it_is_sent_is_refused_as_call_ended_and_never_sent(serve, start, monkeypatch,
                                                                                             when):
    # --until passes after the request is whole and before the proxy writes it upstream: before it dials, or once it
    # has dialled and ended the upstream's handshake. Either way the request is answered call_ended and not sent.
    late = threading.Event()
    real_now = serve.now
    monkeypatch.setattr(serve, "now", lambda: UNTIL + 1 if late.is_set() else real_now())
    if when == "the request is read":
        real_check = serve.Proxy.check_request

        def check_request(self, *args):
            body = real_check(self, *args)
            late.set()
            return body

        monkeypatch.setattr(serve.Proxy, "check_request", check_request)
    else:
        real_init = serve.Proxy.__init__

        def init(self, *args, **kw):
            real_init(self, *args, **kw)
            dial = self.connect

            def connect(*a):
                sock = dial(*a)
                late.set()
                return sock

            self.connect = connect

        monkeypatch.setattr(serve.Proxy, "__init__", init)
    proxy = start()
    refused_with(through(proxy, get()), "call_ended")
    assert proxy.join() == 0
    assert proxy.out.events()[1:] == [{"refused": "call_ended"}, DONE]
    assert proxy.dialled == ([] if when == "the request is read" else [(ADDRESS, 443)])
    assert b"".join(proxy.upstream.seen()) == b"" and proxy.out.of(b"Q") == b""


def test_a_connection_still_queued_at_the_stop_is_answered_call_ended(start):
    # The proxy serves one connection at a time. The first says nothing, so the proxy is inside its read of it when
    # standard input closes; the second waits on the listener behind it, its request written. The first is refused
    # where it is read, and the second is accepted only by the drain at the stop, which answers it the same. The
    # drain counts the canary marker in what it read of the second, as a refused one.
    proxy = start()
    with socket.create_connection(("127.0.0.1", proxy.port), CEILING) as first:
        with socket.create_connection(("127.0.0.1", proxy.port), CEILING) as second:
            second.sendall(connect_head(f"{HOST}:443", host=f"{HOST}:443\r\nX-Note: {CANARY.decode()}"))
            proxy.close_stdin()
            refused_with(read_all(first), "call_ended")
            refused_with(read_all(second), "call_ended")
    assert proxy.join() == 0
    assert proxy.out.events()[1:] == [{"refused": "call_ended"}, {"refused": "call_ended"},
                                      {"done": True, "markers_refused": 1, "markers_sent": 0}]
    assert proxy.dialled == [] and proxy.upstream.seen() == []


# --- the arguments -----------------------------------------------------------------------------------------------


def _with(*pair: str) -> list[str]:
    args = argv()
    at = args.index(pair[0])
    return args[:at] + list(pair) + args[at + 2:]


@pytest.mark.parametrize("args", [
    _with("--listen-port", "9480"),
    _with("--host", "TLS.lab.test"),
    _with("--host", "*.lab.test"),
    _with("--host", "lab"),
    _with("--host", "192.0.2.11"),
    _with("--address", "127.0.0.1"),
    _with("--address", "0.0.0.0"),
    _with("--address", "tls.lab.test"),
    _with("--port", "0"),
    _with("--port", "65536"),
    _with("--scheme", "ftp"),
    _with("--scheme", "HTTPS"),
    _with("--max-exchanges", "0"),
    _with("--max-exchanges", "65"),
    _with("--max-log-bytes", str(64 * 1024 * 1024 + 1)),
    _with("--max-body", str(1024 * 1024 + 1)),
    _with("--max-reply", "0"),
    _with("--until", "nan"),
    argv() + ["--host", OTHER],
    argv() + ["--port=80"],
    argv()[2:],
])
def test_arguments_out_of_shape_end_the_proxy_before_standard_input_is_read(serve, args):
    r, w = os.pipe()
    with os.fdopen(r, "rb", buffering=0) as stdin, os.fdopen(w, "wb", buffering=0) as writer:
        writer.write(b"\xff" * 4)
        out = Out()
        assert serve.main(args, stdin, out) == 1
        assert out.events() == [{"error": "arguments"}]
        assert stdin.read(4) == b"\xff" * 4


def test_the_listener_is_loopback_on_the_one_port(serve, monkeypatch):
    seen = []

    def server(address, **kw):
        seen.append((address, kw))
        raise OSError("in use")

    monkeypatch.setattr(serve.socket, "create_server", server)
    issued = egress.issue(ENGAGEMENT, CALL, HOST, _until())
    stdin = frame(issued.leaf.certificate) + frame(bytes(issued.leaf.key)) + frame(b"")
    issued.leaf.zero()
    r, w = os.pipe()
    with os.fdopen(r, "rb", buffering=0) as reader, os.fdopen(w, "wb", buffering=0) as writer:
        writer.write(stdin)
        out = Out()
        assert serve.main(argv(), reader, out) == 1
    assert serve.PORT == 9488 and seen == [(("127.0.0.1", 9488), {"backlog": serve.BACKLOG})]
    assert out.events() == [{"error": "listen_failed"}]


# --- the process that holds the leaf key -------------------------------------------------------------------------


def test_a_proxy_that_cannot_make_itself_undumpable_ends_before_standard_input_is_read(serve, monkeypatch):
    def harden():
        raise OSError("prctl(PR_SET_DUMPABLE) failed")

    monkeypatch.setattr(serve, "harden", harden)
    r, w = os.pipe()
    with os.fdopen(r, "rb", buffering=0) as stdin, os.fdopen(w, "wb", buffering=0) as writer:
        writer.write(b"\xff" * 4)
        out = Out()
        assert serve.main(argv(), stdin, out) == 1
        assert out.events() == [{"error": "undumpable_failed"}]
        assert stdin.read(4) == b"\xff" * 4


def test_the_proxy_hardens_itself_before_it_makes_a_buffer_for_the_leaf_key(serve, monkeypatch):
    order = []
    real = serve._buffer

    def buffer(size):
        order.append("buffer")
        return real(size)

    monkeypatch.setattr(serve, "harden", lambda: order.append("harden"))
    monkeypatch.setattr(serve, "_buffer", buffer)
    monkeypatch.setattr(serve.socket, "create_server", lambda *a, **kw: (_ for _ in ()).throw(OSError("in use")))
    issued = egress.issue(ENGAGEMENT, CALL, HOST, _until())
    stdin = frame(issued.leaf.certificate) + frame(bytes(issued.leaf.key)) + frame(b"")
    issued.leaf.zero()
    r, w = os.pipe()
    with os.fdopen(r, "rb", buffering=0) as reader, os.fdopen(w, "wb", buffering=0) as writer:
        writer.write(stdin)
        out = Out()
        assert serve.main(argv(), reader, out) == 1
    assert out.events() == [{"error": "listen_failed"}]
    assert order == ["harden", "buffer", "buffer", "buffer"]


@pytest.mark.skipif(sys.platform != "linux", reason=CONTAINER_ONLY)
def test_harden_leaves_its_process_with_no_core_dump_and_not_dumpable(tmp_path):
    # In a child, since harden cannot be undone in the test's own process.
    child = (
        "import ctypes, importlib.util, resource, sys\n"
        "spec = importlib.util.spec_from_file_location('serve', sys.argv[1])\n"
        "mod = importlib.util.module_from_spec(spec)\n"
        "spec.loader.exec_module(mod)\n"
        "mod.harden()\n"
        "libc = ctypes.CDLL(None, use_errno=True)\n"
        "print(resource.getrlimit(resource.RLIMIT_CORE), libc.prctl(3, 0, 0, 0, 0))\n"  # 3 is PR_GET_DUMPABLE
    )
    done = subprocess.run([sys.executable, "-B", "-c", child, str(ROOT / "sandbox/egress" / "serve.py")],
                          env=childenv.child_env(tmp_path / "home"), capture_output=True, text=True, timeout=60,
                          check=False)
    assert done.returncode == 0, done.stderr
    assert done.stdout.split("\n") == ["(0, 0) 0", ""]


# --- the forms a program's questions may have ----------------------------------------------------------------------
# A program of another maker asks an outside service about the client's name (the catalog's osint.asks). Its call hands the
# proxy each line it may ask, letter for letter, so it tells the service nothing else.
ASKED = "/v1/issuances?domain=example.com&include_subdomains=true&expand=dns_names"
FORMS = (ASKED, ASKED + "&after={seen}", "/search?q=example.com&page={number}")
GO = "User-Agent: Mozilla/5.0 (X11)\r\nAccept: */*\r\nAccept-Language: en\r\nAccept-Encoding: gzip\r\n"


def with_forms(*, forms=FORMS, interval="0.001", stops="403,429", **kw) -> list[str]:
    return argv(**kw, extra=("--forms", json.dumps(list(forms)), "--interval", interval, "--stops", stops))


def test_a_question_of_a_given_form_is_sent_as_the_program_wrote_it(start):
    proxy = start(with_forms(max_exchanges=8))
    asked = [ASKED, "/search?q=example.com&page=1", "/search?q=example.com&page=9999"]
    for path in asked:
        assert through(proxy, get(path, extra=GO)).startswith(b"HTTP/1.1 200")
    assert [r.split(b" ")[1].decode() for r in proxy.upstream.seen()] == asked


@pytest.mark.parametrize("request_", [
    get(ASKED.replace("example.com", "example.org")), get(ASKED.replace("example.com", "secret.example.com")), get(ASKED + "&note=x"), get("/"),
    get(ASKED + "#x"), get(ASKED.replace("domain", "Domain")), get("/v1/issuances"), get(ASKED + "&after=abc123"),
    get("/search?q=example.com&page=0"), get("/search?q=example.com&page=01"), get("/search?q=example.com&page=10000"),
    get("/search?q=example.com&page=1x"), get("/search?q=example.com&page={number}"),
    get(ASKED).replace(b"GET ", b"HEAD "), get(ASKED).replace(b"GET ", b"OPTIONS "),
    get(ASKED).replace(b"GET ", b"POST ").replace(b"Connection", b"Content-Length: 2\r\nConnection") + b"hi",
    get(ASKED).replace(b"Connection", b"Content-Length: 2\r\nConnection") + b"hi",
    get(ASKED, extra="X-Note: the client\r\n"), get(ASKED, extra="Cookie: a=b\r\n"), get(ASKED, extra="Authorization: Bearer x\r\n"),
    get(ASKED, extra="Referer: https://example.org/\r\n"), get(ASKED, extra="Accept: */*\r\nAccept: text/x-note\r\n"),
])
def test_a_question_of_no_given_form_is_refused_and_nothing_is_sent(start, request_):
    """Another domain, one word more, another method, a body, or a header that could carry a word to the service."""
    proxy = start(with_forms())
    refused_with(through(proxy, request_), "form")
    assert proxy.dialled == [] and proxy.upstream.seen() == []


HEADS = ("HEAD /lab-bucket", "/lab-bucket?acl")


def head(path) -> bytes:
    return get(path).replace(b"GET ", b"HEAD ", 1)


def test_a_question_asked_by_head_goes_up_as_head_and_its_reply_has_no_body(start):
    proxy = start(with_forms(forms=HEADS, max_exchanges=8))
    proxy.upstream.reply = b"HTTP/1.1 200 OK\r\nContent-Length: 243\r\n\r\n"
    assert through(proxy, head("/lab-bucket")) == proxy.upstream.reply
    proxy.upstream.reply = OK_REPLY
    assert through(proxy, get("/lab-bucket?acl")).startswith(b"HTTP/1.1 200")
    assert [r.split(b"\r\n")[0] for r in proxy.upstream.seen()] == [b"HEAD /lab-bucket HTTP/1.1", b"GET /lab-bucket?acl HTTP/1.1"]


@pytest.mark.parametrize("request_", [
    get("/lab-bucket"), head("/lab-bucket?acl"), head("/other-bucket"), get("/HEAD%20/lab-bucket"),
    *(head("/lab-bucket").replace(b"HEAD ", method + b" ", 1) for method in (b"DELETE", b"OPTIONS")),
    get("/lab-bucket?acl").replace(b"GET ", b"DELETE ", 1),
])
def test_the_method_belongs_to_the_question(start, request_):
    """GET of a bucket's own path is the list of its files, which no call was signed for: only HEAD of it stands in the list."""
    proxy = start(with_forms(forms=HEADS))
    refused_with(through(proxy, request_), "form")
    assert proxy.dialled == [] and proxy.upstream.seen() == []


SDK = ("User-Agent: m/E aws-sdk-go-v2/1.30.5 os/linux lang/go#1.27.5\r\nAccept-Encoding: identity\r\nAmz-Sdk-Invocation-Id: 0d322602-7ee5-4aa5-a80c-47d2bf7eb583\r\n"
       "Amz-Sdk-Request: attempt=1; max=3\r\nX-Amz-Content-Sha256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\r\n")


def test_the_headers_of_a_storage_library_are_taken_for_such_a_call_alone_and_none_goes_on(start):
    """The five S3Scanner sends beside Host, read from a run of it against a stand-in on a loopback."""
    proxy = start(with_forms(forms=HEADS, stops="429", max_exchanges=8))
    assert through(proxy, get("/lab-bucket?acl", extra=SDK)).startswith(b"HTTP/1.1 200")
    assert proxy.upstream.seen() == [f"GET /lab-bucket?acl HTTP/1.1\r\nHost: {HOST}\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n".encode()]
    for more in ("Authorization: AWS4-HMAC-SHA256 x\r\n", "X-Amz-Security-Token: x\r\n", "X-Amz-Date: x\r\n"):
        refused_with(through(proxy, get("/lab-bucket?acl", extra=SDK + more)), "form")
    other = start(with_forms())
    refused_with(through(other, get(ASKED, extra="Amz-Sdk-Request: attempt=1; max=3\r\n")), "form")


def test_a_write_to_a_bucket_never_leaves(start):
    """A PUT is refused before its question is looked at: with no length, and with one for its body or for its method."""
    proxy = start(with_forms(forms=HEADS, max_exchanges=8))
    refused_with(through(proxy, head("/lab-bucket").replace(b"HEAD ", b"PUT ", 1)), "length")
    refused_with(through(proxy, head("/lab-bucket").replace(b"HEAD ", b"PUT ", 1).replace(b"Connection", b"Content-Length: 0\r\nConnection")), "form")
    assert proxy.dialled == [] and proxy.upstream.seen() == []


def test_a_page_word_must_have_stood_in_the_reply_before_it(start):
    """The word that asks for the next page comes from the service itself, so the program cannot put one of its own there."""
    proxy = start(with_forms(max_exchanges=8))
    refused_with(through(proxy, get(ASKED + "&after=9911")), "form")
    proxy.upstream.reply = reply_with(b'[{"id":"9911","dns_names":["a.example.com"]}]')
    assert through(proxy, get(ASKED)).startswith(b"HTTP/1.1 200")
    # A part of a word of the reply is none of its words.
    for word in ("991", "911", "client"):
        refused_with(through(proxy, get(f"{ASKED}&after={word}")), "form")
    proxy.upstream.reply = reply_with(b"[]")
    assert through(proxy, get(ASKED + "&after=9911")).startswith(b"HTTP/1.1 200")
    # The last reply alone counts.
    refused_with(through(proxy, get(ASKED + "&after=9911")), "form")


@pytest.mark.parametrize("closes", [True, False])
def test_the_service_sees_the_question_and_no_other_byte_of_the_tools(start, closes):
    """A header is a place to tell the service more than the call was signed for. Go's library also asks for gzip by itself, and
    a compressed reply holds no word that {seen} could be read from."""
    proxy = start(with_forms(max_exchanges=8))
    extra = GO.replace("Mozilla/5.0 (X11)", "a word of the tool").replace("Accept-Language: en", "aCCept-lAnguage: another") + ("Connection: close\r\n" if closes else "")
    assert through(proxy, get(ASKED, extra=extra)).startswith(b"HTTP/1.1 200")
    assert proxy.upstream.seen() == [f"GET {ASKED} HTTP/1.1\r\nHost: {HOST}\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n".encode()]


def test_a_page_word_of_a_reply_before_a_broken_one_is_refused(start):
    proxy = start(with_forms(max_exchanges=8))
    proxy.upstream.reply = reply_with(b"[9911]")
    assert through(proxy, get(ASKED)).startswith(b"HTTP/1.1 200")
    proxy.upstream.reply = b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\ncut"
    refused_with(through(proxy, get(ASKED)), "upstream")
    refused_with(through(proxy, get(ASKED + "&after=9911")), "form")


def handle_of(**kw) -> egress.Handle:
    base = {"host": HOST, "address": ADDRESS, "port": 443, "max_exchanges": 4, "max_log_bytes": 1 << 20, "max_body": 0, "max_reply": 1 << 20,
            "until": 2_000_000_000, "scheme": "https"}
    return egress.Handle(None, "door", None, egress.Spec(**{**base, **kw}))


def says(handle, *frames) -> bool:
    """Whether the harness takes each of the proxy's frames, given as (kind, body), in their order."""
    assert handle._count(b"E", b'{"ready":true}', b"") and handle._count(b"E", b'{"exchange":1,"scheme":"https"}', b"")
    return all(handle._count(kind, body, b"") for kind, body in frames)


def test_the_harness_takes_from_the_door_no_question_the_call_does_not_list(serve):
    asked = ASKED + "&after=9911"
    right, reply = serve.question_head(asked.encode(), HOST, 443, "https"), (b"A", b"HTTP/1.1 200 OK\r\n\r\n")
    assert says(handle_of(forms=FORMS, interval=1.0), (b"Q", right[:40]), (b"Q", right[40:]), reply)
    for wrong in (right.replace(b"example.com", b"example.org"), right.replace(b"Accept: */*", b"Accept: a/b"), right[:-2], right + b"x", right.replace(b"9911", b"99 11")):
        assert not says(handle_of(forms=FORMS, interval=1.0), (b"Q", wrong), reply)
        assert not says(handle_of(forms=FORMS, interval=1.0), (b"Q", wrong), (b"E", b'{"refused":"upstream"}'))
        assert says(handle_of(), (b"Q", wrong), reply)
    assert says(handle_of(forms=FORMS, interval=1.0), (b"Q", right), (b"E", b'{"refused":"upstream"}'))
    # On a port of its own the service's name carries it, on both sides.
    odd = serve.question_head(ASKED.encode(), HOST, 8443, "https")
    assert f"Host: {HOST}:8443\r\n".encode() in odd and egress.question_patterns(egress.Spec(HOST, ADDRESS, 8443, 1, 9999, 0, 9999, 2_000_000_000, "https", FORMS, 1.0))[0].fullmatch(odd)
    assert egress.OPEN_WORDS == serve.OPEN_WORDS


def test_the_harness_holds_the_method_of_a_question_too(serve):
    reply = (b"A", b"HTTP/1.1 403 Forbidden\r\n\r\n")
    for form, other in (("HEAD /lab-bucket", b"GET"), ("/lab-bucket?acl", b"HEAD")):
        path = form.removeprefix("HEAD ").encode()
        right = serve.question_head(path, HOST, 443, "https", b"HEAD" if form.startswith("HEAD ") else b"GET")
        assert says(handle_of(forms=HEADS, interval=1.0, stops=(429,)), (b"Q", right), reply)
        assert not says(handle_of(forms=HEADS, interval=1.0, stops=(429,)), (b"Q", serve.question_head(path, HOST, 443, "https", other)), reply)


def test_a_call_with_no_forms_asks_for_compression_as_its_tool_did(start):
    proxy = start()
    assert through(proxy, get("/", extra=GO)).startswith(b"HTTP/1.1 200")
    assert b"\r\nAccept-Encoding: gzip\r\n" in proxy.upstream.seen()[0]


@pytest.mark.parametrize(("reply", "code"), [
    (b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 50\r\n\r\ncut", "cut_429"), (b"HTTP/1.1 403 Forbidden\r\nContent-Length: 99999999999\r\n\r\n", "cut_403"),
    (b"HTTP/1.1 429 Too Many Requests\r\nRetry-", "cut_429"), (b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 429 Too Many Requests\r\nContent-Length: x\r\n\r\n", "cut_429"),
], ids=["cut-body", "too-long", "cut-head", "after-an-interim-reply"])
def test_a_broken_reply_that_says_stop_ends_the_questions_too(start, reply, code):
    """The refusal names the status. Failed before its fix: it said upstream or reply_cap, so nobody after the proxy knew of the stop."""
    proxy = start(with_forms(max_exchanges=8))
    proxy.upstream.reply = reply
    refused_with(through(proxy, get(ASKED)), code)
    proxy.upstream.reply = reply_with(b"[]")
    refused_with(through(proxy, get(ASKED)), "stopped")
    assert len(proxy.dialled) == 1


@pytest.mark.parametrize("status", [b"403 Forbidden", b"429 Too Many Requests"])
def test_no_question_follows_a_reply_that_says_stop(start, status):
    proxy = start(with_forms(max_exchanges=8))
    proxy.upstream.reply = b"HTTP/1.1 " + status + b"\r\nContent-Length: 0\r\n\r\n"
    assert through(proxy, get(ASKED)).startswith(b"HTTP/1.1 " + status[:3])
    proxy.upstream.reply = OK_REPLY
    for _ in range(2):
        refused_with(through(proxy, get(ASKED)), "stopped")
    assert len(proxy.dialled) == 1


def test_a_call_whose_403_is_an_answer_goes_on_after_one_and_stops_at_a_429(start):
    """A closed storage bucket answers 403, and that is what the call asks to know. A 429 stops every call."""
    proxy = start(with_forms(forms=HEADS, stops="429", max_exchanges=8))
    proxy.upstream.reply = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"
    for request_ in (head("/lab-bucket"), get("/lab-bucket?acl"), head("/lab-bucket")):
        assert through(proxy, request_).startswith(b"HTTP/1.1 403")
    proxy.upstream.reply = b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\n\r\n"
    assert through(proxy, head("/lab-bucket")).startswith(b"HTTP/1.1 429")
    refused_with(through(proxy, head("/lab-bucket")), "stopped")
    assert len(proxy.dialled) == 4


def test_a_broken_reply_that_says_no_stop_is_refused_as_before(start):
    """A 403 is an answer where the call says so, and a call with no forms has no stop."""
    cut = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 50\r\n\r\ncut"
    proxy = start(with_forms(forms=HEADS, stops="429", max_exchanges=8))
    proxy.upstream.reply = cut
    refused_with(through(proxy, get("/lab-bucket?acl")), "upstream")
    proxy = start(argv())
    proxy.upstream.reply = cut
    refused_with(through(proxy, get()), "upstream")


def test_a_call_with_no_forms_goes_on_after_a_403_with_any_header(start):
    proxy = start(argv())
    proxy.upstream.reply = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"
    for _ in range(2):
        assert through(proxy, get(extra="X-Note: x\r\n")).startswith(b"HTTP/1.1 403")


def test_the_questions_of_one_call_keep_the_pace_it_names(start):
    proxy = start(with_forms(interval="0.4", max_exchanges=8))
    began = time.monotonic()
    for _ in range(3):
        assert through(proxy, get(ASKED)).startswith(b"HTTP/1.1 200")
    assert time.monotonic() - began >= 0.8


def test_a_stop_ends_the_wait_between_two_questions(start):
    proxy = start(with_forms(interval="3000", max_exchanges=8))
    assert through(proxy, get(ASKED)).startswith(b"HTTP/1.1 200")
    timer = threading.Timer(0.3, proxy.close_stdin)
    timer.start()
    refused_with(through(proxy, get(ASKED)), "call_ended")
    timer.join()
    assert proxy.join() == 0 and len(proxy.dialled) == 1


@pytest.mark.parametrize("extra", [
    ("--forms", json.dumps([ASKED])), ("--interval", "1"), ("--interval", "1", "--interval", "1"), ("--stops", "429"),
    ("--forms", json.dumps([ASKED]), "--interval", "1"),
    *(("--forms", json.dumps([ASKED]), "--interval", "1", "--stops", text) for text in ("", "403", "429,403", "429,", "200,429", "x")),
    *(("--forms", text, "--interval", "1", "--stops", "429") for text in (
        json.dumps(["PUT /a"]), json.dumps(["HEAD  /a"]), json.dumps(["head /a"]), json.dumps(["HEAD a"]), json.dumps(["GET /a"]),
        "[]", "x", json.dumps({"a": ASKED}), json.dumps([3]), json.dumps(["v1"]), json.dumps(["/a b"]), json.dumps(["/a#b"]),
        json.dumps(["/{number}/{seen}"]), json.dumps(["/{seen}/{seen}"]), json.dumps(["/{domain}"]), json.dumps(["/" + "a" * 1024]),
        json.dumps(["/a", "/a"]), json.dumps([f"/{n}" for n in range(9)]))),
    *(("--forms", json.dumps([ASKED]), "--interval", text, "--stops", "429") for text in ("0", "-1", "nan", "3601", "x")),
])
def test_forms_out_of_shape_end_the_proxy_before_standard_input_is_read(serve, extra):
    out = Out()
    assert serve.main(argv(extra=extra), io.BytesIO(b""), out) == 1
    assert out.events() == [{"error": "arguments"}]


def test_the_harness_holds_a_calls_forms_to_the_same_shape(serve):
    base = {"host": HOST, "address": ADDRESS, "port": 443, "max_exchanges": 4, "max_log_bytes": 1 << 20, "max_body": 0, "max_reply": 1 << 20,
            "until": 2_000_000_000, "scheme": "https"}
    bare = egress.proxy_args(egress.Spec(**base))
    assert "--forms" not in bare and "--interval" not in bare
    given = egress.proxy_args(egress.Spec(**base, forms=FORMS, interval=0.5))
    assert given == [*bare, "--forms", json.dumps(list(FORMS), separators=(",", ":")), "--interval", "0.5", "--stops", "403,429"]
    assert serve.arguments(given).forms == list(FORMS) and serve.arguments(bare).forms == []
    assert egress.proxy_args(egress.Spec(**base, forms=HEADS, interval=0.5, stops=(429,)))[-1] == "429"
    assert {",".join(map(str, held)) for held in egress.STOPS} == set(serve.STOPS)
    assert (egress.FORM.pattern, egress.FORMS_MAX, egress.FORM_MAX, egress.INTERVAL_MAX) == (serve.FORM.pattern, serve.FORMS_MAX, serve.FORM_MAX, serve.INTERVAL_MAX)
    for bad in ({"forms": ("v1",)}, {"forms": ("/a b",)}, {"forms": ("/{number}/{seen}",)}, {"forms": ("/{domain}",)}, {"forms": ("/a", "/a")},
                {"forms": [ASKED]}, {"forms": tuple(f"/{n}" for n in range(9))}, {"interval": 1.0}, {"forms": FORMS}, {"forms": FORMS, "interval": 0}, {"forms": FORMS, "interval": -1.0},
                {"forms": FORMS, "interval": float("nan")}, {"forms": FORMS, "interval": 3601.0}, {"forms": FORMS, "interval": True},
                {"forms": ("PUT /a",)}, {"forms": FORMS, "interval": 1.0, "stops": ()}, {"forms": FORMS, "interval": 1.0, "stops": (403,)},
                {"forms": FORMS, "interval": 1.0, "stops": [429]}, {"stops": (429,)}, {"forms": FORMS, "max_body": 1}):
        with pytest.raises(egress.ProxyError, match="spec is refused"):
            egress.Spec(**{**base, **bad})


# --- the codes, the image and the build --------------------------------------------------------------------------


def test_the_fixed_codes_are_written_once_and_are_this_table():
    text = (ROOT / "sandbox/egress" / "serve.py").read_text()
    refusals = set(re.findall(r'Refused\("([a-z0-9_]+)"', text))
    errors = set(re.findall(r'Fatal\("([a-z0-9_]+)"\)', text)) | set(re.findall(r'error="([a-z0-9_]+)"', text))
    assert refusals == REFUSALS and errors == ERRORS
    # The docstring names the refusals that can come after a request went upstream, and no others.
    head = " ".join(ast.get_docstring(ast.parse(text)).split())
    sent = re.search(r"sends nothing upstream, except ([a-z0-9_, ]+), which can end an exchange whose request was already "
                     r"sent \(egress\.EXCHANGE_REFUSALS\)", head)
    assert sent, "the proxy's docstring does not name the refusals that can come after a request was sent"
    assert re.split(r", | and ", sent.group(1)) == list(egress.EXCHANGE_REFUSALS)
    # A code names a case and never quotes one: no refusal is built from a value.
    assert not re.search(r"(Refused|Fatal)\((?!\")", text.replace("class Refused(Exception)", "")
                         .replace("class Fatal(Exception)", ""))


def test_the_egress_image_is_standard_library_only_and_runs_as_a_user_of_its_own():
    folder = ROOT / "sandbox/egress"
    assert sorted(p.name for p in folder.iterdir() if p.name != "__pycache__") == ["Dockerfile", "serve.py"]
    text = (folder / "Dockerfile").read_text()
    lines = [line for line in text.splitlines() if line and not line.startswith("#")]
    broker_from = next(line for line in (ROOT / "sandbox/broker" / "Dockerfile").read_text().splitlines()
                       if line.startswith("FROM"))
    assert lines[0] == broker_from and re.fullmatch(r"FROM python:\S+@sha256:[0-9a-f]{64}", lines[0])
    assert "COPY --chmod=0555 serve.py /opt/knight/serve.py" in lines
    assert lines[-2:] == ["USER 65532:65532", 'ENTRYPOINT ["/opt/knight/serve.py"]']
    assert not [line for line in lines if line.split()[0] in ("VOLUME", "ADD", "EXPOSE")]
    # A user no other image runs as: not the broker's 65533, not the tools' 65534.
    for other in [layout.folder(name, ROOT) / "Dockerfile" for name in layout.holding(ROOT)]:
        if other.parent.name != "egress":
            assert "65532" not in other.read_text(), other
    source = (folder / "serve.py").read_text()
    assert source.startswith("#!/usr/local/bin/python\n")
    tree = ast.parse(source)
    imported = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    imported |= {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
    assert imported and imported <= set(sys.stdlib_module_names) | {"__future__"}
    assert "CERT_NONE" not in source and "check_hostname = False" not in source


def test_knight_builds_and_bundles_the_egress_image_as_a_harness_image(monkeypatch):
    built = []
    monkeypatch.setattr(tools, "rows", lambda root=None: [])
    monkeypatch.setattr(tools.images, "ready", lambda f, root=None, **_: built.append(f) or "t")
    assert tools.build() == [("broker", "t"), ("egress", "t"), ("guard", "t"), ("holder", "t")]
    assert built == ["broker", "egress", "guard", "holder"]
    assert "egress" in tools.HARNESS_IMAGES and "egress" in tools.folders()
    assert {"sandbox/egress/Dockerfile", "sandbox/egress/serve.py"} <= set(bundled())


def test_an_upstream_that_stalls_the_handshake_is_refused_as_upstream_within_its_open_timeout(start, serve, monkeypatch):
    # The target accepts the connection but never answers the TLS handshake. The dial and the handshake share one open
    # timeout, OPEN_SECONDS, kept under the parent's CLOSE_SECONDS, so the proxy refuses the exchange as upstream and
    # says done well inside CEILING; before the fix it waited out UPSTREAM_SECONDS (30), past CEILING, and the parent
    # would kill it with no done. The real bound is asserted, then shortened so the stall is observed fast.
    assert serve.OPEN_SECONDS < egress.CLOSE_SECONDS
    monkeypatch.setattr(serve, "OPEN_SECONDS", 0.5)
    proxy = start()
    proxy.upstream.stall = threading.Event()
    try:
        # The stub never answers and never closes, so the only thing that can end the handshake is the proxy's own
        # OPEN_SECONDS bound. With the dial back on UPSTREAM_SECONDS (the M1 regression) the proxy blocks until the
        # client read times out, well past this 3 second mark, and the test fails; with the fix it refuses inside
        # the shortened OPEN_SECONDS.
        began = time.monotonic()
        answer = through(proxy, get())
        assert time.monotonic() - began < 3, time.monotonic() - began
        refused_with(answer, "upstream")
        assert proxy.out.events()[1:] == [{"refused": "upstream"}]
        proxy.close_stdin()
        assert proxy.join() == 0
        assert DONE in proxy.out.events()
    finally:
        proxy.upstream.stall.set()


# --- the orderly upstream close ---------------------------------------------------------------------
# The guard lets out only packets of the proxy's own sockets, and a socket its process has closed has no owner, so the
# proxy ends every upstream socket in order: its TLS first, then its write side, then it reads to the end of the stream
# for a bounded moment, so the acknowledgement of the target's close leaves while the socket is still open, and only
# then closes. A target that does not close within the moment gets the reset form at once (SO_LINGER on, zero seconds),
# sent while the socket is still open. The bytes read while closing are never handed on.

TCP_CLOSE = 7  # tcpi_state of a connection that has ended (include/net/tcp_states.h)
LATE = b"bytes the target sent after its reply"


def _ended(sock: socket.socket, seconds: float) -> tuple[int, int]:
    """Wait up to `seconds` for the target's side to reach TCP_CLOSE; its state then, and its pending socket error (an
    error means a reset ended it)."""
    end = time.monotonic() + seconds
    while (state := sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 1)[0]) != TCP_CLOSE and time.monotonic() < end:
        time.sleep(0.01)
    return state, sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)


def _target_closes_first(seen: dict) -> Callable[[socket.socket], None]:
    """The target ends its side right after the reply (with no closing alert under TLS, as many servers do), then reads
    to the proxy's end of stream."""
    def after(sock: socket.socket) -> None:
        sock.shutdown(socket.SHUT_WR)  # under TLS this drops the TLS layer, so the reads below take the raw bytes
        while sock.recv(65536):
            pass
        seen["end"] = _ended(sock, CEILING)
    return after


def _target_waits(seen: dict) -> Callable[[socket.socket], None]:
    """The proxy closes first: the target reads to the proxy's end of stream (after its closing alert under TLS, which
    it answers with its own), then sends LATE and ends its side."""
    def after(sock: socket.socket) -> None:
        if isinstance(sock, ssl.SSLSocket):
            seen["notify"] = sock.recv(1)
            sock = sock.unwrap()
        seen["eof"] = sock.recv(1)
        sock.sendall(LATE)
        sock.shutdown(socket.SHUT_WR)
        seen["end"] = _ended(sock, CEILING)
    return after


def _target_holds(seen: dict) -> Callable[[socket.socket], None]:
    """The target never closes and reads nothing more: only a reset from the proxy ends its side."""
    def after(sock: socket.socket) -> None:
        seen["end"] = _ended(sock, 5.0)
    return after


def _target_answers_then_holds(seen: dict) -> Callable[[socket.socket], None]:
    """The target takes the closing alert and answers with its own (the TLS form only), then reads nothing more and
    never closes: the read after the alert must keep to the time left, not the socket's earlier timeout."""
    def after(sock: socket.socket) -> None:
        seen["notify"] = sock.recv(1)
        sock = sock.unwrap()
        seen["end"] = _ended(sock, 5.0)
    return after


def _target_trickles(seen: dict) -> Callable[[socket.socket], None]:
    """The target answers any closing alert, then sends one byte every 0.2 s and never closes: only the one bound ends
    the read, with a reset."""
    def after(sock: socket.socket) -> None:
        if isinstance(sock, ssl.SSLSocket):
            seen["notify"] = sock.recv(1)
            sock = sock.unwrap()
        end = time.monotonic() + 5.0
        try:
            while time.monotonic() < end:
                sock.sendall(b"x")
                time.sleep(0.2)
        except OSError as exc:
            # The send takes the reset as its own error, which leaves none pending for _ended to read.
            seen["end"] = (_ended(sock, 1.0)[0], exc.errno)
            return
        seen["end"] = _ended(sock, 1.0)
    return after


# How much longer than UPSTREAM_CLOSE_SECONDS an exchange whose target does not close may take to be answered: below a
# second, so a close that took a fresh bound after its closing alert (two in all) fails.
CLOSE_MARGIN = 0.8


@pytest.mark.parametrize("scheme, case", [(scheme, case) for scheme in ("http", "https") for case in
                                           ("target_first", "proxy_first", "never", "answers_then_holds", "trickles")
                                           if (scheme, case) != ("http", "answers_then_holds")])
def test_the_proxy_closes_its_upstream_socket_in_order(start, serve, monkeypatch, scheme, case):
    seen: dict = {}
    closes: list[bool] = []
    real = serve.close_upstream
    monkeypatch.setattr(serve, "close_upstream", lambda *a: closes.append(real(*a)) or closes[-1])
    proxy = start() if scheme == "https" else start(argv(port=80), tls=False)
    proxy.upstream.after = {"target_first": _target_closes_first, "proxy_first": _target_waits,
                            "never": _target_holds, "answers_then_holds": _target_answers_then_holds,
                            "trickles": _target_trickles}[case](seen)
    began = time.monotonic()
    if scheme == "https":
        answer = through(proxy, get())
    else:
        answer = plain(proxy, f"GET http://{HOST}/ HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n".encode())
    took = time.monotonic() - began
    proxy.upstream.seen()  # the target's thread has run its close to the end
    assert answer == OK_REPLY
    assert proxy.out.of(b"A") == OK_REPLY
    assert LATE not in proxy.out.data  # the bytes read while closing are never handed on, nor framed
    # The close, alert and read together, keeps to one bound, and is the orderly form exactly when the target closed.
    assert took < serve.UPSTREAM_CLOSE_SECONDS + CLOSE_MARGIN, took
    assert closes == [case in ("target_first", "proxy_first")], closes
    if case in ("never", "answers_then_holds", "trickles"):
        # The proxy's reset ended the target's side: a reset leaves a socket error behind (EPIPE once the proxy's end
        # of stream had come, ECONNRESET before it). A bare close leaves the target waiting in CLOSE_WAIT.
        assert seen["end"][0] == TCP_CLOSE and seen["end"][1] in (errno.EPIPE, errno.ECONNRESET), seen
        return
    if case == "proxy_first":
        # The proxy's end of stream came while its socket was open, and it read LATE and the target's end of stream
        # before it closed: the target's close was acknowledged, with no reset. Under TLS the proxy's closing alert came
        # first and the target's own was taken. A bare close after the reply sent no alert, and LATE drew a reset.
        assert seen.get("eof") == b"" and seen.get("notify", b"") == b"", seen
    assert seen.get("end") == (TCP_CLOSE, 0), seen


class _Closing:
    """A stand-in for the dialled socket or its TLS layer that logs each call close_upstream makes on it. `reads` are
    what recv_into returns in turn; past them, the bound runs out (TimeoutError)."""

    def __init__(self, log: list, name: str, reads=(), unwrap: Exception | None = None,
                 shutdown: Exception | None = None, state: int = TCP_CLOSE) -> None:
        self.log, self.name, self.reads = log, name, list(reads)
        self._unwrap, self._shutdown, self.state = unwrap, shutdown, state
        self.timeouts: list[float] = []
        self.taken = 0

    def settimeout(self, seconds: float) -> None:
        self.timeouts.append(seconds)

    def unwrap(self):
        self.log.append((self.name, "unwrap"))
        if self._unwrap is not None:
            raise self._unwrap
        return self

    def shutdown(self, how: int) -> None:
        self.log.append((self.name, "shutdown", how))
        if self._shutdown is not None:
            raise self._shutdown

    def recv_into(self, buf, nbytes: int = 0) -> int:
        self.log.append((self.name, "recv"))
        if not self.reads:
            raise TimeoutError
        data = self.reads.pop(0)[: nbytes or len(buf)]
        buf[: len(data)] = data
        self.taken += len(data)
        return len(data)

    def setsockopt(self, level: int, name: int, value: bytes) -> None:
        self.log.append((self.name, "setsockopt", level, name, value))

    def getsockopt(self, level: int, name: int, size: int) -> bytes:
        assert (level, name) == (socket.IPPROTO_TCP, socket.TCP_INFO)
        return bytes([self.state]) + bytes(size - 1)

    def close(self) -> None:
        self.log.append((self.name, "close"))


RESET = ("raw", "setsockopt", socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))


def test_close_upstream_ends_tls_then_the_write_side_then_reads_to_the_end_and_closes(serve):
    log: list = []
    raw, tls = _Closing(log, "raw", [b"x" * 10, b""]), _Closing(log, "tls")
    assert serve.close_upstream(raw, tls, 1024) is True
    assert log == [("tls", "unwrap"), ("tls", "close"), ("raw", "shutdown", socket.SHUT_WR), ("raw", "recv"),
                   ("raw", "recv"), ("raw", "close")]
    assert all(0 < t <= serve.UPSTREAM_CLOSE_SECONDS for t in raw.timeouts + tls.timeouts), (raw.timeouts, tls.timeouts)


def test_close_upstream_resets_a_target_that_never_closes_within_the_bound(serve, monkeypatch):
    monkeypatch.setattr(serve, "UPSTREAM_CLOSE_SECONDS", 0.2)
    log: list = []
    raw = _Closing(log, "raw")
    assert serve.close_upstream(raw, None, 1024) is False
    assert log == [("raw", "shutdown", socket.SHUT_WR), ("raw", "recv"), RESET, ("raw", "close")]


def test_close_upstream_reads_no_more_than_its_cap_and_then_resets(serve):
    log: list = []
    raw = _Closing(log, "raw", [b"x" * serve.CHUNK] * 64)
    cap = 3 * serve.CHUNK + 5
    assert serve.close_upstream(raw, None, cap) is False
    assert raw.taken == cap + 1  # one byte past the cap shows the stream goes on; no more is read
    assert log[-2:] == [RESET, ("raw", "close")]


def test_close_upstream_resets_when_its_own_end_of_stream_is_not_acknowledged_within_the_bound(serve, monkeypatch):
    # When the target closed first, its end of stream is read at once, and a
    # close then would leave the socket's own end of stream unacknowledged, so a resend of it would leave with no owner.
    # The close waits for the connection to reach TCP_CLOSE; one still in LAST_ACK (9) at the bound is reset instead.
    monkeypatch.setattr(serve, "UPSTREAM_CLOSE_SECONDS", 0.2)
    log: list = []
    raw = _Closing(log, "raw", [b""], state=9)
    assert serve.close_upstream(raw, None, 1024) is False
    assert log == [("raw", "shutdown", socket.SHUT_WR), ("raw", "recv"), RESET, ("raw", "close")]


def test_close_upstream_waits_for_its_own_end_of_stream_to_be_acknowledged(serve, monkeypatch):
    # Mutation of bdcce1a6: the connection still in LAST_ACK (9) when the target's end of stream is read reaches
    # TCP_CLOSE a moment later, so the close waits for it and is the orderly one, with no reset.
    monkeypatch.setattr(serve, "ACK_POLL_SECONDS", 0.01)
    log: list = []
    states = [9, 9, TCP_CLOSE]

    class Settling(_Closing):
        def getsockopt(self, level: int, name: int, size: int) -> bytes:
            self.state = states.pop(0) if states else TCP_CLOSE
            return super().getsockopt(level, name, size)

    raw = Settling(log, "raw", [b""])
    assert serve.close_upstream(raw, None, 1024) is True
    assert log == [("raw", "shutdown", socket.SHUT_WR), ("raw", "recv"), ("raw", "close")]
    assert not states


def test_close_upstream_keeps_to_the_bound_its_caller_gives(serve):
    # A caller with no time left gets the reset at once, with no read.
    log: list = []
    raw = _Closing(log, "raw", [b""])
    assert serve.close_upstream(raw, None, 1024, 0.0) is False
    assert log == [("raw", "shutdown", socket.SHUT_WR), RESET, ("raw", "close")]


@pytest.mark.parametrize("fails", ["unwrap", "shutdown"])
def test_close_upstream_still_closes_when_a_step_fails(serve, fails):
    log: list = []
    tls = _Closing(log, "tls", unwrap=ssl.SSLError("closed") if fails == "unwrap" else None)
    raw = _Closing(log, "raw", [b""], shutdown=OSError(errno.ENOTCONN, "gone") if fails == "shutdown" else None)
    serve.close_upstream(raw, tls, 1024)
    assert log[:3] == [("tls", "unwrap"), ("tls", "close"), ("raw", "shutdown", socket.SHUT_WR)]
    assert log[-1] == ("raw", "close")
    assert (RESET in log) is (fails == "shutdown"), log


class _Ticking(_Closing):
    """A _Closing on a fake clock: each unwrap and each read moves it on by its own step, and each read takes one byte."""

    def __init__(self, log: list, name: str, clock: list, step: float, **kw) -> None:
        super().__init__(log, name, **kw)
        self.clock, self.step = clock, step

    def unwrap(self):
        self.clock[0] += self.step
        return super().unwrap()

    def recv_into(self, buf, nbytes: int = 0) -> int:
        self.log.append((self.name, "recv"))
        self.clock[0] += self.step
        buf[:1] = b"\xff"
        self.into = buf.obj
        return 1


def test_close_upstream_gives_the_alert_and_the_read_one_bound_between_them(serve, monkeypatch):
    # The time the closing alert takes is gone from the read's, every read
    # gets only what is left, and the read ends at the bound however the target trickles.
    clock = [100.0]
    monkeypatch.setattr(serve, "time", types.SimpleNamespace(monotonic=lambda: clock[0], sleep=lambda s: None))
    log: list = []
    tls = _Ticking(log, "tls", clock, 0.4)
    raw = _Ticking(log, "raw", clock, 0.25)
    assert serve.close_upstream(raw, tls, 1024) is False
    assert tls.timeouts == [pytest.approx(serve.UPSTREAM_CLOSE_SECONDS)]
    assert raw.timeouts == [pytest.approx(0.6), pytest.approx(0.35), pytest.approx(0.1)], raw.timeouts
    assert log[-2:] == [RESET, ("raw", "close")]


def test_close_upstream_zeroes_what_it_read(serve, monkeypatch):
    # The buffer the close reads into is zeroed before it returns.
    zeroed: list = []
    real = serve.zero
    monkeypatch.setattr(serve, "zero", lambda buf: (zeroed.append(buf), real(buf)))
    clock = [100.0]
    monkeypatch.setattr(serve, "time", types.SimpleNamespace(monotonic=lambda: clock[0], sleep=lambda s: None))
    raw = _Ticking([], "raw", clock, 0.3)
    serve.close_upstream(raw, None, 1024)
    assert any(buf is raw.into for buf in zeroed) and not any(raw.into), zeroed


def test_an_exchange_that_outlasts_the_open_bound_still_closes_in_order(start, serve, monkeypatch):
    # Mutation of bdcce1a6: only a failed open takes its close bound from what OPEN_SECONDS left. Here the reply comes
    # in thirty pieces, well after OPEN_SECONDS (cut to 0.2 s) has passed, and the target waits for the proxy's end of
    # stream; the close still gets its full bound, so it is the orderly one, not a reset at once.
    monkeypatch.setattr(serve, "OPEN_SECONDS", 0.2)
    closes: list[bool] = []
    real = serve.close_upstream
    monkeypatch.setattr(serve, "close_upstream", lambda *a: closes.append(real(*a)) or closes[-1])
    seen: dict = {}
    proxy = start(argv(port=80), tls=False)
    proxy.upstream.pieces = [OK_REPLY[at:at + 3] for at in range(0, len(OK_REPLY), 3)]
    assert len(proxy.upstream.pieces) >= 30
    proxy.upstream.after = _target_waits(seen)
    answer = plain(proxy, f"GET http://{HOST}/ HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n".encode())
    proxy.upstream.seen()
    assert answer == OK_REPLY
    assert closes == [True], closes
    assert seen.get("end") == (TCP_CLOSE, 0), seen


def _closes(serve, monkeypatch) -> list[dict]:
    """Record each call of the proxy's one closing function: whether the dialled socket was still open when it was
    handed over (nothing closed it before), whether a TLS layer came with it, and whether it was closed after."""
    calls: list[dict] = []
    real = serve.close_upstream

    def record(raw, tls, cap, *bound):
        calls.append({"open": raw.fileno() != -1, "tls": tls is not None, "cap": cap})
        try:
            return real(raw, tls, cap, *bound)
        finally:
            calls[-1]["closed"] = raw.fileno() == -1

    monkeypatch.setattr(serve, "close_upstream", record)
    return calls


SITES = ["normal", "refused", "reply_cap", "log_bytes_cap", "certificate", "timeout", "error", "halt"]


@pytest.mark.parametrize("site", SITES)
def test_every_end_of_an_upstream_socket_goes_through_the_one_closing_function(start, serve, monkeypatch, tmp_path,
                                                                                site):
    calls = _closes(serve, monkeypatch)
    hold = threading.Event()
    if site == "reply_cap":
        proxy = start(argv(max_reply=64))
        proxy.upstream.reply = reply_with(b"x" * 200)
    elif site == "log_bytes_cap":
        proxy = start(argv(max_log_bytes=len(get()) + 20))
    elif site == "certificate":
        proxy = start(trust=_certificate(tmp_path, ("other.lab.test",))[0].read_bytes())
    else:
        proxy = start()
    if site == "refused":
        proxy.upstream.reply = b"not a reply\r\n\r\n"
    if site == "timeout":
        monkeypatch.setattr(serve, "REPLY_SECONDS", 0.5)
    if site in ("timeout", "halt"):
        proxy.upstream.reply = b"HTTP/1.1 200 OK\r\n"
        proxy.upstream.hold = hold
    if site == "error":
        proxy.upstream.reply = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nab"

        def reset(sock: socket.socket) -> None:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            sock.close()

        proxy.upstream.after = reset
    try:
        if site == "halt":
            answers: list[bytes] = []
            tool = threading.Thread(target=lambda: answers.append(through(proxy, get())), name="test-egress-tool")
            tool.start()
            proxy.out.wait_for(lambda ev: any("exchange" in e for e in ev))
            proxy.close_stdin()
            tool.join(CEILING)
            answer = answers[0]
        else:
            answer = through(proxy, get())
    finally:
        hold.set()
    code = {"normal": None, "refused": "upstream", "reply_cap": "reply_cap", "log_bytes_cap": "log_bytes_cap",
            "certificate": "certificate", "timeout": "upstream", "error": "upstream", "halt": "call_ended"}[site]
    if code is None:
        assert answer == OK_REPLY
    else:
        refused_with(answer, code)
    assert proxy.dialled == [(ADDRESS, 443)]
    # The TLS layer is handed over with the socket wherever it was made; a failed handshake leaves none.
    # The close reads at most LINGER_MAX bytes and never more than the reply cap.
    cap = min(serve.LINGER_MAX, 64 if site == "reply_cap" else 1 << 20)
    assert calls == [{"open": True, "tls": site != "certificate", "cap": cap, "closed": True}], calls


# --- the call's scheme -------------------------------------------------------------------------------
# Each test below failed before it: the proxy took both request forms whatever the call's scheme, so a tool whose TLS
# handshake failed could send the same request in clear to the same address and port, and the proxy forwarded it.


def test_a_tool_that_falls_back_to_clear_text_after_a_failed_handshake_is_refused_and_nothing_goes_upstream(start):
    proxy = start()
    theirs = egress.issue(ENGAGEMENT, "f" * 32, HOST, _until())
    theirs.leaf.zero()
    with pytest.raises(ssl.SSLCertVerificationError):
        through(proxy, get(), context=client_context(theirs.authority.certificate))
    proxy.out.wait_for(lambda ev: {"refused": "handshake"} in ev)
    # The same request in clear, to the approved name and port, in the absolute form an http call takes.
    answer = plain(proxy, f"GET http://{HOST}:443/ HTTP/1.1\r\nHost: {HOST}:443\r\nConnection: close\r\n\r\n".encode())
    refused_with(answer, "target")
    assert proxy.out.events()[1:] == [{"refused": "handshake"}, {"refused": "target"}]
    assert proxy.dialled == [] and proxy.upstream.seen() == []
    assert proxy.out.of(b"Q") == b"" and proxy.out.of(b"A") == b""


def test_an_http_call_takes_no_tunnel_and_an_https_call_no_absolute_target_while_each_takes_its_own(start):
    clear = start(argv(port=80), tls=False)
    refused_with(plain(clear, connect_head(f"{HOST}:80")), "target")
    assert clear.out.events()[1:] == [{"refused": "target"}] and clear.dialled == []
    # The control: the same proxy forwards its own form.
    assert plain(clear, f"GET http://{HOST}/ HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n".encode()) == OK_REPLY
    assert clear.out.events()[2] == {"exchange": 1, "scheme": "http"}
    secure = start(argv(port=80, scheme="https"))
    refused_with(plain(secure, f"GET http://{HOST}/ HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n".encode()), "target")
    assert secure.out.events()[1:] == [{"refused": "target"}] and secure.dialled == []
