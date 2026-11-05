"""Knight's credential broker, `broker/serve.py`.

The broker runs in a container of its own inside one call's egress guard. It reads the source's application
programming interface (API) key once from standard input, serves the tool's requests on loopback one at a time, and
forwards only the listed method and exact paths to the one address the gate approved, under the endpoint's
certificate, with its own `Host` and `Authorization` headers. It stops when its standard input closes or its deadline
passes. Each test here failed before this commit: `broker/serve.py` did not exist.

The tests run `serve.main` in a thread of the test process with three seams the production command line cannot
reach: a listener bound on a free loopback port in place of port 9480, an upstream connector that dials a local
Transport Layer Security (TLS) server in place of the address on port 443, and a TLS context that trusts that server's
self-signed certificate. `serve.harden` is replaced, since it sets the process undumpable and the test process is
pytest's own; `serve.now` is replaced where a test moves the clock past the deadline.
"""

from __future__ import annotations

import ast
import base64
import importlib.util
import json
import os
import re
import socket
import ssl
import struct
import sys
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from knight import records, tools

pytestmark = pytest.mark.usefixtures("threads_end_with_their_test")

ROOT = Path(__file__).resolve().parents[1]
HOST = "api.example.test"
ADDRESS = "192.0.2.10"
PATH = "/v3/global/asset/host/192.0.2.1"
OTHER_PATH = "/v3/global/asset/host/192.0.2.2"
ACCEPT = "application/vnd.example.host.v1+json"
# Its plus, slash and equals sign make its percent-encoded form differ from it.
CANARY = b"KNIGHTBROKERCANARY+7f3a/9c2e=d41b"
SECOND = b"KNIGHTBROKERSECOND+0b6e/51ad=c7f9"
UNTIL = 2_000_000_000
OK_BODY = b'{"ip": "192.0.2.1"}'
OK_REPLY = (
    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nX-Upstream: kept-out\r\n"
    b"Set-Cookie: s=1\r\nConnection: close\r\n\r\n%s" % (len(OK_BODY), OK_BODY)
)
CODES = {"ready", "request", "refused", "done", "error"}


def percent(key: bytes) -> bytes:
    out = bytearray()
    for b in key:
        if chr(b).isalnum() or chr(b) in "-._~":
            out.append(b)
        else:
            out += b"%%%02X" % b
    return bytes(out)


def forms(key: bytes) -> list[bytes]:
    """The key raw, percent-encoded and in base64: the three forms the broker scrubs from a reply."""
    return [key, percent(key), base64.b64encode(key)]


def expected_upstream(path: str = PATH, key: bytes = CANARY) -> bytes:
    return (
        f"GET {path} HTTP/1.1\r\nHost: {HOST}\r\nAccept: {ACCEPT}\r\n".encode()
        + b"Authorization: Bearer "
        + key
        + b"\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    )


def load_serve():
    spec = importlib.util.spec_from_file_location(
        "knight_broker_serve", ROOT / "broker" / "serve.py"
    )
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
    mod = load_serve()
    hardened = []
    monkeypatch.setattr(mod, "harden", lambda: hardened.append(True))
    mod.hardened = hardened
    return mod


def _certificate(tmp_path: Path, names: tuple[str, ...]) -> tuple[Path, Path]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(datetime.now(UTC) - timedelta(days=1))
        .not_valid_after(datetime.now(UTC) + timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(n) for n in names]),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    folder = tmp_path / "-".join(names)
    folder.mkdir()
    cert_path, key_path = folder / "cert.pem", folder / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


class Upstream:
    """A TLS server on a free loopback port standing in for the API endpoint: it records the raw bytes of each request
    it is sent and answers with `reply`. `seen()` stops it and returns what it recorded."""

    def __init__(self, tmp_path: Path, names: tuple[str, ...] = (HOST,)) -> None:
        cert, key = _certificate(tmp_path, names)
        self.cafile = cert
        self.reply = OK_REPLY
        self.requests: list[bytes] = []
        self.handshakes = 0
        self._ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._ctx.load_cert_chain(cert, key)
        self._sock = socket.create_server(("127.0.0.1", 0))
        self._sock.settimeout(0.05)
        self.port = self._sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(
            target=self._serve, name="test-upstream", daemon=True
        )
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except TimeoutError:
                continue
            conn.settimeout(10)
            try:
                tls = self._ctx.wrap_socket(conn, server_side=True)
            except (ssl.SSLError, OSError):
                conn.close()
                continue
            self.handshakes += 1
            data = bytearray()
            try:
                while b"\r\n\r\n" not in data:
                    chunk = tls.recv(65536)
                    if not chunk:
                        break
                    data += chunk
                self.requests.append(bytes(data))
                if b"\r\n\r\n" in data:
                    tls.sendall(self.reply)
            except (ssl.SSLError, OSError):
                self.requests.append(bytes(data))
            finally:
                tls.close()

    def seen(self) -> list[bytes]:
        self._stop.set()
        self._thread.join(15)
        self._sock.close()
        return self.requests


@pytest.fixture
def upstream(tmp_path):
    server = Upstream(tmp_path)
    yield server
    server.seen()


class Out:
    """The broker's standard output: each line it prints, and an event set once it says it is ready."""

    def __init__(self) -> None:
        self.text = ""
        self.ready = threading.Event()

    def write(self, s: str) -> int:
        self.text += s
        if '"ready": true' in self.text:
            self.ready.set()
        return len(s)

    def flush(self) -> None:
        pass

    @property
    def lines(self) -> list[dict]:
        return [json.loads(line) for line in self.text.splitlines()]


def frame(key: bytes) -> bytes:
    return struct.pack(">I", len(key)) + key


def argv(
    *, paths=(PATH,), max_requests=4, max_reply=1 << 20, until=UNTIL, extra=()
) -> list[str]:
    out = [
        "--listen-port",
        "9480",
        "--host",
        HOST,
        "--address",
        ADDRESS,
        "--method",
        "GET",
    ]
    for p in paths:
        out += ["--path", p]
    out += ["--header", "Authorization", "--scheme", "Bearer", "--accept", ACCEPT]
    out += [
        "--max-requests",
        str(max_requests),
        "--max-reply",
        str(max_reply),
        "--until",
        str(until),
    ]
    return out + list(extra)


class Running:
    """One broker serving in a thread of the test, with its standard input a pipe the test holds open."""

    def __init__(
        self, serve, args, stdin_bytes, upstream, connect=None, context=None
    ) -> None:
        r, w = os.pipe()
        self._w = os.fdopen(w, "wb", buffering=0)
        self._r = os.fdopen(r, "rb", buffering=0)
        self._w.write(stdin_bytes)
        self.out = Out()
        self.dialled: list[str] = []
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.result: list[int] = []

        def dial(address: str, timeout: float) -> socket.socket:
            self.dialled.append(address)
            return socket.create_connection(("127.0.0.1", upstream.port), timeout)

        if context is None:
            context = ssl.create_default_context(cafile=str(upstream.cafile))
        self._thread = threading.Thread(
            target=lambda: self.result.append(
                serve.main(
                    args,
                    self._r,
                    self.out,
                    connect=connect or dial,
                    context=context,
                    listener=self.listener,
                )
            ),
            name="test-broker",
        )
        self._thread.start()

    def wait_ready(self) -> None:
        assert self.out.ready.wait(15), self.out.text

    def close_stdin(self) -> None:
        if not self._w.closed:
            self._w.close()

    def join(self) -> int:
        self._thread.join(15)
        assert not self._thread.is_alive()
        return self.result[0]

    def end(self) -> None:
        self.close_stdin()
        self._thread.join(15)
        for t in threading.enumerate():
            if t.name == "knight-broker-stdin":
                t.join(15)
        self._r.close()


@pytest.fixture
def start(serve, upstream):
    running: list[Running] = []

    def go(args=None, stdin_bytes=None, ready=True, **kw):
        r = Running(
            serve,
            argv() if args is None else args,
            frame(CANARY) if stdin_bytes is None else stdin_bytes,
            upstream,
            **kw,
        )
        running.append(r)
        if ready:
            r.wait_ready()
        return r

    yield go
    for r in running:
        r.end()


def request(
    target: str = PATH,
    headers: str = "Host: 127.0.0.1:9480\r\nAccept: application/json\r\n",
) -> bytes:
    return f"GET {target} HTTP/1.1\r\n{headers}\r\n".encode()


def ask(port: int, raw: bytes) -> tuple[int | None, dict[str, str], bytes]:
    """Send `raw` to the broker and read its answer to the end: status, headers (lower-case names) and body."""
    with socket.create_connection(("127.0.0.1", port), timeout=15) as s:
        s.sendall(raw)
        data = bytearray()
        while chunk := s.recv(65536):
            data += chunk
    if not data:
        return None, {}, b""
    head, _, body = bytes(data).partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    headers = {}
    for line in lines[1:]:
        name, _, value = line.partition(":")
        headers[name.strip().lower()] = value.strip()
    return int(lines[0].split(" ")[1]), headers, body


def refused(r: Running, code: str) -> int:
    return sum(1 for line in r.out.lines if line.get("refused") == code)


# --- forwarding -------------------------------------------------------------------------


def test_a_listed_path_is_forwarded_with_the_key_in_the_header_and_the_brokers_own_host(
    start, upstream, serve
):
    r = start()
    status, headers, body = ask(r.port, request())
    assert (status, body) == (200, OK_BODY)
    # The tool gets only the status, the content type, the computed length and Connection: close.
    assert headers == {
        "content-type": "application/json",
        "content-length": str(len(OK_BODY)),
        "connection": "close",
    }
    r.close_stdin()
    assert r.join() == 0
    assert upstream.seen() == [expected_upstream()]
    assert r.dialled == [ADDRESS]
    assert r.out.lines == [{"ready": True}, {"request": 1}, {"done": True}]
    assert serve.hardened == [True]


def test_a_path_off_the_list_is_refused_and_nothing_is_sent(start, upstream):
    r = start()
    status, headers, body = ask(r.port, request(OTHER_PATH))
    assert (status, headers.get("x-knight-broker"), body) == (421, "path", b"")
    r.close_stdin()
    r.join()
    assert r.dialled == [] and upstream.seen() == [] and upstream.handshakes == 0
    assert refused(r, "path") == 1 and not any(
        "request" in line for line in r.out.lines
    )


@pytest.mark.parametrize(
    "target",
    [
        PATH + "?q=1",
        PATH + "#top",
        PATH + "?",
        PATH + "/",
        PATH.upper(),
        "/v3/global/asset/host/192.0.2.1%2F",
        "/v3/global/asset/../asset/host/192.0.2.1",
        "//v3/global/asset/host/192.0.2.1",
    ],
)
def test_a_query_or_fragment_added_to_a_listed_path_is_refused(start, upstream, target):
    r = start()
    status, headers, _ = ask(r.port, request(target))
    assert (status, headers.get("x-knight-broker")) == (421, "path")
    r.close_stdin()
    r.join()
    assert r.dialled == [] and upstream.seen() == []


@pytest.mark.parametrize(
    "target",
    [
        f"https://{HOST}{PATH}",
        f"http://{HOST}{PATH}",
        f"http://127.0.0.1:9480{PATH}",
        f"{HOST}:443",
        "*",
        "evil.example.test" + PATH,
    ],
)
def test_an_absolute_or_authority_form_target_is_refused(start, upstream, target):
    r = start()
    status, headers, _ = ask(r.port, request(target))
    assert (status, headers.get("x-knight-broker")) == (421, "target")
    r.close_stdin()
    r.join()
    assert r.dialled == [] and upstream.seen() == []


def test_the_tools_host_header_never_reaches_upstream(start, upstream):
    r = start()
    status, _, _ = ask(
        r.port,
        request(
            headers="Host: evil.example.test\r\nX-Forwarded-Host: evil.example.test\r\n"
        ),
    )
    assert status == 200
    r.close_stdin()
    r.join()
    (sent,) = upstream.seen()
    assert sent == expected_upstream() and b"evil" not in sent


def test_the_tools_authorization_cookie_and_other_headers_never_reach_upstream(
    start, upstream
):
    r = start()
    tools_headers = (
        "Host: 127.0.0.1:9480\r\nAuthorization: Bearer TOOLSOWNTOKEN\r\nProxy-Authorization: Basic eDp5\r\n"
        "Cookie: session=TOOLCOOKIE\r\nUser-Agent: tool/1\r\nX-Forwarded-For: 198.51.100.7\r\nAccept: text/html\r\n"
        "Accept-Encoding: gzip\r\nConnection: keep-alive\r\n"
    )
    status, _, _ = ask(r.port, request(headers=tools_headers))
    assert status == 200
    r.close_stdin()
    r.join()
    (sent,) = upstream.seen()
    # Byte for byte the request the broker builds itself: its Accept, its key, identity encoding.
    assert sent == expected_upstream()
    for word in (
        b"TOOLSOWNTOKEN",
        b"TOOLCOOKIE",
        b"tool/1",
        b"198.51.100.7",
        b"text/html",
        b"gzip",
        b"keep-alive",
    ):
        assert word not in sent


@pytest.mark.parametrize(
    "headers, tail",
    [
        ("Content-Length: 5\r\n", "hello"),
        ("Content-Length: 1\r\n", ""),
        ("Content-Length: 00\r\n", ""),
        ("Content-Length: 0\r\nContent-Length: 0\r\n", ""),
        ("Transfer-Encoding: chunked\r\n", "0\r\n\r\n"),
        ("Content-Length: 0\r\nTransfer-Encoding: chunked\r\n", ""),
        ("Transfer-Encoding: identity\r\n", ""),
        ("", "GET " + PATH + " HTTP/1.1\r\n\r\n"),
    ],
    ids=[
        "body",
        "length-1",
        "length-00",
        "two-lengths",
        "chunked",
        "length-and-chunked",
        "identity",
        "pipelined",
    ],
)
def test_a_request_with_a_body_or_transfer_encoding_is_refused(
    start, upstream, headers, tail
):
    r = start()
    status, answer, _ = ask(
        r.port, request(headers="Host: x\r\n" + headers) + tail.encode()
    )
    assert (status, answer.get("x-knight-broker")) == (421, "body")
    r.close_stdin()
    r.join()
    assert r.dialled == [] and upstream.seen() == []


def test_a_zero_content_length_is_no_body(start, upstream):
    r = start()
    assert ask(r.port, request(headers="Content-Length: 0\r\n"))[0] == 200
    r.close_stdin()
    r.join()
    assert upstream.seen() == [expected_upstream()]


@pytest.mark.parametrize(
    "raw",
    [
        b"GET /v3/global/asset/host/192.0.2.1\x00 HTTP/1.1\r\n\r\n",
        b"GET /v3/global/asset/host/192.0.2.1\r\nX: y HTTP/1.1\r\n\r\n",
        b"GET /v3/global/asset/host/192.0.2.1 HTTP/1.1\nHost: x\n\n",
        b"GET /v3/global/asset/host/192.0.2.1 HTTP/1.1\r\nX: a\rb\r\n\r\n",
        b"GET /v3/global/asset/host/192.0.2.1 HTTP/1.1\r\nX: a\x00b\r\n\r\n",
        b"GET /v3/global/asset/host/192.0.2.1 HTTP/1.1\r\nX: a\x7fb\r\n\r\n",
        b"GET /v3/global/asset/host/192.0.2.1 HTTP/1.1\r\nX: caf\xc3\xa9\r\n\r\n",
        b"GET /v3/global/asset/host/192.0.2.1 HTTP/1.1\r\nX: a\r\n folded\r\n\r\n",
        b"GET /v3/global/asset/host/192.0.2.1 HTTP/1.1\r\nno colon here\r\n\r\n",
        b"GET /v3/global/asset/host/192.0.2.1 HTTP/1.1\r\nHost : x\r\n\r\n",
        b"GET  /v3/global/asset/host/192.0.2.1 HTTP/1.1\r\n\r\n",
        b"GET /v3/global/asset/host/192.0.2.1 HTTP/2.0\r\n\r\n",
        b"GET /v3/global/asset/host/192.0.2.1\r\n\r\n",
        b"GET\t/v3/global/asset/host/192.0.2.1 HTTP/1.1\r\n\r\n",
        b"GET /v3/global/asset/host/192.0.2.1 HTTP/1.1\r\nX: "
        + b"a" * 17000
        + b"\r\n\r\n",
        b"GET /v3/global/asset/host/192.0.2.1 HTTP/1.1\r\nHost: x\r\n",
        b"",
    ],
    ids=[
        "zero-in-target",
        "crlf-in-target",
        "bare-lf",
        "bare-cr",
        "zero-in-header",
        "delete",
        "non-ascii",
        "obs-fold",
        "no-colon",
        "space-before-colon",
        "two-spaces",
        "http2",
        "no-version",
        "tab",
        "over-16-kib",
        "unfinished",
        "empty",
    ],
)
def test_crlf_or_a_zero_byte_in_the_target_or_a_header_is_refused(start, upstream, raw):
    r = start()
    with socket.create_connection(("127.0.0.1", r.port), timeout=15) as s:
        s.sendall(raw)
        s.shutdown(socket.SHUT_WR)
        data = b""
        while chunk := s.recv(65536):
            data += chunk
    assert (
        data.startswith(b"HTTP/1.1 421 ")
        and b"\r\nX-Knight-Broker: malformed\r\n" in data
    )
    r.close_stdin()
    r.join()
    assert r.dialled == [] and upstream.seen() == [] and refused(r, "malformed") == 1


def test_a_request_line_with_another_method_is_refused_method(start, upstream):
    r = start()
    for method in ("POST", "HEAD", "PUT", "CONNECT", "get"):
        status, headers, _ = ask(r.port, f"{method} {PATH} HTTP/1.1\r\n\r\n".encode())
        assert (status, headers.get("x-knight-broker")) == (
            421,
            "method" if method != "get" else "malformed",
        ), method
    r.close_stdin()
    r.join()
    assert r.dialled == [] and upstream.seen() == []


def test_a_head_that_never_finishes_is_refused_at_the_read_deadline(
    start, upstream, serve, monkeypatch
):
    monkeypatch.setattr(serve, "READ_SECONDS", 0.2)
    r = start()
    with socket.create_connection(("127.0.0.1", r.port), timeout=15) as s:
        s.sendall(b"GET " + PATH.encode() + b" HTTP/1.1\r\n")
        data = s.recv(65536)
    assert data.startswith(b"HTTP/1.1 421 ") and b"X-Knight-Broker: malformed" in data
    r.close_stdin()
    r.join()
    assert r.dialled == [] and upstream.seen() == []


# --- replies ----------------------------------------------------------------------------


def test_a_redirect_is_returned_without_its_location_and_never_followed(
    start, upstream
):
    upstream.reply = (
        b"HTTP/1.1 302 Found\r\nLocation: https://elsewhere.example.test/\r\nContent-Length: 0\r\n"
        b"Connection: close\r\n\r\n"
    )
    r = start()
    status, headers, body = ask(r.port, request())
    assert (status, body) == (302, b"")
    assert "location" not in headers and headers == {
        "content-length": "0",
        "connection": "close",
    }
    r.close_stdin()
    r.join()
    assert r.dialled == [ADDRESS] and upstream.seen() == [expected_upstream()]


def test_the_key_is_scrubbed_from_a_reply_that_echoes_it(start, upstream):
    raw, pct, b64 = forms(CANARY)
    assert len({raw, pct, b64}) == 3
    body = b'{"raw": "' + raw + b'", "pct": "' + pct + b'", "b64": "' + b64 + b'"}'
    upstream.reply = (
        b"HTTP/1.1 200 "
        + raw
        + b"\r\nContent-Type: text/"
        + raw
        + b"\r\nContent-Length: %d\r\n" % len(body)
        + b"Connection: close\r\n\r\n"
        + body
    )
    r = start()
    with socket.create_connection(("127.0.0.1", r.port), timeout=15) as s:
        s.sendall(request())
        answer = b""
        while chunk := s.recv(65536):
            answer += chunk
    for form in forms(CANARY):
        assert form not in answer
    head, _, got = answer.partition(b"\r\n\r\n")
    assert got == b'{"raw": "[withheld]", "pct": "[withheld]", "b64": "[withheld]"}'
    # The reason is the broker's own, a content type that held the key is dropped, and the length is computed.
    assert head == b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close" % len(
        got
    )
    r.close_stdin()
    r.join()


def test_the_key_split_across_a_chunk_boundary_is_scrubbed(start, upstream):
    def chunk(data: bytes) -> bytes:
        return b"%x\r\n%s\r\n" % (len(data), data)

    upstream.reply = (
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
        + chunk(b'{"echo": "' + CANARY[:11])
        + chunk(CANARY[11:20])
        + chunk(CANARY[20:] + b'"}')
        + b"0\r\n\r\n"
    )
    r = start()
    status, headers, body = ask(r.port, request())
    assert (status, body) == (200, b'{"echo": "[withheld]"}')
    assert headers == {
        "content-type": "application/json",
        "content-length": str(len(body)),
        "connection": "close",
    }
    r.close_stdin()
    r.join()


@pytest.mark.parametrize(
    "reply",
    [
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\nConnection: close\r\n\r\n0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\nConnection: close\r\n\r\nxx",
        b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\nshort",
        b"HTTP/1.1 200 OK\r\nContent-Length: 4097\r\nConnection: close\r\n\r\n"
        + b"x" * 4097,
        b"HTTP/1.1 101 Switching Protocols\r\nConnection: close\r\n\r\n",
        b"not http at all\r\n\r\n",
    ],
    ids=[
        "transfer-encoding",
        "content-encoding",
        "incomplete",
        "over-max-reply",
        "switching",
        "garbage",
    ],
)
def test_a_reply_the_broker_cannot_read_whole_is_refused_upstream(
    start, upstream, reply
):
    upstream.reply = reply
    r = start(argv(max_reply=4096))
    status, headers, body = ask(r.port, request())
    assert (status, headers.get("x-knight-broker"), body) == (502, "upstream", b"")
    r.close_stdin()
    r.join()
    assert refused(r, "upstream") == 1


def test_an_upstream_whose_certificate_names_another_host_is_refused_upstream(
    start, tmp_path, serve
):
    other = Upstream(tmp_path, names=("other.example.test",))
    try:
        r = start(
            context=ssl.create_default_context(cafile=str(other.cafile)),
            connect=lambda a, t: socket.create_connection(("127.0.0.1", other.port), t),
        )
        status, headers, _ = ask(r.port, request())
        assert (status, headers.get("x-knight-broker")) == (502, "upstream")
        r.close_stdin()
        r.join()
    finally:
        sent = other.seen()
    # The handshake failed on the name, so no request reached the server.
    assert sent == [] and other.handshakes == 0
    assert [line for line in r.out.lines if "request" in line or "refused" in line] == [
        {"refused": "upstream"}
    ]
    # The broker's own context checks the certificate and the name, at TLS 1.2 or later.
    ctx = serve.tls_context()
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
    assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2


def test_an_upstream_that_cannot_be_dialled_is_refused_upstream(start, upstream):
    def fail(address, timeout):
        raise ConnectionRefusedError("refused")

    r = start(connect=fail)
    status, headers, _ = ask(r.port, request())
    assert (status, headers.get("x-knight-broker")) == (502, "upstream")
    r.close_stdin()
    r.join()
    assert refused(r, "upstream") == 1 and not any(
        "request" in line for line in r.out.lines
    )


# --- caps and the end of the call -------------------------------------------------------


def test_the_requests_past_the_cap_are_refused_rate_cap(start, upstream):
    r = start(argv(max_requests=2))
    assert [ask(r.port, request())[0] for _ in range(2)] == [200, 200]
    status, headers, _ = ask(r.port, request())
    assert (status, headers.get("x-knight-broker")) == (421, "rate_cap")
    r.close_stdin()
    r.join()
    assert r.dialled == [ADDRESS, ADDRESS] and len(upstream.seen()) == 2
    assert [line for line in r.out.lines if "request" in line] == [
        {"request": 1},
        {"request": 2},
    ]


def test_more_than_32_refusals_end_the_broker(start, upstream):
    r = start()
    for _ in range(33):
        assert ask(r.port, request(OTHER_PATH))[0] == 421
    assert r.join() != 0
    assert r.out.lines[-1] == {"error": "refusal_cap"} and refused(r, "path") == 33
    with pytest.raises(OSError):
        ask(r.port, request())
    assert r.dialled == []


def test_the_broker_refuses_every_request_once_its_call_ends(start, upstream):
    r = start()
    assert ask(r.port, request())[0] == 200
    r.close_stdin()
    assert r.join() == 0
    assert r.out.lines[-1] == {"done": True}
    # The listener is closed: nothing can connect, let alone reach upstream.
    with pytest.raises(OSError):
        ask(r.port, request())
    assert r.dialled == [ADDRESS] and upstream.seen() == [expected_upstream()]


def test_a_request_parked_on_an_open_connection_when_stdin_closes_is_refused_call_ended(
    start, upstream
):
    r = start()
    with socket.create_connection(("127.0.0.1", r.port), timeout=15) as s:
        head = request()
        s.sendall(head[:-2])
        r.close_stdin()
        s.sendall(head[-2:])
        data = b""
        while chunk := s.recv(65536):
            data += chunk
    assert (
        data.startswith(b"HTTP/1.1 421 ")
        and b"\r\nX-Knight-Broker: call_ended\r\n" in data
    )
    assert r.join() == 0
    assert r.dialled == [] and upstream.seen() == []
    assert refused(r, "call_ended") == 1 and r.out.lines[-1] == {"done": True}


def test_the_broker_refuses_every_request_after_its_deadline(
    start, upstream, serve, monkeypatch
):
    clock = [UNTIL - 100.0]
    monkeypatch.setattr(serve, "now", lambda: clock[0])

    def dial(address, timeout):
        # The deadline passes while the upstream connection opens: nothing may be sent on it.
        if len(calls) == 1:
            clock[0] = UNTIL + 1.0
        calls.append(address)
        return socket.create_connection(("127.0.0.1", upstream.port), timeout)

    calls: list[str] = []
    r = start(connect=dial)
    assert ask(r.port, request())[0] == 200
    status, headers, body = ask(r.port, request())
    assert (status, headers.get("x-knight-broker"), body) == (421, "call_ended", b"")
    assert r.join() == 0
    with pytest.raises(OSError):
        ask(r.port, request())
    # Two connections reached upstream, and only the first carried a request.
    assert calls == [ADDRESS, ADDRESS] and upstream.seen() == [expected_upstream(), b""]
    assert [line for line in r.out.lines if "request" in line] == [{"request": 1}]


def test_a_request_that_arrives_after_the_deadline_is_refused_call_ended(
    start, upstream, serve, monkeypatch
):
    clock = [UNTIL - 100.0]
    monkeypatch.setattr(serve, "now", lambda: clock[0])
    r = start()
    # The connection is open before the clock passes the deadline, so the broker has it queued or in hand.
    with socket.create_connection(("127.0.0.1", r.port), timeout=15) as s:
        clock[0] = UNTIL
        s.sendall(request())
        data = b""
        while chunk := s.recv(65536):
            data += chunk
    assert (
        data.startswith(b"HTTP/1.1 421 ")
        and b"\r\nX-Knight-Broker: call_ended\r\n" in data
    )
    assert r.join() == 0
    assert r.dialled == [] and upstream.seen() == []


def test_a_broker_started_past_its_deadline_serves_nothing(
    start, upstream, serve, monkeypatch
):
    monkeypatch.setattr(serve, "now", lambda: UNTIL + 5.0)
    r = start()
    assert r.join() == 0
    assert r.out.lines == [{"ready": True}, {"done": True}]
    with pytest.raises(OSError):
        ask(r.port, request())


# --- the key ----------------------------------------------------------------------------


def _printed(r: Running, capsys) -> str:
    captured = capsys.readouterr()
    return r.out.text + captured.out + captured.err


def test_nothing_the_broker_prints_holds_the_key(
    start, upstream, serve, monkeypatch, capsys
):
    upstream.reply = (
        b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s"
        % (len(CANARY), CANARY)
    )
    r = start(argv(max_requests=1))
    raws = [
        request(),
        request(OTHER_PATH),
        request(f"https://{HOST}{PATH}"),
        f"POST {PATH} HTTP/1.1\r\n\r\n".encode(),
        request(headers="Content-Length: 3\r\n") + b"abc",
        b"GET "
        + PATH.encode()
        + b" HTTP/1.1\r\nAuthorization: Bearer "
        + CANARY
        + b"\x00\r\n\r\n",
        request(),
    ]
    for raw in raws:
        ask(r.port, raw)
    # A forced internal error whose text holds the key.
    monkeypatch.setattr(
        serve, "scrub", lambda *a: (_ for _ in ()).throw(RuntimeError(CANARY.decode()))
    )
    r2 = start(argv(max_requests=2))
    ask(r2.port, request())
    assert r2.join() == 70
    printed = _printed(r, capsys) + r2.out.text
    for form in forms(CANARY):
        assert form.decode() not in printed
    for line in r.out.lines + r2.out.lines:
        assert set(line) <= CODES and all(
            isinstance(v, (bool, int, str)) for v in line.values()
        )
    codes = {line["refused"] for line in r.out.lines if "refused" in line}
    assert codes == {"path", "target", "method", "body", "malformed", "rate_cap"}
    assert r2.out.lines[-1] == {"error": "internal"}
    # The hooks the program installs print the fixed code alone, whatever the exception says.
    serve.excepthook(RuntimeError, RuntimeError(CANARY.decode()), None)
    serve.threading_excepthook(
        threading.ExceptHookArgs(
            (RuntimeError, RuntimeError(CANARY.decode()), None, None)
        )
    )
    captured = capsys.readouterr()
    assert captured.out == '{"error": "internal"}\n' * 2 and captured.err == ""


def test_the_broker_reads_its_key_once_and_takes_none_on_the_listener(
    start, upstream, serve, monkeypatch
):
    kept = []
    read_key = serve.read_key
    monkeypatch.setattr(
        serve, "read_key", lambda stdin: kept.append(read_key(stdin)) or kept[-1]
    )
    # A second frame on standard input is never read as a key.
    r = start(stdin_bytes=frame(CANARY) + frame(SECOND))
    assert (
        ask(
            r.port, request(headers="Authorization: Bearer " + SECOND.decode() + "\r\n")
        )[0]
        == 200
    )
    # A frame sent to the listener is no request.
    status, headers, _ = ask(r.port, frame(SECOND))
    assert (status, headers.get("x-knight-broker")) == (421, "malformed")
    assert ask(r.port, request())[0] == 200
    r.close_stdin()
    assert r.join() == 0
    sent = upstream.seen()
    assert sent == [expected_upstream(), expected_upstream()] and all(
        SECOND not in s for s in sent
    )
    # The key's buffer is zeroed once the broker ends.
    assert len(kept) == 1 and kept[0] == bytearray(len(CANARY))


@pytest.mark.parametrize(
    "stdin_bytes, code",
    [
        (b"", "key_frame"),
        (b"\x00\x00", "key_frame"),
        (struct.pack(">I", 40) + CANARY, "key_frame"),
        (struct.pack(">I", 0), "key_frame"),
        (struct.pack(">I", 4097) + b"k" * 4097, "key_frame"),
        (frame(b"KNIGHT BROKER CANARY 7f3a9c2e"), "key_rule"),
        (frame(b"KNIGHTBROKERCANARY\r\nX: 7f3a9c2e"), "key_rule"),
        (frame(b"short"), "key_frame"),
    ],
    ids=[
        "empty",
        "short-length",
        "short-key",
        "zero",
        "over-the-cap",
        "space",
        "crlf",
        "under-the-minimum",
    ],
)
def test_a_key_frame_the_broker_refuses_ends_it_before_it_listens(
    start, upstream, stdin_bytes, code
):
    r = start(stdin_bytes=stdin_bytes, ready=False)
    r.close_stdin()
    assert r.join() == 1
    assert r.out.lines == [{"error": code}]
    with pytest.raises(OSError):
        ask(r.port, request())


def test_a_broker_that_cannot_turn_off_core_dumps_reads_no_key(serve, monkeypatch):
    def fail():
        raise OSError("prctl failed")

    monkeypatch.setattr(serve, "harden", fail)

    class Unread:
        def readinto(self, buf):
            raise AssertionError("the key was read")

        read = readinto

    out = Out()
    assert serve.main(argv(), Unread(), out) == 1
    assert out.lines == [{"error": "undumpable_failed"}]


def test_harden_turns_off_core_dumps_and_dumping(monkeypatch):
    mod = load_serve()
    seen = []

    class Libc:
        def prctl(self, *args):
            seen.append(("prctl", args))
            return 0

    monkeypatch.setattr(
        mod.resource,
        "setrlimit",
        lambda what, limits: seen.append(("rlimit", what, limits)),
    )
    monkeypatch.setattr(mod.ctypes, "CDLL", lambda name, use_errno=False: Libc())
    mod.harden()
    assert seen == [
        ("rlimit", mod.resource.RLIMIT_CORE, (0, 0)),
        ("prctl", (mod.PR_SET_DUMPABLE, 0, 0, 0, 0)),
    ]
    assert mod.PR_SET_DUMPABLE == 4
    # A prctl that fails, or a libc without one, is a failure the caller turns into undumpable_failed.
    monkeypatch.setattr(mod.ctypes, "CDLL", lambda name, use_errno=False: object())
    with pytest.raises(OSError):
        mod.harden()


KEY_TABLE = [
    b"k" * 16,
    b"k" * 15,
    b"k" * 4096,
    b"k" * 4097,
    b"",
    b"KNIGHT BROKER CANARY 7f3a9c2e",
    b"KNIGHTBROKERCANARY\r\n7f3a9c2e",
    b"KNIGHTBROKERCANARY\n7f3a9c2e",
    b"KNIGHTBROKERCANARY\x007f3a9c2e",
    b"KNIGHTBROKERCANARY\t7f3a9c2e",
    b"KNIGHTBROKERCANARY\x7f7f3a9c2e",
    b"KNIGHTBROKERCANARY\xc3\xa97f3a9c2e",
    b"!" * 16,
    b"~" * 16,
    CANARY,
]


@pytest.mark.parametrize("key", KEY_TABLE, ids=range(len(KEY_TABLE)))
def test_the_brokers_key_rule_is_records_key_rule(serve, key):
    assert (serve.KEY_MIN, serve.KEY_MAX) == (
        records.TOOL_KEY_MIN,
        records.TOOL_KEY_MAX,
    )

    def refused_by(check, error) -> bool:
        try:
            check(bytearray(key))
        except error:
            return True
        return False

    assert refused_by(serve.check_key, serve.Fatal) == refused_by(
        records.check_key, records.RecordError
    )


# --- arguments --------------------------------------------------------------------------


def _with(flag: str, value: str) -> list[str]:
    args = argv()
    args[args.index(flag) + 1] = value
    return args


@pytest.mark.parametrize(
    "args",
    [
        _with("--listen-port", "9481"),
        _with("--listen-port", "0"),
        _with("--host", "API.example.test"),
        _with("--host", "api.example.test."),
        _with("--host", "192.0.2.10"),
        _with("--address", "api.example.test"),
        _with("--address", "192.0.2.010"),
        _with("--address", "::ffff:192.0.2.10"),
        _with("--address", "127.0.0.1"),
        _with("--address", "0.0.0.0"),
        _with("--method", "POST"),
        _with("--path", "v3/host"),
        _with("--path", "/v3/host name"),
        _with("--path", "/v3/host#frag"),
        _with("--path", "/v3\\host"),
        _with("--path", "/v3/host%00"),
        _with("--path", "/v3/host\x01"),
        argv(paths=[f"/p/{n}" for n in range(17)]),
        argv(paths=[]),
        _with("--header", "Cookie"),
        _with("--scheme", "Basic"),
        _with("--accept", "application/json, text/html"),
        _with("--accept", "json"),
        _with("--max-requests", "0"),
        _with("--max-requests", "33"),
        _with("--max-reply", "0"),
        _with("--max-reply", str(16 * 1024 * 1024 + 1)),
        _with("--until", "soon"),
        _with("--until", "nan"),
        argv(extra=["--unknown", "x"]),
        ["--help"],
    ],
)
def test_the_brokers_arguments_are_refused_outside_their_bounds(serve, args):
    class Unread:
        def readinto(self, buf):
            raise AssertionError("the key was read")

        read = readinto

    out = Out()
    assert serve.main(args, Unread(), out) == 1
    assert out.lines == [{"error": "arguments"}]


def test_the_broker_listens_on_loopback_port_9480_only(serve, monkeypatch):
    seen = []

    def create_server(address, **kw):
        seen.append((address, kw))
        raise OSError("taken")

    monkeypatch.setattr(serve.socket, "create_server", create_server)
    out = Out()
    r, w = os.pipe()
    with os.fdopen(r, "rb", buffering=0) as stdin:
        os.write(w, frame(CANARY))
        os.close(w)
        assert serve.main(argv(), stdin, out) == 1
    assert serve.PORT == 9480 and seen == [
        (("127.0.0.1", 9480), {"backlog": serve.BACKLOG})
    ]
    assert out.lines == [{"error": "listen_failed"}]


# --- the image and the build ------------------------------------------------------------


def test_the_broker_image_runs_no_shell_and_as_its_own_user():
    folder = ROOT / "broker"
    assert sorted(p.name for p in folder.iterdir()) == ["Dockerfile", "serve.py"]
    text = (folder / "Dockerfile").read_text()
    lines = [line for line in text.splitlines() if line and not line.startswith("#")]
    osint_from = next(
        line
        for line in (ROOT / "osint" / "Dockerfile").read_text().splitlines()
        if line.startswith("FROM")
    )
    assert lines[0] == osint_from and re.fullmatch(
        r"FROM python:\S+@sha256:[0-9a-f]{64}", lines[0]
    )
    assert "python -m compileall" in text
    for shell in (
        "/usr/bin/sh",
        "/usr/bin/bash",
        "/usr/bin/dash",
        "/usr/bin/rbash",
        "/bin/sh",
        "/bin/bash",
        "/bin/dash",
    ):
        assert shell in text
    assert "/usr/local/bin/pip*" in text and "site-packages/pip " in text
    assert "COPY --chmod=0555 serve.py /opt/knight/serve.py" in lines
    assert lines[-2:] == ["USER 65533:65533", 'ENTRYPOINT ["/opt/knight/serve.py"]']
    # A user no tool image uses, so a later guard rule can tell the broker from the tool.
    for other in ROOT.glob("*/Dockerfile"):
        if other.parent.name != "broker":
            assert "65533" not in other.read_text(), other
    assert (folder / "serve.py").read_text().startswith("#!/usr/local/bin/python\n")
    # Standard library only.
    tree = ast.parse((folder / "serve.py").read_text())
    imported = {
        a.name.split(".")[0]
        for n in ast.walk(tree)
        if isinstance(n, ast.Import)
        for a in n.names
    }
    imported |= {
        n.module.split(".")[0]
        for n in ast.walk(tree)
        if isinstance(n, ast.ImportFrom) and n.module
    }
    assert imported and imported <= set(sys.stdlib_module_names) | {"__future__"}


def test_knight_tools_build_builds_the_broker(monkeypatch):
    built = []
    monkeypatch.setattr(tools, "rows", lambda root=None: [])
    monkeypatch.setattr(
        tools.images, "ready", lambda f, root=None, **_: built.append(f) or "t"
    )
    assert tools.build() == [("broker", "t"), ("guard", "t")] and built == [
        "broker",
        "guard",
    ]
    assert "broker" in tools.HARNESS_IMAGES and "broker" in tools.folders()
