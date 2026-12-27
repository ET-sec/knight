"""Knight's credential broker, `sandbox/broker/serve.py`.

The broker runs in a container of its own inside one call's egress guard. It reads the source's application
programming interface (API) key once from standard input, serves the tool's requests on loopback one at a time, and
forwards only the listed method and exact paths to the one address the gate approved, under the endpoint's
certificate, with its own `Host` and `Authorization` headers. It stops when its standard input closes or its deadline
passes. Each test here failed before this commit: `sandbox/broker/serve.py` did not exist.

The tests run `serve.main` in a thread of the test process with three seams the production command line cannot
reach: a listener bound on a free loopback port in place of port 9480, an upstream connector that dials a local
Transport Layer Security (TLS) server in place of the address on port 443, and a TLS context that trusts that server's
self-signed certificate. `serve.harden` is replaced, since it sets the process undumpable and the test process is
pytest's own; `serve.now` is replaced where a test moves the clock past the deadline.
"""

from __future__ import annotations

import ast
import base64
import errno
import html
import importlib.util
import json
import os
import re
import socket
import ssl
import struct
import sys
import threading
import types
import time
import urllib.parse
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

import dockerargv
from knight import layout, records, tools

pytestmark = pytest.mark.usefixtures("threads_end_with_their_test")

ROOT = Path(__file__).resolve().parents[1]
# The reason a test of code that only ever runs inside a Linux container (its image is Linux) is skipped elsewhere,
# as on macOS, where it fails for want of what only Linux has (the macOS triage of main 04694f2e, rows 3, 4 and 6).
CONTAINER_ONLY = "container-only code, runs on Linux"
HOST = "api.example.test"
ADDRESS = "192.0.2.10"
PATH = "/v3/global/asset/host/192.0.2.1"
OTHER_PATH = "/v3/global/asset/host/192.0.2.2"
ACCEPT = "application/vnd.example.host.v1+json"
# Its asterisk, slash and equals sign make its percent-encoded form differ from it.
CANARY = b"KNIGHTBROKERCANARY*7f3a/9c2e=d41b"
SECOND = b"KNIGHTBROKERSECOND*0b6e/51ad=c7f9"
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
        "knight_broker_serve", ROOT / "sandbox/broker" / "serve.py"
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
    # Every test that takes this fixture runs the broker's code, which runs only in its Linux container.
    if sys.platform != "linux":
        pytest.skip(CONTAINER_ONLY)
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


# How long the stand-in upstream waits on one connection's handshake and request: above the client's 15 s (ask) and
# the broker's own UPSTREAM_SECONDS (30 s), so the stand-in is never the first side to give up on a broker a loaded box
# held (cause b; it was 10 s, and a broker held that long answered 502).
STAND_IN_SECONDS = 60


class Upstream:
    """A TLS server on a free loopback port standing in for the API endpoint: it records the raw bytes of each request
    it is sent and answers with `reply`. `seen()` stops it and returns what it recorded."""

    def __init__(self, tmp_path: Path, names: tuple[str, ...] = (HOST,)) -> None:
        cert, key = _certificate(tmp_path, names)
        self.cafile = cert
        self.reply = OK_REPLY
        self.requests: list[bytes] = []
        self.handshakes = 0
        # When set, called with the connection once the reply is sent, before the close: how the target ends the
        # connection in the orderly close tests.
        self.after: Callable[[ssl.SSLSocket], None] | None = None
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
            conn.settimeout(STAND_IN_SECONDS)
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
                    if self.after is not None:
                        self.after(tls)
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
    *,
    paths=(PATH,),
    max_requests=4,
    max_reply=1 << 20,
    interval="0",
    until=UNTIL,
    extra=(),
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
        "--interval",
        interval,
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
            # A broker that never stops at end of file then fails its test on the join below and on the thread check
            # when its test ends, instead of holding pytest open at exit for as long as its --until allows.
            daemon=True,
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


def test_a_header_line_is_split_in_a_time_that_grows_with_its_length(serve):
    # A run of spaces inside a value was read again for each space of it, so one line of 16 KiB held the broker for over a
    # second. A line of a mebibyte would have taken hours that way.
    raw = b"x-note:a" + b" " * (1 << 20) + b"b"
    assert serve.header_of(raw) == (b"x-note", raw[7:])


def test_a_header_line_is_split_as_the_pattern_before_split_it(serve):
    old = re.compile(rb"([!#$%&'*+.^_`|~0-9A-Za-z-]+):[ \t]*(.*?)[ \t]*")
    for raw in (b"Host: example.com", b"host:example.com", b"X-A: \t a  b \t ", b"x-a:", b"x-a: \t ", b"x-a:b:c", b":b", b" x-a: b", b"x-a : b", b"x a: b",
                b"no colon", b"", b"x\t: b", b"x-(a): b"):
        was = old.fullmatch(raw)
        assert serve.header_of(raw) == (None if was is None else (was.group(1).lower(), was.group(2))), raw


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


# --- the scrub's encodings -----------------------------
# A key each encoding writes differently, and one the key rule takes. Its asterisk, slash, equals and percent signs make
# every percent form differ from it and from each other; its percent sign is followed by two hex digits, so the key raw
# reads as holding an escape; and its run of tildes puts a 62 in its base64 at every alignment, so the standard alphabet
# (+) and the url-safe one (-) differ wherever the key starts.
SCRUB_KEY = b"KNIGHTSCRUBCANARY~~~~*7f3a/9c2e=d41b%Ab"
UNRESERVED_TEST = frozenset(b"-._~")
# Each byte the key rule refuses inside printable ASCII: the five a JSON encoder writes escaped, the two
# more an HTML encoder writes escaped, and the scrub marker's brackets.
REFUSED_CHARS = b'"\\<>&' + b"'+" + b"[]"
REFUSED_IDS = [
    "quote",
    "backslash",
    "less-than",
    "greater-than",
    "ampersand",
    "apostrophe",
    "plus",
    "left-bracket",
    "right-bracket",
]


def escaped(key: bytes, case: str, every: bool = False) -> bytes:
    """`key` percent-encoded, each byte outside the unreserved set (every byte with `every`) as `%XX`, its hex digits
    upper case, lower case, or alternating from upper ("mixed")."""
    out = bytearray()
    n = 0
    for b in key:
        if not every and (chr(b).isalnum() or b in UNRESERVED_TEST):
            out.append(b)
            continue
        upper = case == "upper" or (case == "mixed" and n % 2 == 0)
        out += (b"%%%02X" if upper else b"%%%02x") % b
        n += 1
    return bytes(out)


PERCENT_FORMS = {
    "raw": lambda k: k,
    "upper": lambda k: escaped(k, "upper"),
    "lower": lambda k: escaped(k, "lower"),
    "mixed": lambda k: escaped(k, "mixed"),
    # Python's own quote keeps a slash as it is.
    "python-quote": lambda k: urllib.parse.quote(k).encode(),
    "every-byte-lower": lambda k: escaped(k, "lower", every=True),
}


@pytest.mark.parametrize("form", list(PERCENT_FORMS))
def test_the_scrub_withholds_the_key_raw_and_percent_encoded_in_either_case(
    serve, form
):
    encoded = PERCENT_FORMS[form](SCRUB_KEY)
    assert len({f(SCRUB_KEY) for f in PERCENT_FORMS.values()}) == len(PERCENT_FORMS)
    # The key raw reads as holding the escape %Ab, so only the encoded forms decode back to it.
    assert (urllib.parse.unquote_to_bytes(encoded) == SCRUB_KEY) == (form != "raw")
    body = bytearray(b'{"echo": "' + encoded + b'", "next": "%41%2"}')
    got = serve.scrub(body, bytearray(SCRUB_KEY))
    assert got == b'{"echo": "[withheld]", "next": "%41%2"}'


def test_the_scrub_maps_each_percent_encoded_key_back_to_its_own_bytes(serve):
    upper, lower = escaped(SCRUB_KEY, "upper"), escaped(SCRUB_KEY, "lower")
    body = bytearray(b"a%2F%zz" + upper + b"%%41" + lower + lower + b"%2")
    got = serve.scrub(body, bytearray(SCRUB_KEY))
    assert got == b"a%2F%zz[withheld]%%41[withheld][withheld]%2"
    # A reply that only resembles the key's encoding is left as it was.
    near = bytearray(escaped(SCRUB_KEY[:-1], "lower") + b"%42")
    assert serve.scrub(bytearray(near), bytearray(SCRUB_KEY)) == near


B64_ALPHABETS = {
    "standard": base64.b64encode,
    "url-safe": base64.urlsafe_b64encode,
}
# Prefixes of each length modulo 3, "Bearer " among them: base64(b"Bearer " + key) starts the key at byte 7.
B64_PREFIXES = [b"", b"{", b'{"', b"key", b"Basic", b"Bearer ", b"Bearer: "]


@pytest.mark.parametrize("alphabet", list(B64_ALPHABETS))
@pytest.mark.parametrize("padding", ["padded", "unpadded"])
@pytest.mark.parametrize("suffix", [b"", b"!}"], ids=["key-last", "more-after"])
@pytest.mark.parametrize(
    "prefix", B64_PREFIXES, ids=[f"offset-{len(p)}" for p in B64_PREFIXES]
)
def test_the_scrub_withholds_the_key_in_base64_at_every_offset(
    serve, prefix, suffix, padding, alphabet
):
    encoded = B64_ALPHABETS[alphabet](prefix + SCRUB_KEY + suffix)
    if padding == "unpadded":
        encoded = encoded.rstrip(b"=")
    # The characters that carry bits of the key alone; the one before them and the one after them also carry bits of
    # what comes before or after the key, so they differ with it and stay.
    start = (8 * len(prefix) + 5) // 6
    end = 8 * (len(prefix) + len(SCRUB_KEY)) // 6
    assert (b"+" if alphabet == "standard" else b"-") in encoded[start:end]
    body = bytearray(b'{"blob": "' + encoded + b'"}')
    got = serve.scrub(body, bytearray(SCRUB_KEY))
    assert (
        got == b'{"blob": "' + encoded[:start] + b"[withheld]" + encoded[end:] + b'"}'
    )


def go_json(text: str) -> str:
    """A string as Go's encoding/json writes it inside its quotes, for printable ASCII: a quote and a backslash
    escaped with a backslash, and the angle brackets and the ampersand as \\u escapes."""
    out = []
    for c in text:
        if c in '"\\':
            out.append("\\" + c)
        elif c in "<>&":
            out.append("\\u%04x" % ord(c))
        else:
            out.append(c)
    return "".join(out)


def go_html(text: str) -> str:
    """A string as Go's html/template writes it in HTML text, for printable ASCII: the quote, apostrophe, plus sign,
    ampersand and angle brackets as character references."""
    refs = {'"': "&#34;", "&": "&amp;", "'": "&#39;", "+": "&#43;", "<": "&lt;", ">": "&gt;"}
    return "".join(refs.get(c, c) for c in text)


def test_no_key_the_broker_takes_has_a_json_or_html_string_that_differs_from_it(
    serve,
):
    # Python's json, Go's encoding/json, Python's html.escape and Go's html/template write a printable byte escaped
    # exactly when the key rule refuses it, the scrub marker's brackets aside, so every key both check_key copies take
    # is its own JSON and HTML string, and the raw search finds it.
    assert serve.KEY_REFUSED == records.TOOL_KEY_REFUSED == b"\"&'+<>[\\]"
    assert sorted(serve.KEY_REFUSED) == sorted(REFUSED_CHARS)
    assert serve.WITHHELD[:1] + serve.WITHHELD[-1:] == b"[]"
    for b in range(0x21, 0x7F):
        c = chr(b)
        changed = (
            json.dumps(c)[1:-1] != c
            or go_json(c) != c
            or html.escape(c) != c
            or go_html(c) != c
        )
        assert (changed or c in "[]") == (b in serve.KEY_REFUSED), c
    body = bytearray(
        json.dumps({"python": SCRUB_KEY.decode()}).encode()
        + go_json(SCRUB_KEY.decode()).encode()
        + html.escape(SCRUB_KEY.decode()).encode()
        + go_html(SCRUB_KEY.decode()).encode()
    )
    got = serve.scrub(body, bytearray(SCRUB_KEY))
    assert got == b'{"python": "[withheld]"}[withheld][withheld][withheld]'


STRADDLE_TAIL = b"KNIGHTSTRADDLE7f3a9c"


def test_scrubbing_a_reply_twice_changes_nothing(serve):
    # The key rule refuses the brackets of the scrub's marker, so no key the broker takes can straddle a [withheld] the
    # scrub wrote: what one scrub leaves, a second leaves as it is, and the key is in neither.
    serve.check_key(SCRUB_KEY)
    key = bytearray(SCRUB_KEY)
    bodies = [b"[withheld]" + SCRUB_KEY + b"[withheld]" + SCRUB_KEY[:-1]]
    bodies += [b"[" + f(SCRUB_KEY) + b"]" for f in PERCENT_FORMS.values()]
    bodies += [
        alphabet(prefix + SCRUB_KEY + b"]")
        for alphabet in B64_ALPHABETS.values()
        for prefix in B64_PREFIXES
    ]
    for body in bodies:
        once = serve.scrub(bytearray(body), key)
        assert SCRUB_KEY not in once and b"[withheld]" in once, body
        assert serve.scrub(bytearray(once), key) == once, body
    # A key holding either bracket could straddle the marker: the scrub's own [withheld] completes it, so the reply
    # would hand the tool the key whole. The key rule refuses both before any reply is read.
    for straddle in (b"held]" + STRADDLE_TAIL, STRADDLE_TAIL + b"[with"):
        body = (
            straddle + STRADDLE_TAIL
            if straddle.startswith(b"held]")
            else STRADDLE_TAIL + straddle
        )
        assert straddle in serve.scrub(bytearray(body), bytearray(straddle))
        with pytest.raises(serve.Fatal):
            serve.check_key(straddle)
        with pytest.raises(records.RecordError):
            records.check_key(straddle)


def test_a_reply_with_the_key_lower_case_percent_encoded_and_in_base64_after_bearer_is_scrubbed(
    start, upstream
):
    # The two encodings a reply could carry past the scrub before the fix, end to end through a running broker.
    lower = escaped(CANARY, "lower")
    bearer = base64.b64encode(b"Bearer " + CANARY)
    body = b'{"url": "/x?k=' + lower + b'", "auth": "Basic ' + bearer + b'"}'
    upstream.reply = (
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n"
        b"Connection: close\r\n\r\n%s" % (len(body), body)
    )
    r = start()
    status, _, got = ask(r.port, request())
    start_at, end_at = (8 * 7 + 5) // 6, 8 * (7 + len(CANARY)) // 6
    assert (status, got) == (
        200,
        b'{"url": "/x?k=[withheld]", "auth": "Basic '
        + bearer[:start_at]
        + b"[withheld]"
        + bearer[end_at:]
        + b'"}',
    )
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
    start, upstream, serve, monkeypatch
):
    # Standard input closes only once the broker holds the connection and reads its request, and the last bytes go
    # only once its stdin watcher has seen end of file and set its stop, so the request is parked in the broker's
    # hand when the call ends and is finished after the stop, never before it: no wall clock decides the order.
    parked, watched = threading.Event(), threading.Event()
    real_read, real_watch = serve.Broker.read_request, serve._watch

    def read_request(self, conn):
        parked.set()
        return real_read(self, conn)

    def watch(stdin, stop, wake):
        try:
            real_watch(stdin, stop, wake)
        finally:
            watched.set()

    monkeypatch.setattr(serve.Broker, "read_request", read_request)
    monkeypatch.setattr(serve, "_watch", watch)
    r = start()
    with socket.create_connection(("127.0.0.1", r.port), timeout=15) as s:
        head = request()
        s.sendall(head[:-2])
        assert parked.wait(15), "the broker never took the connection"
        r.close_stdin()
        assert watched.wait(15), "the broker's stdin watcher never saw end of file"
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


def spaced(serve, monkeypatch, clock, until_at=None):
    """The broker's clock and its pause, faked: a pause moves the clock on by what it was asked to wait, or to
    `until_at` when that is set. Returns the waits asked, and a dial that keeps the time of each upstream connection."""
    monkeypatch.setattr(serve, "now", lambda: clock[0])
    waits: list[float] = []

    def pause(wake, seconds):
        waits.append(seconds)
        clock[0] = until_at if until_at is not None else clock[0] + seconds

    monkeypatch.setattr(serve, "pause", pause, raising=False)
    return waits


def test_the_broker_spaces_forwarded_requests(start, upstream, serve, monkeypatch):
    # The fetcher keeps the source's interval between its own questions, and the broker keeps it again between the
    # requests it forwards: no upstream connection opens sooner than --interval seconds after the one before. The
    # first is never held, a wait is read again at most every POLL_SECONDS, and a tool that waited long enough itself
    # is not held at all.
    clock = [UNTIL - 1000.0]
    waits = spaced(serve, monkeypatch, clock)
    times: list[float] = []

    def dial(address, timeout):
        times.append(clock[0])
        return socket.create_connection(("127.0.0.1", upstream.port), timeout)

    r = start(argv(max_requests=3, interval="10"), connect=dial)
    assert ask(r.port, request())[0] == 200
    clock[0] += 3.0
    assert ask(r.port, request())[0] == 200
    clock[0] += 15.0
    assert ask(r.port, request())[0] == 200
    r.close_stdin()
    assert r.join() == 0
    start_at = UNTIL - 1000.0
    assert times == [start_at, start_at + 10.0, start_at + 25.0]
    assert waits == [serve.POLL_SECONDS, 7.0 - serve.POLL_SECONDS]
    assert [line for line in r.out.lines if "request" in line] == [
        {"request": 1},
        {"request": 2},
        {"request": 3},
    ]
    assert upstream.seen() == [expected_upstream()] * 3


def test_a_refused_request_does_not_move_the_brokers_interval(
    start, upstream, serve, monkeypatch
):
    # Only an upstream connection sets the interval's start: a request the broker refuses dials nothing, so neither
    # one before the first forward nor one between two forwards holds the next forward any longer. The second forward
    # still waits out the interval measured from the first dial.
    clock = [UNTIL - 1000.0]
    waits = spaced(serve, monkeypatch, clock)
    times: list[float] = []

    def dial(address, timeout):
        times.append(clock[0])
        return socket.create_connection(("127.0.0.1", upstream.port), timeout)

    r = start(argv(max_requests=2, interval="10"), connect=dial)
    status, headers, _ = ask(r.port, request(OTHER_PATH))
    assert (status, headers.get("x-knight-broker")) == (421, "path")
    assert ask(r.port, request())[0] == 200
    clock[0] += 3.0
    status, headers, _ = ask(r.port, request(OTHER_PATH))
    assert (status, headers.get("x-knight-broker")) == (421, "path")
    assert ask(r.port, request())[0] == 200
    r.close_stdin()
    assert r.join() == 0
    start_at = UNTIL - 1000.0
    assert times == [start_at, start_at + 10.0]
    assert waits == [serve.POLL_SECONDS, 7.0 - serve.POLL_SECONDS]
    assert refused(r, "path") == 2
    assert [line for line in r.out.lines if "request" in line] == [
        {"request": 1},
        {"request": 2},
    ]
    assert upstream.seen() == [expected_upstream()] * 2


def test_a_wait_for_the_interval_that_reaches_the_deadline_sends_nothing(
    start, upstream, serve, monkeypatch
):
    # The deadline passes while the broker waits out the interval: the request is refused call_ended and no second
    # upstream connection opens.
    clock = [UNTIL - 100.0]
    waits = spaced(serve, monkeypatch, clock, until_at=float(UNTIL))
    r = start(argv(interval="30"))
    assert ask(r.port, request())[0] == 200
    status, headers, body = ask(r.port, request())
    assert (status, headers.get("x-knight-broker"), body) == (421, "call_ended", b"")
    assert r.join() == 0
    assert r.dialled == [ADDRESS] and upstream.seen() == [expected_upstream()]
    assert waits == [serve.POLL_SECONDS]
    assert [line for line in r.out.lines if "request" in line] == [{"request": 1}]


def test_the_brokers_pause_ends_once_its_stop_wakes_it(serve):
    import time

    wake, sender = socket.socketpair()
    try:
        sender.send(b"\0")
        began = time.monotonic()
        serve.pause(wake, 60.0)
        assert time.monotonic() - began < 5.0
    finally:
        wake.close()
        sender.close()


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


def test_a_broker_held_past_ten_seconds_before_its_send_still_gets_its_reply(start, upstream, serve, monkeypatch):
    # The stand-in upstream once gave up after 10 s of silence, inside the client's 15 s, so a broker
    # thread a loaded box held that long between its upstream handshake and its send met a closed stand-in and answered
    # 502 (in a whole suite). Held 11 s here, past that old bound: the broker's answer is the stand-in's 200.
    real = serve.Broker.upstream_request

    def held(self, target):
        time.sleep(11.0)
        return real(self, target)

    monkeypatch.setattr(serve.Broker, "upstream_request", held)
    r = start()
    assert ask(r.port, request())[0] == 200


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


@pytest.mark.parametrize("char", list(REFUSED_CHARS), ids=REFUSED_IDS)
def test_a_key_holding_a_character_the_key_rule_refuses_ends_the_broker_key_rule(
    start, upstream, char
):
    r = start(stdin_bytes=frame(CANARY[:8] + bytes([char]) + CANARY[8:]), ready=False)
    r.close_stdin()
    assert r.join() == 1
    assert r.out.lines == [{"error": "key_rule"}]
    assert upstream.seen() == []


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
    # The five characters a JSON encoder writes escaped, the two more an HTML
    # encoder writes escaped and the scrub marker's brackets.
    *(CANARY[:8] + bytes([c]) + CANARY[8:] for c in REFUSED_CHARS),
]


@pytest.mark.parametrize("key", KEY_TABLE, ids=range(len(KEY_TABLE)))
def test_the_brokers_key_rule_is_records_key_rule(serve, key):
    assert (serve.KEY_MIN, serve.KEY_MAX) == (
        records.TOOL_KEY_MIN,
        records.TOOL_KEY_MAX,
    )
    assert serve.KEY_REFUSED == records.TOOL_KEY_REFUSED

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
        _with("--interval", "-1"),
        _with("--interval", "3600.001"),
        _with("--interval", "10.0001"),
        _with("--interval", "1e3"),
        _with("--interval", "nan"),
        _with("--interval", ".5"),
        _with("--interval", ""),
        argv()[:-4] + argv()[-2:],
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
    folder = ROOT / "sandbox/broker"
    assert sorted(p.name for p in folder.iterdir()) == ["Dockerfile", "serve.py"]
    text = (folder / "Dockerfile").read_text()
    lines = [line for line in text.splitlines() if line and not line.startswith("#")]
    osint_from = next(
        line
        for line in (ROOT / "containers/osint" / "Dockerfile").read_text().splitlines()
        if line.startswith("FROM")
    )
    assert lines[0] == osint_from and re.fullmatch(
        r"FROM python:\S+@sha256:[0-9a-f]{64}", lines[0]
    )
    assert 'python -m compileall -q "$std"' in text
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
    assert "/usr/local/bin/pip*" in text and '"$pure/pip"' in text and '"$std/ensurepip"' in text
    assert "sys.exit('pip remains in the image: '" in text
    assert "COPY --chmod=0555 serve.py /opt/knight/serve.py" in lines
    assert lines[-2:] == ["USER 65533:65533", 'ENTRYPOINT ["/opt/knight/serve.py"]']
    # A user no tool image uses, so a later guard rule can tell the broker from the tool.
    for other in [layout.folder(name, ROOT) / "Dockerfile" for name in layout.holding(ROOT)]:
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
    assert tools.build() == [("broker", "t"), ("egress", "t"), ("guard", "t"), ("holder", "t")] and built == [
        "broker",
        "egress",
        "guard",
        "holder",
    ]
    assert "broker" in tools.HARNESS_IMAGES and "broker" in tools.folders()


# --- the harness half, src/knight/broker.py ---------------------------------
#
# Each test below failed before the fix: `knight.broker` did not exist. A fake docker command line on PATH stands in
# for Docker: it records every argument word, its environment and every byte of its standard input, and its `run`
# answers on standard output in the broker's own lines, as its mode file says.

KEY_ID = "0123456789abcdef"
NAME = "knight-0a1b2c3d4e5f"
BROKER_NAME = NAME + "-broker"
IMAGE = "knight/broker:test"
TEST_HOST = "unix:///knight-test/docker.sock"

FAKE_DOCKER = """#!{python}
import json, os, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
args = sys.argv[1:]
while args and args[0] == "--host":
    args = args[2:]
with open(os.path.join(HERE, "calls.jsonl"), "a") as f:
    f.write(json.dumps({{"argv": sys.argv, "env": dict(os.environ)}}) + "\\n")
def setting(name, default=""):
    try:
        with open(os.path.join(HERE, name)) as f:
            return f.read()
    except FileNotFoundError:
        return default
def take(n):
    got = b""
    while len(got) < n:
        chunk = os.read(0, n - len(got))
        if not chunk:
            break
        got += chunk
    with open(os.path.join(HERE, "stdin.bin"), "ab") as f:
        f.write(got)
    return got
def to_end():
    while True:
        chunk = os.read(0, 65536)
        if not chunk:
            return
        with open(os.path.join(HERE, "stdin.bin"), "ab") as f:
            f.write(chunk)
def say(text):
    os.write(1, text.encode() + b"\\n")
if args[0] == "kill":
    sys.exit(int(setting("kill_exit", "0") or 0))
if args[0] == "ps":
    sys.stdout.write(setting("ps"))
    sys.exit(0)
if args[0] != "run":
    sys.exit(125)
os.write(2, b"docker: what the fake writes on standard error\\n")
mode = setting("mode", "ok").strip()
head = take(4)
take(int.from_bytes(head, "big") if len(head) == 4 else 0)
if mode == "error":
    say('{{"error": "key_rule"}}')
    sys.exit(1)
if mode == "error-hang":
    say('{{"error": "key_rule"}}')
    time.sleep(60)
    sys.exit(1)
if mode == "early-garbage":
    say("this is not json")
    to_end()
    sys.exit(0)
if mode == "exit":
    sys.exit(0)
if mode == "silent":
    to_end()
    sys.exit(0)
say('{{"ready": true}}')
if mode == "hang":
    time.sleep(60)
    sys.exit(0)
if mode == "garbage":
    os.write(1, setting("lines").encode("latin-1"))
to_end()
if mode == "ok":
    say('{{"request": 1}}')
    say('{{"refused": "path"}}')
    say('{{"refused": "path"}}')
    say('{{"refused": "call_ended"}}')
    say('{{"done": true}}')
sys.exit(0)
"""


class FakeDocker:
    """The fake docker command line's folder: its mode, what each command was given, and what its run was sent."""

    def __init__(self, folder: Path) -> None:
        self.folder = folder
        folder.mkdir()
        script = folder / "docker"
        script.write_text(FAKE_DOCKER.format(python=sys.executable))
        script.chmod(0o755)

    def set(self, name: str, value: str) -> None:
        (self.folder / name).write_text(value)

    @property
    def calls(self) -> list[dict]:
        log = self.folder / "calls.jsonl"
        if not log.exists():
            return []
        return [json.loads(line) for line in log.read_text().splitlines()]

    def subs(self) -> list[list[str]]:
        return [dockerargv.args(c["argv"]) for c in self.calls]

    @property
    def stdin(self) -> bytes:
        path = self.folder / "stdin.bin"
        return path.read_bytes() if path.exists() else b""


@pytest.fixture
def kb():
    import importlib

    return importlib.import_module("knight.broker")


@pytest.fixture
def fake_docker(tmp_path, monkeypatch):
    fake = FakeDocker(tmp_path / "fakebin")
    monkeypatch.setenv("PATH", f"{fake.folder}{os.pathsep}{os.environ['PATH']}")
    return fake


def daemon():
    from knight import daemons

    return daemons.Daemon("test", TEST_HOST)


def a_spec(kb, **changes):
    fields = dict(
        source="censys",
        key_id=KEY_ID,
        host=HOST,
        address=ADDRESS,
        method="GET",
        paths=(PATH,),
        header="Authorization",
        scheme="Bearer",
        accept=ACCEPT,
        max_requests=4,
        max_reply=1 << 20,
        until=UNTIL,
    )
    fields.update(changes)
    return kb.Spec(**fields)


def launch(kb, spec=None, cred=None, **kw):
    cred = cred or kb.Credential(KEY_ID, bytearray(CANARY))
    args = dict(
        daemon=daemon(),
        name=NAME,
        image=IMAGE,
        guard_name=NAME + "-guard",
        run_id="run-1",
        engagement="agent-0123456789ab",
        lane="osint",
        call_id="c" * 32,
        attempt=1,
        deadline=datetime(2033, 5, 18, 3, 33, 20, tzinfo=UTC),
    )
    args.update(kw)
    return cred, kb.start(spec or a_spec(kb), cred, **args)


def test_the_brokers_argv_and_environment_hold_no_key(kb, fake_docker, capsys):
    cred, handle = launch(kb)
    report = handle.close()
    runs = [c for c in fake_docker.calls if dockerargv.sub(c["argv"]) == "run"]
    assert len(runs) == 1
    # The canary is where it must be, so its absence elsewhere means something.
    assert fake_docker.stdin == frame(CANARY)
    for c in fake_docker.calls:
        for word in c["argv"]:
            for form in forms(CANARY):
                assert form.decode() not in word
        for name, value in c["env"].items():
            for form in forms(CANARY):
                assert form.decode() not in name and form.decode() not in value
    printed = capsys.readouterr()
    assert CANARY.decode() not in printed.out + printed.err
    assert CANARY.decode() not in repr(report) + repr(handle) + repr(cred)
    # The harness's own copy is zeroed once the frame is written.
    assert cred.key == bytearray(len(CANARY))
    assert report == kb.Report(
        requests=1, refused={"path": 2, "call_ended": 1}, complete=True, unstopped=False
    )
    # A broker that ends on its own is never killed, and standard error is dropped.
    assert [s[0] for s in fake_docker.subs()] == ["run"]
    assert "standard error" not in repr(report)


def test_the_frame_is_written_unbuffered_through_a_memoryview_and_zeroed(
    kb, fake_docker, monkeypatch
):
    popened, written = [], []
    real_popen, real_write = kb.subprocess.Popen, kb.os.write

    def popen(*a, **kw):
        popened.append(kw)
        return real_popen(*a, **kw)

    def write(fd, data):
        written.append(data)
        assert isinstance(data, memoryview) and isinstance(data.obj, bytearray)
        return real_write(fd, data)

    monkeypatch.setattr(kb.subprocess, "Popen", popen)
    monkeypatch.setattr(kb.os, "write", write)
    _, handle = launch(kb)
    handle.close()
    assert popened and popened[0]["bufsize"] == 0
    assert (
        popened[0]["stdin"]
        == popened[0]["stdout"]
        == popened[0]["stderr"]
        == kb.subprocess.PIPE
    )
    assert written
    for view in written:
        assert view.obj == bytearray(len(view.obj))
    assert fake_docker.stdin == frame(CANARY)


def test_a_credential_never_shows_its_key_in_repr_str_or_an_error(kb):
    cred = kb.Credential(KEY_ID, bytearray(CANARY))
    shown = [
        repr(cred),
        str(cred),
        f"{cred}",
        f"{cred!r}",
        repr([cred]),
        repr({"c": cred}),
    ]
    assert repr(cred) == str(cred) == f"Credential({KEY_ID}, withheld)"
    for text in shown:
        for form in forms(CANARY):
            assert form.decode() not in text
    err = kb.BrokerError(f"could not start {cred}")
    assert CANARY.decode() not in str(err) + repr(err)
    import copy
    import pickle

    for leak in (lambda: pickle.dumps(cred), lambda: copy.copy(cred)):
        with pytest.raises(TypeError):
            leak()
    assert not hasattr(cred, "__dict__")
    # A key id the store would never make is refused, and so is a key that is not a bytearray it can zero.
    with pytest.raises(kb.BrokerError):
        kb.Credential("not-a-key-id", bytearray(CANARY))
    with pytest.raises(kb.BrokerError):
        kb.Credential(KEY_ID, CANARY)


NAMED_KEY = b"KNIGHTBROKERCANARY_7f3a_9c2e_d41b"


@pytest.mark.parametrize("where", ["argument", "label", "environment", "variable-name"])
def test_start_refuses_when_the_key_shows_in_an_argument(
    kb, fake_docker, monkeypatch, where
):
    key = NAMED_KEY if where == "variable-name" else CANARY
    cred = kb.Credential(KEY_ID, bytearray(key))
    spec, kw = a_spec(kb), {}
    if where == "argument":
        spec = a_spec(kb, paths=(PATH, "/v3/" + CANARY.decode()))
    elif where == "label":
        kw = {"run_id": "run-" + CANARY.decode()}
    elif where == "environment":
        monkeypatch.setenv("KNIGHT_TEST_LEAK", "x" + CANARY.decode() + "x")
    else:
        monkeypatch.setenv("LEAK_" + NAMED_KEY.decode(), "1")
    with pytest.raises(kb.BrokerError) as info:
        launch(kb, spec=spec, cred=cred, **kw)
    assert KEY_ID in str(info.value) and key.decode() not in str(info.value)
    # Nothing ran, so nothing was written anywhere, and the harness's copy is zeroed all the same.
    assert fake_docker.calls == [] and fake_docker.stdin == b""
    assert cred.key == bytearray(len(cred.key))


def test_a_broker_that_never_says_ready_is_killed_and_no_tool_starts(
    kb, fake_docker, monkeypatch
):
    fake_docker.set("mode", "silent")
    monkeypatch.setattr(kb, "READY_SECONDS", 0.5)
    cred = kb.Credential(KEY_ID, bytearray(CANARY))
    with pytest.raises(kb.BrokerError) as info:
        launch(kb, cred=cred)
    assert KEY_ID in str(info.value) and "ready" in str(info.value)
    assert CANARY.decode() not in str(info.value)
    subs = fake_docker.subs()
    # The broker's run, then its kill by name; no other container is started.
    assert [s[0] for s in subs][:2] == ["run", "kill"] and subs[1][1:] == [BROKER_NAME]
    assert [s[0] for s in subs].count("run") == 1
    assert fake_docker.stdin == frame(CANARY) and cred.key == bytearray(len(CANARY))


def test_a_broker_that_ends_before_it_is_ready_is_refused_with_its_code(
    kb, fake_docker
):
    fake_docker.set("mode", "error")
    with pytest.raises(kb.BrokerError) as info:
        launch(kb)
    assert "key_rule" in str(info.value) and KEY_ID in str(info.value)


def test_a_broker_that_ends_saying_nothing_before_it_is_ready_is_refused_as_ended(
    kb, fake_docker
):
    # Its docker command line took the key and exited with no line at all: the broker ended, and its error says so
    # rather than that it ran out the READY_SECONDS wait.
    fake_docker.set("mode", "exit")
    with pytest.raises(kb.BrokerError) as info:
        launch(kb)
    said = str(info.value)
    assert "ended before it was ready" in said and KEY_ID in said, said
    assert "within" not in said and CANARY.decode() not in said
    assert info.value.left is None


# Each way a broker can fail before it says ready: the fake docker command line's mode, and what its error says.
NOT_READY = {
    # Its standard input closed before the harness wrote the key frame (start's OSError branch).
    "stdin-closed": ("silent", "closed its standard input before it took the key"),
    # It said a broker error code and then did not end within CLOSE_SECONDS.
    "error-code": ("error-hang", "ended before it was ready: key_rule"),
    # It said a line a broker never prints before ready.
    "garbled": (
        "early-garbage",
        "said something a broker never prints before it was ready",
    ),
    # Its output reached end of file with no line at all.
    "end-of-file": ("exit", "ended before it was ready"),
    # It said nothing within READY_SECONDS.
    "timeout": ("silent", "did not say it was ready within"),
}


@pytest.mark.parametrize("how", NOT_READY.keys())
@pytest.mark.parametrize("confirmed", [True, False])
def test_a_broker_error_names_why_its_broker_may_still_run(
    kb, fake_docker, monkeypatch, confirmed, how
):
    # A broker that never said ready is killed by name. When the daemon does not confirm that kill, the error carries
    # why on `left`, so the call that raised it can keep its start open for a halt or knight reconcile to find. Four
    # of the five ways once had no test: `left=None` at any of them passed.
    mode, says = NOT_READY[how]
    fake_docker.set("mode", mode)
    fake_docker.set("kill_exit", "0" if confirmed else "1")
    fake_docker.set("ps", "" if confirmed else "0123456789ab\n")
    monkeypatch.setattr(kb, "READY_SECONDS", 0.5)
    monkeypatch.setattr(kb, "CLOSE_SECONDS", 0.5)
    if how == "stdin-closed":

        def closed(stdin, key):
            raise BrokenPipeError(32, "Broken pipe")

        monkeypatch.setattr(kb, "write_frame", closed)
    with pytest.raises(kb.BrokerError) as info:
        launch(kb)
    assert says in str(info.value), str(info.value)
    if how == "end-of-file":
        assert "within" not in str(info.value)
    # None of these ended on its own, so each is killed by name. A garbled line starts the kill on the reader thread
    # while start asks for it too, so that one may be sent twice; every kill names the broker alone.
    kills = [s for s in fake_docker.subs() if s[0] == "kill"]
    assert kills and all(k == ["kill", BROKER_NAME] for k in kills), kills
    if confirmed:
        assert info.value.left is None and "may still run" not in str(info.value)
    else:
        left = info.value.left
        assert left == "docker kill exited with 1, and docker ps still lists it"
        said = str(info.value)
        assert f"{left}, so its container {BROKER_NAME} may still run" in said
    assert CANARY.decode() not in str(info.value) + repr(info.value.left)


@pytest.mark.parametrize("ps, unstopped", [("", False), ("0123456789ab\n", True)])
def test_close_counts_requests_and_refusals_and_kills_a_broker_that_does_not_end(
    kb, fake_docker, ps, unstopped
):
    # One that ends: its counts, read from its lines.
    _, handle = launch(kb)
    assert handle.close() == kb.Report(
        requests=1, refused={"path": 2, "call_ended": 1}, complete=True, unstopped=False
    )
    # One that never says done once its standard input closes: killed by name, and unstopped only when the daemon
    # still lists it after a kill that failed.
    fake_docker.set("mode", "hang")
    fake_docker.set("ps", ps)
    fake_docker.set("kill_exit", "1" if unstopped else "0")
    _, handle = launch(kb)
    report = handle.close(seconds=0.5)
    assert report.complete is False and report.unstopped is unstopped
    assert (report.requests, report.refused) == (0, {})
    kills = [s for s in fake_docker.subs() if s[0] == "kill"]
    assert kills == [["kill", BROKER_NAME]]
    # Closing again gives the same report and runs nothing more.
    assert (
        handle.close() == report
        and [s for s in fake_docker.subs() if s[0] == "kill"] == kills
    )


GARBAGE = {
    "not-json": "this is not json\n",
    "too-long": '{"refused": "path"}' + " " * 300 + "\n",
    "unknown-code": '{"refused": "something-else"}\n',
    "unknown-field": '{"requests": 1}\n',
    "two-fields": '{"request": 1, "refused": "path"}\n',
    "out-of-order": '{"request": 2}\n',
    "bool-count": '{"request": true}\n',
    "ready-again": '{"ready": true}\n',
    "after-done": '{"done": true}\n{"request": 1}\n',
    "too-many-lines": '{"refused": "path"}\n' * 60,
    "not-ascii": '{"refused": "péth"}\n',
}


@pytest.mark.parametrize("lines", GARBAGE.values(), ids=GARBAGE.keys())
def test_a_broker_that_writes_garbage_is_killed_and_its_report_marked(
    kb, fake_docker, lines
):
    fake_docker.set("mode", "garbage")
    fake_docker.set("lines", lines)
    _, handle = launch(kb, spec=a_spec(kb, max_requests=1))
    report = handle.close(seconds=5)
    assert report.garbled is True and report.complete is False
    assert [s for s in fake_docker.subs() if s[0] == "kill"] == [["kill", BROKER_NAME]]
    assert "something-else" not in repr(report) and "json" not in repr(report)


def broker_profile(**changes):
    from knight import profile

    mapping = {
        "host": HOST,
        "method": "GET",
        "paths": ["/v3/global/asset/host/{subject}"],
        "credential": {"header": "Authorization", "scheme": "Bearer"},
        "accept": ACCEPT,
        "max_requests": 1,
        "subject": "address",
    }
    mapping.update(changes)
    return profile.Profile({"id": "censys", "broker": mapping})


def a_call(subject="192.0.2.1"):
    return {
        "engagement": "agent-0123456789ab",
        "run_id": "run-1",
        "lane": "osint",
        "tool": "censys",
        "subject_kind": "ip_range",
        "subject": subject,
        "destination": HOST,
        "destination_address": ADDRESS,
    }


def test_spec_for_fills_only_the_subject_and_refuses_a_path_the_broker_would_refuse(
    kb, serve
):
    until = datetime.fromtimestamp(UNTIL, UTC)
    spec = kb.spec_for(broker_profile(), a_call(), KEY_ID, until, interval=10.0)
    assert spec == kb.Spec(
        source="censys",
        key_id=KEY_ID,
        host=HOST,
        address=ADDRESS,
        method="GET",
        paths=("/v3/global/asset/host/192.0.2.1",),
        header="Authorization",
        scheme="Bearer",
        accept=ACCEPT,
        max_requests=1,
        max_reply=kb.MAX_REPLY,
        until=UNTIL,
        interval=10.0,
    )
    # Two templates, each filled with the subject as written: nothing is percent-encoded.
    two = kb.spec_for(
        broker_profile(paths=["/a/{subject}", "/b/{subject}/c"]),
        a_call("2001:db8::1"),
        KEY_ID,
        until,
        interval=10.0,
    )
    assert two.paths == ("/a/2001:db8::1", "/b/2001:db8::1/c")
    # The broker takes the spec's command line as it stands.
    words = kb.broker_args(spec)
    parsed = serve.arguments(words)
    assert (
        parsed.host,
        parsed.address,
        parsed.path,
        parsed.until,
        parsed.interval,
    ) == (
        HOST,
        ADDRESS,
        list(spec.paths),
        UNTIL,
        10.0,
    )
    # An interval is written in whole milliseconds, rounded up, so the broker never waits less than the source's.
    for interval, word in [
        (0.0, "0.000"),
        (12, "12.000"),
        (0.1, "0.100"),
        (2 / 3, "0.667"),
    ]:
        args = kb.broker_args(a_spec(kb, interval=interval))
        assert args[args.index("--interval") + 1] == word
        assert serve.arguments(args).interval >= interval
    for interval in (
        -1.0,
        float("nan"),
        float("inf"),
        kb.MAX_INTERVAL + 0.001,
        True,
        "10",
    ):
        with pytest.raises(kb.BrokerError):
            a_spec(kb, interval=interval)
    for prof, call in [
        (broker_profile(paths=["/v3/{subject}/{other}"]), a_call()),
        (broker_profile(paths=["/v3/{subject"]), a_call()),
        (broker_profile(paths=["v3/{subject}"]), a_call()),
        (broker_profile(paths=["/v3 x/{subject}"]), a_call()),
        (broker_profile(paths=["/v3/{subject}#top"]), a_call()),
        (broker_profile(paths=["/v3\\{subject}"]), a_call()),
        (broker_profile(paths=["/v3/%00/{subject}"]), a_call()),
        (broker_profile(paths=["/" + "a" * 2040 + "/{subject}"]), a_call()),
        (broker_profile(paths=[]), a_call()),
        (broker_profile(paths=[f"/p{n}/{{subject}}" for n in range(17)]), a_call()),
        (broker_profile(), a_call("192.0.2.1/../../admin")),
        (broker_profile(), a_call("192.0.2.1?page=2")),
        (broker_profile(), a_call("192.0.2.1#x")),
        (broker_profile(), a_call("192.0.2.1%2f")),
        (broker_profile(), a_call("192.0.2.1 x")),
        (broker_profile(), a_call("")),
        (broker_profile(host="API.example.test"), a_call()),
        (broker_profile(method="POST"), a_call()),
        (broker_profile(credential={"header": "Cookie", "scheme": "Bearer"}), a_call()),
        (broker_profile(max_requests=33), a_call()),
        (broker_profile(accept="json"), a_call()),
        (profile_without_broker(), a_call()),
    ]:
        with pytest.raises(kb.BrokerError):
            kb.spec_for(prof, call, KEY_ID, until, interval=10.0)
    with pytest.raises(kb.BrokerError):
        kb.spec_for(
            broker_profile(),
            dict(a_call(), destination_address="127.0.0.1"),
            KEY_ID,
            until,
            interval=10.0,
        )


def profile_without_broker():
    from knight import profile

    return profile.Profile({"id": "crtsh"})


PATH_TABLE = [
    "/a",
    "/",
    "/v3/host/192.0.2.1",
    "/a?b=c",
    "/a#b",
    "/a\\b",
    "/a%00",
    "/a b",
    "a",
    "/a\x01",
    "/a\x7f",
    "/" + "a" * 2047,
    "/" + "a" * 2048,
    "/a%2F",
    "/é",
    "/a?key=b",
    "/a?x=1&KEY=2",
    "/a?k%65y=1",
    "/a?x=1;key=2",
    "/a?keys=1",
    "/a?monkey=1",
    "/a?k+ey=1",
    "/a?%20key=1",
    "/a?key%=1",
]


@pytest.mark.parametrize("path", PATH_TABLE, ids=range(len(PATH_TABLE)))
def test_the_harness_path_rule_is_the_brokers(kb, serve, path):
    def broker_refuses() -> bool:
        try:
            serve._path(path)
        except ValueError:
            return True
        return False

    assert kb.path_refused(path) == broker_refuses()


def test_the_harness_bounds_and_codes_are_the_brokers(kb, serve):
    assert kb.PORT == serve.PORT == 9480
    assert kb.URL == "http://127.0.0.1:9480"
    assert (kb.REFUSAL_CAP, kb.BACKLOG, kb.MAX_REQUESTS, kb.MAX_PATHS) == (
        serve.REFUSAL_CAP,
        serve.BACKLOG,
        serve.MAX_REQUESTS,
        serve.MAX_PATHS,
    )
    assert kb.MAX_REPLY <= serve.MAX_REPLY
    assert kb.MAX_INTERVAL == serve.MAX_INTERVAL == 3600
    text = (ROOT / "sandbox/broker" / "serve.py").read_text()
    refusals = set(re.findall(r'Refused\("([a-z_]+)"\)', text)) | set(
        re.findall(r'self\.refuse\(conn, "([a-z_]+)"\)', text)
    )
    errors = set(re.findall(r'Fatal\("([a-z_]+)"\)', text)) | set(
        re.findall(r'error="([a-z_]+)"', text)
    )
    assert set(kb.REFUSAL_CODES) == refusals and set(kb.ERROR_CODES) == errors
    assert set(kb.UID.split(":")) == {"65533"}
    assert "USER " + kb.UID in (ROOT / "sandbox/broker" / "Dockerfile").read_text()


def test_the_broker_harness_is_a_security_module():
    import tomllib

    spec = importlib.util.spec_from_file_location(
        "check_repo", ROOT / "scripts" / "check_repo.py"
    )
    check_repo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(check_repo)
    assert "src/knight/broker.py" in check_repo.SECURITY_MODULES
    files = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))[
        "tool"
    ]["mypy"]["files"]
    assert "src/knight/broker.py" in files


def test_the_harness_reads_no_environment_variable():
    tree = ast.parse((ROOT / "src" / "knight" / "broker.py").read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            assert node.attr not in ("environ", "getenv", "environb", "putenv"), (
                node.attr
            )


# --- the key as a query parameter -----------------------------
# Shodan takes its key only as the `key` query parameter. With `--query key` in place of `--header` and `--scheme`, the
# broker appends `key=<the key, percent-encoded>` to the listed path itself, on its own side; the tool asks for the
# listed path, query and all, byte for byte, and a path that holds a `key` parameter of its own is never listed.
QPATH = "/shodan/host/192.0.2.1?minify=true"
BARE_PATH = "/shodan/host/192.0.2.2"


def query_argv(paths=(QPATH,), **kw) -> list[str]:
    args = argv(paths=paths, **kw)
    at = args.index("--header")
    return args[:at] + ["--query", "key"] + args[at + 4 :]


def expected_query_upstream(path: str = QPATH, key: bytes = CANARY) -> bytes:
    joined = b"&" if "?" in path else b"?"
    return (
        b"GET "
        + path.encode()
        + joined
        + b"key="
        + percent(key)
        + f" HTTP/1.1\r\nHost: {HOST}\r\nAccept: {ACCEPT}\r\n".encode()
        + b"Accept-Encoding: identity\r\nConnection: close\r\n\r\n"
    )


def test_a_query_key_is_added_by_the_broker_and_never_by_the_tool(
    start, upstream, serve, capsys
):
    r = start(query_argv(paths=(QPATH, BARE_PATH)))
    # The tool asks for each listed path as it is listed, with no key, and gets the reply.
    assert ask(r.port, request(QPATH))[0] == 200
    assert ask(r.port, request(BARE_PATH))[0] == 200
    # A target with a key parameter of its own is no listed path, so the tool can never choose or replace the key.
    for target in (
        QPATH + "&key=" + CANARY.decode(),
        QPATH + "&key=",
        BARE_PATH + "?key=x",
        "/shodan/host/192.0.2.1?key=x&minify=true",
    ):
        status, headers, _ = ask(r.port, request(target))
        assert (status, headers.get("x-knight-broker")) == (421, "path"), target
    r.close_stdin()
    assert r.join() == 0
    # Upstream, the key goes after the listed query with `&`, or after `?` when the path has none, percent-encoded,
    # and no Authorization header is sent.
    sent = upstream.seen()
    assert sent == [expected_query_upstream(QPATH), expected_query_upstream(BARE_PATH)]
    assert all(b"authorization" not in s.lower() and CANARY not in s for s in sent)
    assert r.dialled == [ADDRESS, ADDRESS] and refused(r, "path") == 4
    # Nothing the broker prints holds the key in any form, nor the upstream request line.
    printed = _printed(r, capsys)
    for form in forms(CANARY):
        assert form.decode() not in printed
    assert "key=" not in printed and "minify" not in printed


def test_the_key_is_scrubbed_raw_percent_encoded_and_base64(start, upstream):
    # A reply that echoes the key parameter as the broker sent it, and the key raw, lower-case percent-encoded and in
    # base64 in both alphabets, reaches the tool with every one withheld, the status line and headers included.
    raw, pct, b64 = forms(CANARY)
    lower, url_b64 = escaped(CANARY, "lower"), base64.urlsafe_b64encode(CANARY)
    echoed = expected_query_upstream().split(b" ")[1]
    body = (
        b'{"echo": "'
        + echoed
        + b'", "raw": "key='
        + raw
        + b'", "pct": "key='
        + pct
        + b'", "lower": "key='
        + lower
        + b'", "b64": "key='
        + b64
        + b'", "url": "key='
        + url_b64
        + b'"}'
    )
    upstream.reply = (
        b"HTTP/1.1 401 key="
        + raw
        + b"\r\nContent-Type: application/"
        + pct
        + b"\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(body)
        + body
    )
    r = start(query_argv())
    with socket.create_connection(("127.0.0.1", r.port), timeout=15) as s:
        s.sendall(request(QPATH))
        answer = b""
        while chunk := s.recv(65536):
            answer += chunk
    head, _, got = answer.partition(b"\r\n\r\n")
    for form in (raw, pct, lower, b64, url_b64):
        assert form not in answer
    assert got == (
        b'{"echo": "/shodan/host/192.0.2.1?minify=true&key=[withheld]", "raw": "key=[withheld]", "pct": "key=[withheld]",'
        b' "lower": "key=[withheld]", "b64": "key=[withheld]", "url": "key=[withheld]"}'
    )
    assert (
        head
        == b"HTTP/1.1 401 Unauthorized\r\nContent-Length: %d\r\nConnection: close"
        % len(got)
    )
    r.close_stdin()
    r.join()


@pytest.mark.parametrize(
    "args",
    [
        # The parameter is `key`, Shodan's, and no other.
        [w if w != "key" else "apikey" for w in query_argv()],
        [w if w != "key" else "KEY" for w in query_argv()],
        # One credential form at a time, and one of them always.
        query_argv() + ["--header", "Authorization", "--scheme", "Bearer"],
        query_argv() + ["--header", "Authorization"],
        query_argv() + ["--scheme", "Bearer"],
        argv()[: argv().index("--header")] + argv()[argv().index("--header") + 4 :],
        argv()[: argv().index("--scheme")] + argv()[argv().index("--scheme") + 2 :],
        # No listed path may carry a key parameter, whichever form the credential takes.
        query_argv(paths=("/shodan/host/192.0.2.1?key=x",)),
        query_argv(paths=("/shodan/host/192.0.2.1?minify=true&KEY=x",)),
        argv(paths=("/v3/host?k%65y=x",)),
    ],
    ids=[
        "another-name",
        "upper-case",
        "both-forms",
        "query-and-header",
        "query-and-scheme",
        "no-form",
        "header-alone",
        "a-key-path",
        "an-upper-case-key-path",
        "an-escaped-key-path",
    ],
)
def test_the_query_credential_is_key_alone_and_never_with_a_header(serve, args):
    class Unread:
        def readinto(self, buf):
            raise AssertionError("the key was read")

        read = readinto

    assert (
        serve.arguments(query_argv()).query == "key"
        and serve.arguments(argv()).query is None
    )
    out = Out()
    assert serve.main(args, Unread(), out) == 1
    assert out.lines == [{"error": "arguments"}]


KEY_PATHS = [
    "/a?key=b",
    "/a?x=1&key=b",
    "/a?KEY=b",
    "/a?Key",
    "/a?k%65y=b",
    "/a?K%45Y=b",
    "/a?x=1;key=b",
    "/a?key",
    "/a?%6b%65%79=1",
    # A plus sign reads as a space and a name is stripped before it is compared.
    "/a?+key=b",
    "/a?key+=b",
    "/a?%20key=b",
]
NOT_KEY_PATHS = [
    "/a?monkey=1",
    "/a?keys=1",
    "/a?x=key",
    "/a?x=1&key2=b",
    "/key/a",
    "/a?minify=true",
]


def test_no_listed_path_may_carry_a_key_parameter(kb, serve):
    # The broker adds the key parameter itself, so a listed path that held one could send a key of the profile's own
    # beside it; each copy of the path rule refuses the parameter by name, in any case and percent-encoded.
    for path in KEY_PATHS:
        with pytest.raises(ValueError):
            serve._path(path)
        assert kb.path_refused(path), path
    for path in NOT_KEY_PATHS:
        assert serve._path(path) == path and not kb.path_refused(path), path


def test_spec_for_takes_the_query_form_and_the_broker_takes_its_arguments(kb, serve):
    until = datetime.fromtimestamp(UNTIL, UTC)
    prof = broker_profile(
        credential={"query": "key"},
        paths=["/shodan/host/{subject}?minify=true"],
        accept="application/json",
    )
    spec = kb.spec_for(prof, a_call(), KEY_ID, until, interval=2.0)
    assert (spec.query, spec.header, spec.scheme) == ("key", "", "")
    assert spec.paths == ("/shodan/host/192.0.2.1?minify=true",)
    words = kb.broker_args(spec)
    parsed = serve.arguments(words)
    assert (parsed.query, parsed.header, parsed.scheme, parsed.path) == (
        "key",
        None,
        None,
        list(spec.paths),
    )
    assert "--header" not in words and "--scheme" not in words
    # The header form keeps its arguments and takes no --query.
    words = kb.broker_args(a_spec(kb))
    assert "--query" not in words and serve.arguments(words).query is None
    for credential in (
        {"query": "apikey"},
        {"query": "key", "header": "Authorization", "scheme": "Bearer"},
        {"query": ""},
        {},
    ):
        with pytest.raises(kb.BrokerError):
            kb.spec_for(
                broker_profile(credential=credential),
                a_call(),
                KEY_ID,
                until,
                interval=2.0,
            )
    with pytest.raises(kb.BrokerError):
        kb.spec_for(
            broker_profile(credential={"query": "key"}, paths=["/h/{subject}?key=x"]),
            a_call(),
            KEY_ID,
            until,
            interval=2.0,
        )
    for fields in (
        {"query": "key"},
        {"query": "apikey", "header": "", "scheme": ""},
        {"query": "key", "header": "", "scheme": "Bearer"},
    ):
        with pytest.raises(kb.BrokerError):
            a_spec(kb, **fields)
    assert a_spec(kb, query="key", header="", scheme="").query == "key"


# --- the orderly upstream close ---------------------------------------------------------------------
# The guard lets out only packets of the broker's own sockets, and a socket its process has closed has no owner, so the
# broker ends every upstream socket in order: its TLS first, then its write side, then it reads to the end of the
# stream for a bounded moment, so the acknowledgement of the target's close leaves while the socket is still open, and
# only then closes. A target that does not close within the moment gets the reset form at once (SO_LINGER on, zero
# seconds), sent while the socket is still open. The bytes read while closing are never handed on.

TCP_CLOSE = 7  # tcpi_state of a connection that has ended (include/net/tcp_states.h)
LATE = b"bytes the target sent after its reply"


def _ended(sock: socket.socket, seconds: float) -> tuple[int, int]:
    """Wait up to `seconds` for the target's side to reach TCP_CLOSE; its state then, and its pending socket error (an
    error means a reset ended it)."""
    end = time.monotonic() + seconds
    while (state := sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 1)[0]) != TCP_CLOSE and time.monotonic() < end:
        time.sleep(0.01)
    return state, sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)


def _target_closes_first(seen: dict) -> Callable[[ssl.SSLSocket], None]:
    """The target ends its side right after the reply, with no closing alert, as many servers do, then reads to the
    broker's end of stream."""
    def after(sock: ssl.SSLSocket) -> None:
        sock.shutdown(socket.SHUT_WR)  # drops the TLS layer, so the reads below take the raw bytes
        while sock.recv(65536):
            pass
        seen["end"] = _ended(sock, 15)
    return after


def _target_waits(seen: dict) -> Callable[[ssl.SSLSocket], None]:
    """The broker closes first: the target takes its closing alert and answers with its own, reads to the broker's end
    of stream, then sends LATE and ends its side."""
    def after(sock: ssl.SSLSocket) -> None:
        seen["notify"] = sock.recv(1)
        raw = sock.unwrap()
        seen["eof"] = raw.recv(1)
        raw.sendall(LATE)
        raw.shutdown(socket.SHUT_WR)
        seen["end"] = _ended(raw, 15)
    return after


def _target_holds(seen: dict) -> Callable[[ssl.SSLSocket], None]:
    """The target never closes and reads nothing more: only a reset from the broker ends its side."""
    def after(sock: ssl.SSLSocket) -> None:
        seen["end"] = _ended(sock, 5.0)
    return after


def _target_answers_then_holds(seen: dict) -> Callable[[ssl.SSLSocket], None]:
    """The target takes the closing alert and answers with its own (the TLS form only), then reads nothing more and
    never closes: the read after the alert must keep to the time left, not the socket's earlier timeout."""
    def after(sock: ssl.SSLSocket) -> None:
        seen["notify"] = sock.recv(1)
        sock = sock.unwrap()
        seen["end"] = _ended(sock, 5.0)
    return after


def _target_trickles(seen: dict) -> Callable[[ssl.SSLSocket], None]:
    """The target answers any closing alert, then sends one byte every 0.2 s and never closes: only the one bound ends
    the read, with a reset."""
    def after(sock: ssl.SSLSocket) -> None:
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


@pytest.mark.parametrize("case", ["target_first", "broker_first", "never", "answers_then_holds", "trickles"])
def test_the_broker_closes_its_upstream_socket_in_order(start, upstream, serve, monkeypatch, case):
    seen: dict = {}
    closes: list[bool] = []
    real = serve.close_upstream
    monkeypatch.setattr(serve, "close_upstream", lambda *a: closes.append(real(*a)) or closes[-1])
    upstream.after = {"target_first": _target_closes_first, "broker_first": _target_waits, "never": _target_holds,
                      "answers_then_holds": _target_answers_then_holds, "trickles": _target_trickles}[case](seen)
    r = start()
    began = time.monotonic()
    status, headers, body = ask(r.port, request())
    took = time.monotonic() - began
    upstream.seen()  # the target's thread has run its close to the end
    assert (status, body) == (200, OK_BODY)
    assert LATE.decode() not in r.out.text
    # The close, alert and read together, keeps to one bound, and is the orderly form exactly when the target closed.
    assert took < serve.UPSTREAM_CLOSE_SECONDS + CLOSE_MARGIN, took
    assert closes == [case in ("target_first", "broker_first")], closes
    if case in ("never", "answers_then_holds", "trickles"):
        # The broker's reset ended the target's side: a reset leaves a socket error behind (EPIPE once the broker's end
        # of stream had come, ECONNRESET before it). A bare close leaves the target waiting in CLOSE_WAIT.
        assert seen["end"][0] == TCP_CLOSE and seen["end"][1] in (errno.EPIPE, errno.ECONNRESET), seen
        return
    if case == "broker_first":
        # The broker's closing alert and end of stream came while its socket was open, and it read LATE and the target's
        # end of stream before it closed: the target's close was acknowledged, with no reset. A bare close sent no
        # alert, so the target's unwrap failed, and LATE drew a reset.
        assert (seen.get("notify"), seen.get("eof")) == (b"", b""), seen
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
    raw = _Closing(log, "raw", [b"x" * 65536] * 64)
    cap = 3 * 65536 + 5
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


SITES = ["normal", "refused", "reply_cap", "certificate", "timeout", "error", "halt"]


@pytest.mark.parametrize("site", SITES)
def test_every_end_of_an_upstream_socket_goes_through_the_one_closing_function(start, upstream, serve, monkeypatch,
                                                                                tmp_path, site):
    calls: list[dict] = []
    real = serve.close_upstream

    def record(raw, tls, cap, *bound):
        calls.append({"open": raw.fileno() != -1, "tls": tls is not None, "cap": cap})
        try:
            return real(raw, tls, cap, *bound)
        finally:
            calls[-1]["closed"] = raw.fileno() == -1

    monkeypatch.setattr(serve, "close_upstream", record)
    kw: dict = {}
    args = argv()
    if site == "refused":
        upstream.reply = b"not a reply\r\n\r\n"
    elif site == "reply_cap":
        args = argv(max_reply=8)
    elif site == "certificate":
        other, _ = _certificate(tmp_path, ("other.example.test",))
        kw["context"] = ssl.create_default_context(cafile=str(other))
    elif site == "timeout":
        # The reply stops short and the target holds the connection, so the read times out after UPSTREAM_SECONDS.
        monkeypatch.setattr(serve, "UPSTREAM_SECONDS", 0.5)
        upstream.reply = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nab"
        held = threading.Event()
        upstream.after = lambda sock: held.wait(5)
    elif site == "error":
        upstream.reply = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nab"

        def reset(sock: ssl.SSLSocket) -> None:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))

        upstream.after = reset
    elif site == "halt":
        # The clock passes --until once the upstream socket is open, so the check before the request is sent ends the
        # exchange call_ended.
        passed = threading.Event()
        monkeypatch.setattr(serve, "now", lambda: UNTIL + 5.0 if passed.is_set() else UNTIL - 3600.0)

        def dial(address: str, timeout: float) -> socket.socket:
            sock = socket.create_connection(("127.0.0.1", upstream.port), timeout)
            passed.set()
            return sock

        kw["connect"] = dial
    r = start(args, **kw)
    status, headers, body = ask(r.port, request())
    if site == "timeout":
        held.set()
    code = {"normal": None, "refused": "upstream", "reply_cap": "upstream", "certificate": "upstream",
            "timeout": "upstream", "error": "upstream", "halt": "call_ended"}[site]
    if code is None:
        assert (status, body) == (200, OK_BODY)
    else:
        assert (status, headers.get("x-knight-broker")) == (502 if code == "upstream" else 421, code)
    # The TLS layer is handed over with the socket wherever it was made; a failed handshake leaves none.
    # The close reads at most LINGER_MAX bytes and never more than the reply cap.
    cap = min(serve.LINGER_MAX, 8 if site == "reply_cap" else 1 << 20)
    assert calls == [{"open": True, "tls": site != "certificate", "cap": cap, "closed": True}], calls
