"""The agent fingerprint probe (containers/agent-probe/probe.py) and the argument list its profile gives it.

The script runs here with this interpreter against a loopback listener, as it
runs inside its image, so no test needs Docker. The listener keeps the raw
bytes of every request, so a test sees exactly what went on the wire. Every
run takes its arguments from the profile, scout/agent-probe.fingerprint, so
the path list, the markers and the version keys are the ones a real call
sends. Every test here failed before the change, since containers/agent-probe/ and the
profile did not exist.

Only the six role files under tests/fixtures/agent_probe/ (n8n.jsonl to
mcp-endpoint.jsonl) are hand-built from the role tables of lab/agents/server.py
and the probe's key set, not recorded from a live platform, and the lab test
here holds each one equal to what the probe prints against that role.
hostile.jsonl, malformed.jsonl and oversized.jsonl are hand-built for the
parser's tests and match no lab role (see the README.md there).
"""

from __future__ import annotations

import ast
import asyncio
import hashlib
import importlib.util
import json
import socket
import socketserver
import ssl
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path

import pytest
import yaml

import childenv
from knight import parse, profile

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "containers/agent-probe" / "probe.py"
LAB = ROOT / "lab" / "agents" / "server.py"
ANSWERS = ROOT / "lab" / "answers" / "agents.yaml"
FIXTURES = ROOT / "tests" / "fixtures" / "agent_probe"
AGENT = "knight-agent-probe (authorized security test)"
TARGET = "juice-shop.lab.test"
NOT_FOUND = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"
TOKEN_MARKER = "window.__INSPECTOR_API_TOKEN__ = "


def load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    # No __pycache__ in a build folder: the image hash would leave it out, so a build refuses it.
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = before
    return mod


def probe_module():
    return load(SCRIPT, "agent_probe_tool")


Reply = bytes | Callable[[socket.socket, "Responder"], None]


class Responder:
    """A loopback listener that keeps each request's raw head, and anything sent after it, and answers by path.

    Its handler threads are not daemons and close() joins them, so a test that calls close() before it reads heads,
    after or connections reads what every handler recorded, with no polling."""

    def __init__(self, replies: dict[str, Reply], tls: ssl.SSLContext | None = None) -> None:
        self.heads: list[bytes] = []
        # The server name each TLS handshake carried, None when it carried none.
        self.sni: list[str | None] = []
        if tls is not None:
            tls.sni_callback = lambda sock, server_name, ctx: self.sni.append(server_name)
        self.after: list[bytes] = []
        self.connections = 0
        self.closed = False
        # Set when the probe ends a connection the responder was still holding open.
        self.gone = threading.Event()
        # When set, it answers every connection from its first byte, before any request head is read.
        self.first: Callable[[socket.socket, Responder], None] | None = None
        outer = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                outer.connections += 1
                sock = self.request
                sock.settimeout(30)
                if outer.first is not None:
                    outer.first(sock, outer)
                    return
                stream = sock.makefile("rb")
                head = b""
                try:
                    while (line := stream.readline(65537)) not in (b"", b"\r\n", b"\n"):
                        head += line
                    head += line
                except OSError:
                    return
                outer.heads.append(head)
                path = head.split(b" ")[1].decode("latin-1") if head.count(b" ") >= 2 else ""
                reply = replies.get(path, NOT_FOUND)
                if callable(reply):
                    reply(sock, outer)
                    return
                try:
                    sock.sendall(reply)
                    sock.shutdown(socket.SHUT_WR)
                    # Whatever the probe writes after its head ends here: a body, a second request.
                    outer.after.append(stream.read())
                except OSError:
                    pass

        class Server(socketserver.ThreadingTCPServer):
            daemon_threads = False
            block_on_close = True
            allow_reuse_address = True

            def get_request(self):
                sock, addr = super().get_request()
                return (sock if tls is None else tls.wrap_socket(sock, server_side=True)), addr

        self.server = Server(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        """Stop listening and wait for every handler to end. Each handler's socket times out at 30 seconds, so this
        returns even if the probe left a connection open."""
        if not self.closed:
            self.closed = True
            self.server.shutdown()
            self.server.server_close()


@pytest.fixture
def responder():
    made: list[Responder] = []

    def make(replies: dict[str, Reply], tls: ssl.SSLContext | None = None) -> Responder:
        r = Responder(replies, tls)
        made.append(r)
        return r

    yield make
    for r in made:
        r.close()


def drip(sock: socket.socket, outer: Responder) -> None:
    """A 200 that promises a long body and sends it one byte at a time until the probe goes away."""
    try:
        sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 100000\r\n\r\n")
        for _ in range(100000):
            sock.sendall(b"x")
            time.sleep(0.01)
    except OSError:
        outer.gone.set()


def silent(sock: socket.socket, outer: Responder) -> None:
    """A listener that takes the request and never answers, until the probe closes the connection."""
    try:
        if sock.recv(1) == b"":
            outer.gone.set()
    except OSError:
        outer.gone.set()


def reply(status: str, headers: list[tuple[str, str]], body: bytes, length: bool = True) -> bytes:
    lines = [f"HTTP/1.1 {status}", *(f"{k}: {v}" for k, v in headers)]
    if length:
        lines.append(f"Content-Length: {len(body)}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body


def probe_argv(port: int, scheme: str = "http", target: str = TARGET, rate: str = "10000") -> list[str]:
    """The probe's arguments as a call to the profile builds them, without the tool's name the image runs."""
    prof = profile.load("scout", "agent-probe", catalog_profile="fingerprint")
    argv = prof.argv({"scheme": scheme, "port": port},
                     {"target": target, "limits.requests_per_second_per_target": rate, "resolved_ip": "127.0.0.1"})
    assert argv[0] == "agent-probe"
    return argv[1:]


def lines(out: str) -> list[dict]:
    return [json.loads(x) for x in out.splitlines()]


def by_path(out: str) -> dict[str, dict]:
    got = lines(out)
    assert [x["index"] for x in got] == list(range(len(parse.AGENT_PATHS)))
    return {parse.AGENT_PATHS[x["index"]]: x for x in got}


def run(argv: list[str], home: Path) -> subprocess.CompletedProcess:
    # The probe takes no setting from its environment; the child gets the shimmed one every test child gets.
    return subprocess.run([sys.executable, "-B", str(SCRIPT), *argv], capture_output=True, env=childenv.child_env(home), timeout=120,
                          check=False)


def wanted(path: str) -> bytes:
    return (f"GET {path} HTTP/1.1\r\nHost: {TARGET}:{{port}}\r\nUser-Agent: {AGENT}\r\n"
            "Accept: */*\r\nConnection: close\r\n\r\n").encode()


def test_the_probe_sends_get_only_with_the_fixed_headers_and_nothing_else(responder, capsys):
    p = probe_module()
    t = responder({})
    assert p.main(probe_argv(t.port)) == 0
    t.close()
    # One request per listed path, in the list's order, each on its own connection: the request line, then exactly
    # the fixed headers in their fixed order, and nothing after the blank line.
    assert t.heads == [wanted(path).replace(b"{port}", str(t.port).encode()) for path in parse.AGENT_PATHS]
    assert t.connections == len(parse.AGENT_PATHS) and t.after == [b""] * len(parse.AGENT_PATHS)
    out = by_path(capsys.readouterr().out)
    empty = hashlib.sha256(b"").hexdigest()
    for line in out.values():
        assert list(line) == list(parse.AGENT_KEYS)
        assert (line["status"], line["content_type"], line["challenge"], line["body_sha256"], line["body_length"]) == (404, "other", "none", empty, 0)
        assert line["truncated"] is False and line["markers"] == [] and line["version"] is None


@pytest.mark.parametrize(("target", "scheme", "port", "host"), [
    ("juice-shop.lab.test", "http", 80, "juice-shop.lab.test"),
    ("juice-shop.lab.test", "https", 443, "juice-shop.lab.test"),
    ("juice-shop.lab.test", "http", 443, "juice-shop.lab.test:443"),
    ("juice-shop.lab.test", "https", 80, "juice-shop.lab.test:80"),
    ("Juice-Shop.Lab.Test.", "http", 8080, "juice-shop.lab.test:8080"),
    ("192.0.2.10", "http", 3000, "192.0.2.10:3000"),
    ("2001:DB8:0::1", "http", 80, "[2001:db8::1]"),
    ("2001:db8::1", "https", 8443, "[2001:db8::1]:8443"),
    ("::ffff:192.0.2.10", "http", 80, "192.0.2.10"),
])
def test_the_host_header_is_the_target_as_the_gate_spells_it_with_the_port_when_not_the_schemes(target, scheme, port, host):
    assert probe_module().host_header(target, scheme, port) == host


def self_signed(folder: Path) -> ssl.SSLContext:
    """A server TLS context with a certificate no authority signed, made for this test in its own temporary folder."""
    import datetime as dt

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "lab.test")])
    now = dt.datetime.now(dt.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=1)).sign(key, hashes.SHA256()))
    cert_path, key_path = folder / "cert.pem", folder / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_path, key_path)
    return context


@pytest.mark.parametrize("target", [TARGET, "127.0.0.1"])
def test_over_https_the_probe_sends_the_same_heads_and_the_target_name_as_sni(responder, capsys, tmp_path, target):
    p = probe_module()
    page = b"<title>n8n.io - Workflow Automation</title>"
    t = responder({"/": reply("200 OK", [("Content-Type", "text/html")], page)}, tls=self_signed(tmp_path))
    assert p.main(probe_argv(t.port, scheme="https", target=target)) == 0
    t.close()
    # The same request heads as over http, and the server name in each handshake is the target's name, or none for
    # an address.
    host = f"{target}:{t.port}"
    assert t.heads == [wanted(path).replace(f"{TARGET}:{{port}}".encode(), host.encode()) for path in parse.AGENT_PATHS]
    assert t.sni == [target if target == TARGET else None] * len(parse.AGENT_PATHS)
    # The certificate is one no authority signed, and the probe reads every reply anyway.
    out = by_path(capsys.readouterr().out)
    assert [out[path]["status"] for path in parse.AGENT_PATHS] == [200] + [404] * (len(parse.AGENT_PATHS) - 1)
    n8n = parse.AGENT_PATH_MARKERS[0].index(parse.AgentMarker("substring", "<title>n8n.io - Workflow Automation</title>"))
    assert (out["/"]["content_type"], out["/"]["body_length"], out["/"]["markers"]) == ("html", len(page), [n8n])


def test_the_probe_sends_no_authorization_and_no_x_mcp_remote_auth_header_to_any_path(responder, capsys):
    p = probe_module()
    # Every path asks for credentials and sets a cookie; the probe answers none of it.
    ask = reply("401 Unauthorized", [("WWW-Authenticate", 'Bearer realm="lab"'), ("Set-Cookie", "s=canary")], b"")
    t = responder({path: ask for path in parse.AGENT_PATHS})
    assert p.main(probe_argv(t.port)) == 0
    t.close()
    assert len(t.heads) == len(parse.AGENT_PATHS)
    for head in t.heads:
        names = [line.split(b":", 1)[0].lower() for line in head.split(b"\r\n")[1:] if line]
        assert names == [b"host", b"user-agent", b"accept", b"connection"]
        assert b"authorization" not in head.lower() and b"x-mcp-remote-auth" not in head.lower() and b"cookie" not in head.lower()
        assert b"canary" not in head
    out = by_path(capsys.readouterr().out)
    assert {(x["status"], x["challenge"]) for x in out.values()} == {(401, "bearer")}


def test_the_probe_follows_no_redirect_and_sends_to_no_other_origin(responder, capsys, monkeypatch):
    p = probe_module()
    dialled: list[tuple[str, int]] = []
    real = socket.create_connection

    def watched(address, *args, **kwargs):
        dialled.append(address)
        return real(address, *args, **kwargs)

    monkeypatch.setattr(p.socket, "create_connection", watched)
    moved = reply("302 Found", [("Location", "http://198.51.100.7/elsewhere")], b"")
    here = reply("301 Moved Permanently", [("Location", "/elsewhere")], b"")
    t = responder({"/": moved, "/healthz": here, "/elsewhere": reply("200 OK", [], b"followed")})
    assert p.main(probe_argv(t.port)) == 0
    t.close()
    # Each listed path once, to the one address and port the arguments name, and never the place a reply points to.
    assert [h.split(b" ")[1].decode() for h in t.heads] == list(parse.AGENT_PATHS)
    assert dialled == [("127.0.0.1", t.port)] * len(parse.AGENT_PATHS)
    out = by_path(capsys.readouterr().out)
    assert (out["/"]["status"], out["/healthz"]["status"]) == (302, 301)


@pytest.mark.parametrize("path", ["//evil", "http://x/", "/a\\b", "/a b", "/a#b", "/café", "", "/a\tb", "*", "/" + "a" * 1024])
def test_the_probe_refuses_a_path_not_in_origin_form_before_any_connection(responder, path, tmp_path):
    t = responder({})
    argv = probe_argv(t.port)
    argv[argv.index("--path") + 1] = path
    proc = run(argv, tmp_path)
    t.close()
    assert proc.returncode == 2 and proc.stdout == b"" and b"usage: probe.py" in proc.stderr
    assert t.connections == 0


def _swap(argv: list[str], flag: str, value: str) -> list[str]:
    argv[argv.index(flag) + 1] = value
    return argv


@pytest.mark.parametrize("change", [
    lambda a: _swap(a, "--address", "juice-shop.lab.test"),  # a name: the probe dials only an address
    lambda a: _swap(a, "--address", "127.000.0.1"),
    lambda a: _swap(a, "--address", "2001:db8:0:0:0:0:0:1"),  # an address, not written as the gate writes it
    lambda a: _swap(a, "--scheme", "ftp"),
    lambda a: _swap(a, "--port", "0"),
    lambda a: _swap(a, "--port", "65536"),
    lambda a: _swap(a, "--rate", "0"),
    lambda a: _swap(a, "--target", "evil.test/x"),
    lambda a: [*a, "--method", "POST"],  # no method flag: the probe sends GET and nothing else
    lambda a: [*a, "--header", "Authorization: Bearer x"],  # no header flag either
    lambda a: [*a, "--path", "/"],  # a path twice
    lambda a: [*a, "--path", "/x", "--version-key", "a.b.c"],  # a version key three keys deep
    lambda a: [*a, "--path", "/x", "--version-key", "a", "--version-key", "b"],  # two version keys for one path
    lambda a: [*a, *(x for n in range(30) for x in ("--path", f"/n{n}"))],  # more paths than the cap
    lambda a: a[:a.index("--path")] + ["--substring", "x"] + a[a.index("--path"):],  # a marker before any path
    lambda a: a[:a.index("--path")],  # no path at all
    lambda a: _swap(a, "--substring", ""),  # an empty marker
    # An IPv6 zone is free text, so the harness refuses one in a target and so does the probe, before it could reach
    # the Host header. These failed before the fix: a zone passed every check, carriage return and line feed
    # included.
    lambda a: _swap(a, "--target", "fe80::1%eth0"),
    lambda a: _swap(a, "--target", "fe80::1%x\r\nAuthorization: Bearer y\r\nX"),
    lambda a: _swap(a, "--target", "FE80::1%Eth0."),  # spelled as the gate would, it still carries the zone
    lambda a: _swap(a, "--target", "::ffff:7f00:1%x"),  # a mapped address would drop the zone; it is refused first
    lambda a: _swap(a, "--target", "b\u00fccher.test"),  # not ASCII
    lambda a: _swap(a, "--address", "fe80::1%knightzone"),
    lambda a: _swap(a, "--address", "fe80::1%x\r\nAuthorization: Bearer y\r\nX"),
])
def test_arguments_out_of_form_are_refused_before_any_connection(responder, change, tmp_path):
    t = responder({})
    proc = run(change(probe_argv(t.port)), tmp_path)
    t.close()
    assert proc.returncode == 2 and proc.stdout == b"" and b"usage: probe.py" in proc.stderr
    assert t.connections == 0


@pytest.mark.parametrize(("address", "said"), [
    ("juice-shop.lab.test", b"--address must be an IP address"),
    ("127.000.0.1", b"--address must be an IP address"),
    ("2001:db8:0:0:0:0:0:1", b"--address must be written as 2001:db8::1"),
    ("2001:DB8::1", b"--address must be written as 2001:db8::1"),
    ("::FFFF:7f00:1", b"--address must be written as "),
])
def test_an_address_that_is_not_one_or_not_written_as_the_gate_writes_it_is_refused_by_its_own_check(responder, tmp_path, address, said):
    t = responder({})
    proc = run(_swap(probe_argv(t.port), "--address", address), tmp_path)
    t.close()
    assert proc.returncode == 2 and proc.stdout == b"" and said in proc.stderr
    assert t.connections == 0


@pytest.mark.parametrize("flag", ["--target", "--address"])
def test_an_ipv6_zone_is_refused_as_free_text_in_the_harness_words(responder, tmp_path, flag):
    """The refusal says what naming.canonical_target says of a zone, in fixed words, and never quotes the zone."""
    t = responder({})
    proc = run(_swap(probe_argv(t.port), flag, "fe80::1%x\r\nX-Zone: y"), tmp_path)
    t.close()
    assert proc.returncode == 2 and proc.stdout == b"" and t.connections == 0
    assert f"{flag} carries an IPv6 zone, which is free text; refused".encode() in proc.stderr
    assert b"X-Zone" not in proc.stderr


@pytest.mark.parametrize(("path", "host"), [
    ("/", "a\r\nAuthorization: Bearer y"),
    ("/", "a b"),
    ("/", "b\u00fccher.test"),
    ("/x\r\nX: y", "a"),
    ("/ x", "a"),
    ("/\x7f", "a"),
])
def test_the_request_refuses_a_path_or_host_with_a_byte_outside_the_printable_range(path, host):
    """A backstop under arguments(): no byte outside 0x21 to 0x7e reaches the request line or the Host header.

    This failed before the fix: request() wrote any text it was handed."""
    p = probe_module()
    with pytest.raises(p.Failed):
        p.request(path, host)
    assert p.request("/a", "[fe80::1]:8080").startswith(b"GET /a HTTP/1.1\r\nHost: [fe80::1]:8080\r\n")


def test_a_slow_responder_ends_at_the_deadline_and_keeps_what_arrived(responder, capsys, monkeypatch):
    p = probe_module()
    monkeypatch.setattr(p, "DEADLINE_SECONDS", 0.5)
    t = responder({"/": drip})
    q = responder({"/": silent})
    assert p.main(probe_argv(t.port)) == 0
    # The responder saw the probe end the connection it was dripping into: the deadline ended it, not the reply.
    t.close()
    assert t.gone.wait(120)
    out = by_path(capsys.readouterr().out)
    cut = out["/"]
    # No whole reply arrived, so the line says a failed send, with the hash and length of what did arrive.
    assert (cut["status"], cut["content_type"], cut["challenge"], cut["truncated"]) == (0, "other", "none", False)
    assert 1 <= cut["body_length"] < 100000 and cut["body_sha256"] == hashlib.sha256(b"x" * cut["body_length"]).hexdigest()
    assert cut["markers"] == [] and cut["version"] is None
    # The rest of the list still went out after it.
    assert [h.split(b" ")[1].decode() for h in t.heads] == list(parse.AGENT_PATHS)
    assert all(out[path]["status"] == 404 for path in parse.AGENT_PATHS[1:])
    # A listener that never answers is ended the same way, with nothing kept.
    assert p.main(probe_argv(q.port)) == 0
    q.close()
    assert q.gone.wait(120)
    first = by_path(capsys.readouterr().out)["/"]
    assert (first["status"], first["body_length"], first["body_sha256"]) == (0, 0, hashlib.sha256(b"").hexdigest())


def test_the_total_deadline_stops_the_list_and_still_prints_a_line_for_every_path(responder, capsys, monkeypatch):
    p = probe_module()
    monkeypatch.setattr(p, "TOTAL_SECONDS", 0.5)
    t = responder({"/": silent})
    # Every path's send failed (the first held past the total deadline, the rest unsent), so the probe reached nothing
    # and exits EXIT_NO_REPLY (row 24 item 2).
    assert p.main(probe_argv(t.port)) == p.EXIT_NO_REPLY
    # The first path holds the probe past the total deadline, so nothing more is sent, and every path still has its
    # line: a failed send for each one never sent.
    t.close()
    assert t.gone.wait(120) and t.connections == 1
    out = by_path(capsys.readouterr().out)
    assert all((x["status"], x["body_length"], x["markers"], x["version"]) == (0, 0, [], None) for x in out.values())


def test_a_tls_handshake_that_drips_ends_at_the_request_deadline(responder, capsys, monkeypatch):
    p = probe_module()
    # The socket timeout is set far past the drip, so only the request deadline can end the handshake.
    monkeypatch.setattr(p, "SOCKET_SECONDS", 60)
    monkeypatch.setattr(p, "DEADLINE_SECONDS", 0.5)
    monkeypatch.setattr(p, "TOTAL_SECONDS", 3)
    ended = threading.Event()

    def handshake_drip(sock: socket.socket, outer: Responder) -> None:
        # The client's hello is answered with a record header promising 16384 bytes, then four hundred of them one at
        # a time, faster than any socket timeout, and the connection closed.
        try:
            sock.sendall(b"\x16\x03\x03\x40\x00")
            for _ in range(400):
                sock.sendall(b"\x00")
                time.sleep(0.05)
        except OSError:
            outer.gone.set()
        finally:
            ended.set()

    t = responder({})
    t.first = handshake_drip
    # Every path's handshake drips, so no path got a whole reply and the probe exits EXIT_NO_REPLY (row 24 item 2).
    assert p.main(probe_argv(t.port, scheme="https")) == p.EXIT_NO_REPLY
    # The watchdog reaches the TLS socket during the handshake, so the probe dropped the connection while the drip
    # was still sending; had it waited, the drip would have ended on its own and the probe seen it close.
    assert ended.wait(120) and t.gone.is_set()
    out = by_path(capsys.readouterr().out)
    assert (out["/"]["status"], out["/"]["content_type"], out["/"]["body_length"]) == (0, "other", 0)


def test_the_probe_exits_nonzero_when_every_send_failed(capsys):
    """Row 24 item 2: when no path got a whole reply, the probe reached nothing, so it exits EXIT_NO_REPLY and the run
    loop files the call as a tool exit (the failure cap then governs retries), instead of finishing clean (exit 0) and
    reading as a fingerprinted origin whose hypothesis was refuted. Here nothing listens on the port, so every send is
    refused; a run that did reach at least one path still exits 0 (the tests above). Before, main returned 0 always."""
    p = probe_module()
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        closed = s.getsockname()[1]
    # The port is free again with no listener, so every connection is refused and every send fails.
    assert p.main(probe_argv(closed)) == p.EXIT_NO_REPLY
    out = lines(capsys.readouterr().out)
    assert [x["status"] for x in out] == [0] * len(parse.AGENT_PATHS)


def test_no_service_is_exactly_the_gateway_statuses():
    """The closed gateway set the exit decision reads, pinned whole so neither a wider nor a narrower set can drift from
    the four statuses the known-gaps.md row names (429, 502, 503, 504); the parametrized tests below cover a narrower set,
    this covers a wider one too."""
    assert probe_module().NO_SERVICE == frozenset({429, 502, 503, 504})


@pytest.mark.parametrize("status", [429, 502, 503, 504])
def test_a_probe_that_reached_only_gateway_replies_exits_no_reply(responder, capsys, status):
    """Way 1: a gateway status (NO_SERVICE: 429, 502, 503, 504) came from a proxy in front of a starting
    origin, not the service, so it does not count as a reply. A probe whose paths all got one reached the target only
    through a gateway, so it exits EXIT_NO_REPLY and the run loop files the call as a tool exit (the failure cap then
    governs retries), rather than finishing clean and reading as a fingerprinted origin with no platform. The per-path
    lines are still printed with the gateway status; on a failed call the harness seals the whole stdout as the call's
    raw evidence and parses nothing from it, so no record and no platforms field are built."""
    p = probe_module()
    gateway = reply(f"{status} Gateway", [("Content-Type", "text/html")], b"from the gateway")
    t = responder({path: gateway for path in parse.AGENT_PATHS})
    assert p.main(probe_argv(t.port)) == p.EXIT_NO_REPLY
    t.close()
    raw = capsys.readouterr().out
    out = by_path(raw)
    assert all(out[path]["status"] == status for path in parse.AGENT_PATHS)
    assert [r["platform"] for r in parse.agent_platform_v1(raw.encode())] == []


def test_gateway_replies_mixed_with_failed_sends_exit_no_reply(responder, capsys):
    """A mix of gateway statuses and sends that got no whole reply at all is still no path the service could have sent,
    so the probe exits EXIT_NO_REPLY. The even paths answer 502 and the odd paths send bytes that are not an HTTP reply
    at all, which read as status 0."""
    p = probe_module()
    gateway = reply("502 Bad Gateway", [("Content-Type", "text/html")], b"bad gateway")
    replies = {path: (gateway if i % 2 == 0 else b"not an http reply\r\n") for i, path in enumerate(parse.AGENT_PATHS)}
    t = responder(replies)
    assert p.main(probe_argv(t.port)) == p.EXIT_NO_REPLY
    t.close()
    out = by_path(capsys.readouterr().out)
    # The even paths gave the gateway 502 and the odd paths gave bytes that are not an HTTP reply, read as status 0;
    # neither counts, so the probe exits EXIT_NO_REPLY.
    assert all(out[path]["status"] == (502 if i % 2 == 0 else 0) for i, path in enumerate(parse.AGENT_PATHS))


def test_an_ordinary_reply_among_gateway_replies_exits_0_with_no_platform(responder, capsys):
    """A single ordinary reply the service could have sent (here a 404) among gateway replies is a reply, so the probe
    exits 0. None is 2xx with a deciding marker, so agent_platform_v1 names no platform: the empty platforms field
    residual (2) of the known-gaps.md row describes, where one path answered while the deciding paths did not."""
    p = probe_module()
    gateway = reply("503 Service Unavailable", [], b"down")
    replies = {path: gateway for path in parse.AGENT_PATHS}
    replies[parse.AGENT_PATHS[0]] = reply("404 Not Found", [], b"nope")
    t = responder(replies)
    assert p.main(probe_argv(t.port)) == 0
    t.close()
    raw = capsys.readouterr().out
    out = by_path(raw)
    assert out[parse.AGENT_PATHS[0]]["status"] == 404 and all(out[path]["status"] == 503 for path in parse.AGENT_PATHS[1:])
    assert [r["platform"] for r in parse.agent_platform_v1(raw.encode())] == []


def test_a_wrong_protocol_400_among_gateway_replies_exits_0_with_no_platform(responder, capsys):
    """Residual (1): a genuine 400, the kind a port that speaks TLS gives a plain http send, is a reply the probe cannot
    tell from a service that answers 400, so it counts and the probe exits 0 although no service was reached on the
    deciding paths. agent_platform_v1 names no platform (no 2xx deciding path), so the call is still filed done with an
    empty platforms field: the honest residual Way 1 leaves, which the known-gaps.md row names."""
    p = probe_module()
    gateway = reply("502 Bad Gateway", [], b"bad gateway")
    replies = {path: gateway for path in parse.AGENT_PATHS}
    replies[parse.AGENT_PATHS[0]] = reply("400 Bad Request", [], b"bad request")
    t = responder(replies)
    assert p.main(probe_argv(t.port)) == 0
    t.close()
    raw = capsys.readouterr().out
    out = by_path(raw)
    assert out[parse.AGENT_PATHS[0]]["status"] == 400
    assert all(out[path]["status"] == 502 for path in parse.AGENT_PATHS[1:])
    assert [r["platform"] for r in parse.agent_platform_v1(raw.encode())] == []


def test_a_fingerprint_among_gateway_replies_exits_0_and_names_the_platform(responder, capsys):
    """A deciding 2xx reply with its marker among gateway replies both counts (exit 0) and names its platform: here `/`
    answers 200 'Ollama is running', the ollama platform's deciding path, while every other path answers 502. A gateway
    in front of some paths never hides a platform a deciding path did answer."""
    p = probe_module()
    gateway = reply("502 Bad Gateway", [], b"bad gateway")
    replies = {path: gateway for path in parse.AGENT_PATHS}
    replies["/"] = reply("200 OK", [("Content-Type", "text/plain")], b"Ollama is running")
    t = responder(replies)
    assert p.main(probe_argv(t.port)) == 0
    t.close()
    raw = capsys.readouterr().out
    out = by_path(raw)
    assert out["/"]["status"] == 200 and all(out[path]["status"] == 502 for path in parse.AGENT_PATHS if path != "/")
    assert [r["platform"] for r in parse.agent_platform_v1(raw.encode())] == ["ollama"]


@pytest.mark.parametrize("status", [428, 500, 501, 505])
def test_a_status_just_outside_the_no_service_set_counts_as_a_reply(responder, capsys, status):
    """A status next to NO_SERVICE but not in it (428, 500, 501, 505) is counted as a reply: the exit decision counts
    any status that is not 0 and not one of the four, whoever sent it, so a probe that got only them exits 0, not
    EXIT_NO_REPLY. None is 2xx with a marker, so no platform is named, but the origin is read as reached, which is why
    the set stays narrow."""
    p = probe_module()
    answer = reply(f"{status} Status", [], b"body")
    t = responder({path: answer for path in parse.AGENT_PATHS})
    assert p.main(probe_argv(t.port)) == 0
    t.close()
    raw = capsys.readouterr().out
    out = by_path(raw)
    assert all(out[path]["status"] == status for path in parse.AGENT_PATHS)
    assert [r["platform"] for r in parse.agent_platform_v1(raw.encode())] == []


def test_after_a_slow_path_the_next_sends_still_keep_the_rate_apart(responder, capsys, monkeypatch):
    p = probe_module()
    monkeypatch.setattr(p, "DEADLINE_SECONDS", 0.5)
    t = responder({"/": silent})
    deadlines: list[float] = []
    fetch = p.fetch

    def stamped(*args):
        # The probe's own clock read: each send's deadline is its start plus DEADLINE_SECONDS while the total
        # deadline is far off, so no second clock read, and no scheduling delay before it, enters the measure.
        deadlines.append(args[3])
        return fetch(*args)

    monkeypatch.setattr(p, "fetch", stamped)
    # Ten requests a second: the first path holds the probe to its deadline, five gaps long, and the sends after it
    # are each spaced a gap from the one before, never sent back to back to catch up.
    assert p.main(probe_argv(t.port, rate="10")) == 0
    t.close()
    assert t.gone.wait(120) and len(deadlines) == len(parse.AGENT_PATHS)
    # Only float rounding is allowed below the gap.
    assert all(b - a >= 0.1 - 1e-9 for a, b in zip(deadlines, deadlines[1:], strict=False)), deadlines
    assert by_path(capsys.readouterr().out)["/"]["status"] == 0


def test_each_send_starts_a_whole_gap_after_the_one_before_on_the_probes_own_clock(monkeypatch, capsys):
    p = probe_module()
    clock = [1000.0]
    starts: list[float] = []

    class Clock:
        @staticmethod
        def monotonic() -> float:
            return clock[0]

        @staticmethod
        def sleep(seconds: float) -> None:
            assert seconds > 0
            clock[0] += seconds

    def fetch(a, index, group, deadline, context):
        starts.append(clock[0])
        # The first path takes three seconds; every other answers at once.
        clock[0] += 3.0 if index == 0 else 0.0
        return p.failed(index, p.Body())

    monkeypatch.setattr(p, "time", Clock)
    monkeypatch.setattr(p, "fetch", fetch)
    # Every send here is a failed one, so main exits EXIT_NO_REPLY; this test is about the gaps between the starts.
    assert p.main(probe_argv(1, rate="2")) == p.EXIT_NO_REPLY
    # Two requests a second: the second send waits for the slow first one, and each after it starts half a second
    # after the one before, so no two are closer than the rate allows.
    assert starts == [1000.0, 1003.0] + [1003.0 + n / 2 for n in range(1, len(parse.AGENT_PATHS) - 1)]
    assert len(capsys.readouterr().out.splitlines()) == len(parse.AGENT_PATHS)


def test_a_reply_past_the_body_cap_is_cut_and_flagged(responder, capsys, monkeypatch):
    p = probe_module()
    # The probe never keeps more than the parser takes as a length, and both hold the plan's 64 KiB cap.
    assert p.MAX_BODY == parse.AGENT_BODY_MAX == 64 * 1024
    monkeypatch.setattr(p, "MAX_BODY", 10)
    chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + b"a\r\n" + b"z" * 10 + b"\r\n" + b"a\r\n" + b"z" * 10 + b"\r\n0\r\n\r\n"
    t = responder({
        "/": reply("200 OK", [("Content-Type", "text/plain")], b"y" * 30),
        "/healthz": chunked,
        "/rest/settings": reply("200 OK", [], b"w" * 30, length=False),
        "/api/v1/ping": reply("200 OK", [], b"v" * 10),
    })
    assert p.main(probe_argv(t.port)) == 0
    out = by_path(capsys.readouterr().out)
    for path, byte in (("/", b"y"), ("/healthz", b"z"), ("/rest/settings", b"w")):
        line = out[path]
        assert (line["status"], line["body_length"], line["truncated"]) == (200, 10, True), path
        assert line["body_sha256"] == hashlib.sha256(byte * 10).hexdigest()
    # A reply exactly at the cap is whole.
    assert (out["/api/v1/ping"]["body_length"], out["/api/v1/ping"]["truncated"]) == (10, False)


def test_a_reply_one_byte_past_64_kib_is_cut_at_64_kib(responder, capsys):
    p = probe_module()
    cap = 64 * 1024
    t = responder({"/": reply("200 OK", [], b"y" * (cap + 1)), "/healthz": reply("200 OK", [], b"z" * cap)})
    assert p.main(probe_argv(t.port)) == 0
    out = by_path(capsys.readouterr().out)
    assert (out["/"]["body_length"], out["/"]["truncated"]) == (cap, True)
    assert out["/"]["body_sha256"] == hashlib.sha256(b"y" * cap).hexdigest()
    assert (out["/healthz"]["body_length"], out["/healthz"]["truncated"]) == (cap, False)


def test_a_header_block_past_its_count_or_byte_cap_is_a_failed_send(responder, capsys, monkeypatch):
    p = probe_module()
    monkeypatch.setattr(p, "MAX_HEADERS", 4)
    monkeypatch.setattr(p, "MAX_HEADER_BYTES", 300)
    t = responder({
        "/": reply("200 OK", [(f"X-{n}", "1") for n in range(3)], b"ok"),  # four headers with Content-Length
        "/healthz": reply("200 OK", [(f"X-{n}", "1") for n in range(4)], b"ok"),  # five
        "/rest/settings": reply("200 OK", [("X-Long", "a" * 300)], b"ok"),  # one header past the bytes
    })
    assert p.main(probe_argv(t.port)) == 0
    out = by_path(capsys.readouterr().out)
    assert out["/"]["status"] == 200 and out["/"]["body_length"] == 2
    for path in ("/healthz", "/rest/settings"):
        assert (out[path]["status"], out[path]["content_type"], out[path]["challenge"], out[path]["body_length"]) == (0, "other", "none", 0)


def test_an_interim_1xx_reply_is_skipped_and_the_final_reply_read_within_the_same_header_budget(responder, capsys, monkeypatch):
    p = probe_module()
    monkeypatch.setattr(p, "MAX_HEADERS", 4)
    monkeypatch.setattr(p, "MAX_HEADER_BYTES", 300)
    page = b"<title>n8n.io - Workflow Automation</title>"
    early = b"HTTP/1.1 103 Early Hints\r\nLink: </x.css>; rel=preload\r\n\r\n"
    t = responder({
        # 103 then 100, then the final reply: the interim heads are dropped and the 200 is reported with its markers.
        "/": early + b"HTTP/1.1 100 Continue\r\n\r\n" + reply("200 OK", [("Content-Type", "text/html")], page),
        # A close after the interim reply and before a final one is a failed send, never the 103.
        "/healthz": early,
        # Interim heads and the final head share one header count: three Link lines and two final headers are five.
        "/rest/settings": early * 3 + reply("200 OK", [("X-A", "1")], b"ok"),
        # 101 is a final reply, with no body.
        "/api/v1/ping": b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\n\r\n",
    })
    assert p.main(probe_argv(t.port)) == 0
    out = by_path(capsys.readouterr().out)
    n8n = parse.AGENT_PATH_MARKERS[0].index(parse.AgentMarker("substring", "<title>n8n.io - Workflow Automation</title>"))
    assert (out["/"]["status"], out["/"]["content_type"], out["/"]["markers"], out["/"]["body_length"]) == (200, "html", [n8n], len(page))
    for path in ("/healthz", "/rest/settings"):
        assert (out[path]["status"], out[path]["content_type"], out[path]["body_length"]) == (0, "other", 0), path
    assert (out["/api/v1/ping"]["status"], out["/api/v1/ping"]["body_length"]) == (101, 0)


def head_of(total: int) -> bytes:
    """A 200 whose head, from its status line to the blank line, is exactly `total` bytes, made of short header
    lines, each far under 300 bytes, then a two byte body."""
    start = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
    lines: list[bytes] = []
    size = len(start) + 2
    while total - size > 40:
        lines.append(b"X-%02d: %s\r\n" % (len(lines), b"a" * 20))
        size += len(lines[-1])
    lines.append(b"X-zz: " + b"b" * (total - size - 8) + b"\r\n")
    head = start + b"".join(lines) + b"\r\n"
    assert len(head) == total and all(len(x) < 60 for x in lines)
    return head + b"ok"


def test_the_header_byte_cap_is_one_budget_for_every_line_of_the_head(responder, capsys, monkeypatch):
    """MAX_HEADER_BYTES caps the status line and the header block together, never one line alone.

     It passes on the code as it stands; it fails against a probe that caps each header line
    on its own, which the per-line case in test_a_header_block_past_its_count_or_byte_cap_is_a_failed_send passes."""
    p = probe_module()
    monkeypatch.setattr(p, "MAX_HEADERS", 1000)
    monkeypatch.setattr(p, "MAX_HEADER_BYTES", 300)
    t = responder({"/": head_of(300), "/healthz": head_of(301), "/rest/settings": head_of(600)})
    assert p.main(probe_argv(t.port)) == 0
    out = by_path(capsys.readouterr().out)
    # A head of exactly the cap reads; one byte past it, or many short lines past it, is a failed send.
    assert (out["/"]["status"], out["/"]["body_length"]) == (200, 2)
    for path in ("/healthz", "/rest/settings"):
        assert (out[path]["status"], out[path]["content_type"], out[path]["body_length"]) == (0, "other", 0), path


def test_bare_interim_heads_spend_the_one_header_byte_budget(responder, capsys, monkeypatch):
    """Interim 1xx heads with no header lines never raise the header count, so only the byte budget ends a run of them.

     It passes on the code as it stands; it fails against a probe that starts each head with
    a fresh byte budget, which would read the final reply after any number of interim heads."""
    p = probe_module()
    monkeypatch.setattr(p, "MAX_HEADERS", 1000)
    monkeypatch.setattr(p, "MAX_HEADER_BYTES", 300)
    early = b"HTTP/1.1 103 Early Hints\r\n\r\n"
    final = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
    assert len(early) == 28 and len(final) - 2 == 38
    t = responder({
        "/": early * 9 + final,  # 252 and 38 bytes of heads: 290, under the cap, so the final reply reads
        "/healthz": early * 10 + final,  # 280 and 38: 318, past it
        "/rest/settings": early * 40 + final,  # 1120 bytes of interim heads alone
    })
    assert p.main(probe_argv(t.port)) == 0
    out = by_path(capsys.readouterr().out)
    assert (out["/"]["status"], out["/"]["body_length"]) == (200, 2)
    for path in ("/healthz", "/rest/settings"):
        assert (out[path]["status"], out[path]["content_type"], out[path]["body_length"]) == (0, "other", 0), path


def test_a_reply_that_is_not_http_is_a_failed_send(responder, capsys):
    p = probe_module()
    t = responder({
        "/": b"SSH-2.0-OpenSSH_9.6\r\n",
        "/healthz": b"HTTP/1.1 999 Odd\r\nContent-Length: 0\r\n\r\n",
        "/rest/settings": b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\nshort",  # closed before its length
        "/api/v1/ping": b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nok",
    })
    assert p.main(probe_argv(t.port)) == 0
    out = by_path(capsys.readouterr().out)
    for path in ("/", "/healthz", "/rest/settings", "/api/v1/ping"):
        assert (out[path]["status"], out[path]["content_type"], out[path]["challenge"]) == (0, "other", "none"), path
    assert (out["/rest/settings"]["body_length"], out["/rest/settings"]["body_sha256"]) == (5, hashlib.sha256(b"short").hexdigest())


def test_the_probe_reads_markers_and_a_version_inside_the_container(responder, capsys):
    p = probe_module()
    page = b"<!doctype html><title>n8n.io - Workflow Automation</title><p>Ollama is running</p>"
    t = responder({
        "/": reply("200 OK", [("Content-Type", "text/html; charset=utf-8")], page),
        "/healthz": reply("200 OK", [("Content-Type", "application/json")], b'{"status": "ok"}'),
        "/rest/settings": reply("200 OK", [("Content-Type", "application/json")], b'{"data": {"versionCli": "1.64.0"}}'),
        "/api/v1/version": reply("200 OK", [("Content-Type", "application/vnd.api+json")], b'{"package": "Langflow", "version": "1.1.1"}'),
        "/api/v1/settings": reply("200 OK", [("Content-Type", "application/json")], b'{"PLATFORM_TYPE": null}'),
        "/health_check": reply("200 OK", [("Content-Type", "application/json")], b'{"status": "ok", "chat": "ok"}'),
        # Not digits and dots, so no version.
        "/api/version": reply("200 OK", [("Content-Type", "application/json")], b'{"version": "0.5.1-rc1"}'),
        "/sandbox": reply("200 OK", [("Content-Type", "text/plain")], b"<title>MCP-UI Proxy</title>"),
        "/.well-known/oauth-protected-resource": reply("200 OK", [], b'[{"authorization_servers": []}]'),
    })
    assert p.main(probe_argv(t.port)) == 0
    out = by_path(capsys.readouterr().out)

    def at(path: str, *found) -> list[int]:
        return sorted(parse.AGENT_PATH_MARKERS[parse.AGENT_PATHS.index(path)].index(m) for m in found)

    sub = key = parse.AgentMarker
    assert out["/"]["markers"] == at("/", sub("substring", "<title>n8n.io - Workflow Automation</title>"), sub("substring", "Ollama is running"))
    assert out["/healthz"]["markers"] == at("/healthz", key("key", "status", "ok"))
    assert out["/rest/settings"]["version"] == "1.64.0" and out["/rest/settings"]["markers"] == []
    assert out["/api/v1/version"]["markers"] == at("/api/v1/version", key("key", "package", "Langflow")) and out["/api/v1/version"]["version"] == "1.1.1"
    # A key that is there marks, whatever its value.
    assert out["/api/v1/settings"]["markers"] == at("/api/v1/settings", key("key", "PLATFORM_TYPE"))
    # Every key of the row must be there for the row to match, which the parser judges; the probe reports each it found.
    assert out["/health_check"]["markers"] == at("/health_check", key("key", "status"), key("key", "chat"))
    assert out["/api/version"]["version"] is None
    assert out["/sandbox"]["markers"] == at("/sandbox", sub("substring", "<title>MCP-UI Proxy</title>"))
    # A JSON array holds no top-level key.
    assert out["/.well-known/oauth-protected-resource"]["markers"] == []
    assert [out[x]["content_type"] for x in ("/", "/healthz", "/api/v1/version", "/sandbox", "/.well-known/oauth-protected-resource")] == ["html", "json", "json", "text", "other"]


@pytest.mark.parametrize(("value", "kept"), [
    ('"1.64.0"', "1.64.0"), ('"1"', "1"), ('"' + "1." * 15 + '12"', "1." * 15 + "12"), ('"' + "1." * 16 + '1"', None),
    ('"v1.2"', None), ('"1.2 "', None), ('"1..2"', None), ('"١.2"', None), ("1.2", None), ("null", None), ('["1.2"]', None),
])
def test_a_version_is_digits_and_dots_of_at_most_32_characters_or_none(responder, capsys, value, kept):
    p = probe_module()
    t = responder({"/api/version": reply("200 OK", [], b'{"version": ' + value.encode() + b"}")})
    assert p.main(probe_argv(t.port)) == 0
    assert by_path(capsys.readouterr().out)["/api/version"]["version"] == kept


@pytest.mark.parametrize(("header", "word"), [
    ('Basic realm="x"', "basic"), ("bearer", "bearer"), ('Bearer resource_metadata="https://x.example.com/"', "bearer"),
    ("Digest realm=x", "other"), ("", "other"), (None, "none"),
])
def test_the_challenge_is_a_closed_word_and_never_its_text(responder, capsys, header, word):
    p = probe_module()
    headers = [] if header is None else [("WWW-Authenticate", header)]
    t = responder({"/": reply("401 Unauthorized", headers, b"")})
    assert p.main(probe_argv(t.port)) == 0
    assert by_path(capsys.readouterr().out)["/"]["challenge"] == word


def _body_windows(body: bytes, size: int = 8) -> set[bytes]:
    return {body[i:i + size] for i in range(len(body) - size + 1)}


def test_the_probe_prints_no_token_and_no_byte_of_any_body_or_header(responder, tmp_path):
    # A page that carries the Inspector's token after its marker. The probe reports only that the marker
    # is there, and its whole output, stdout and stderr, holds no token, no header value and no run of the body.
    token = "QZJXKVWPQZJXKVWPQZJXKVWP"
    page = (f"<!doctype html><html><head><title>MCP Inspector</title><script>{TOKEN_MARKER}\"{token}\";</script>"
            "</head><body>QWERTYUIOPASDFGHJKL zxcvbnm</body></html>").encode()
    json_body = b'{"state": "up", "note": "MNBVCXZLKJHGFDSA"}'
    headers = [("Content-Type", "text/html"), ("Set-Cookie", "s=COOKIEVALUEQQQ"), ("X-Leak", "HEADERVALUEQQQ"),
               ("WWW-Authenticate", 'Bearer realm="REALMVALUEQQQ"')]
    t = responder({"/": reply("200 OK", headers, page), "/healthz": reply("200 OK", [("Content-Type", "application/json")], json_body)})
    proc = run(probe_argv(t.port), tmp_path)
    assert proc.returncode == 0 and proc.stderr == b""
    for secret in (token, "COOKIEVALUEQQQ", "HEADERVALUEQQQ", "REALMVALUEQQQ", "MCP Inspector", "__INSPECTOR_API_TOKEN__", "MNBVCXZLKJHGFDSA",
                   "127.0.0.1", TARGET, "http://", "/healthz"):
        assert secret.encode() not in proc.stdout
    assert not any(w in proc.stdout for w in _body_windows(page) | _body_windows(json_body))
    out = by_path(proc.stdout.decode())
    # Each line is the closed set of keys, holding only numbers, closed words, a hash, a flag and marker indices.
    for line in out.values():
        assert list(line) == list(parse.AGENT_KEYS)
        assert line["content_type"] in parse.AGENT_CONTENT_TYPES and line["challenge"] in parse.AGENT_CHALLENGES
    markers = parse.AGENT_PATH_MARKERS[0]
    assert out["/"]["markers"] == sorted([markers.index(parse.AgentMarker("substring", "<title>MCP Inspector</title>")),
                                          markers.index(parse.AgentMarker("substring", TOKEN_MARKER))])
    assert out["/"]["body_sha256"] == hashlib.sha256(page).hexdigest() and out["/"]["body_length"] == len(page)
    # What the parser makes of it keeps whether the token marker was there, never the token.
    (record,) = parse.agent_platform_v1(proc.stdout)
    assert record["platform"] == "mcp-inspector" and record["token_marker"] is True
    assert token not in json.dumps(record)


class LabRole:
    """One role of the agents lab profile (lab/agents/server.py), served on loopback by its own handler."""

    def __init__(self, role: str) -> None:
        server = load(LAB, "knight_lab_agents_for_probe")
        self.loop = asyncio.new_event_loop()
        ready = threading.Event()

        def serve() -> None:
            asyncio.set_event_loop(self.loop)
            self.server = self.loop.run_until_complete(asyncio.start_server(server.handler(role), "127.0.0.1", 0, limit=server.HEAD_CAP))
            self.port = self.server.sockets[0].getsockname()[1]
            ready.set()
            self.loop.run_forever()

        self.thread = threading.Thread(target=serve, daemon=True)
        self.thread.start()
        assert ready.wait(10)

    def close(self) -> None:
        self.loop.call_soon_threadsafe(self.server.close)
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(10)


@pytest.mark.parametrize("role", ["n8n", "flowise", "langflow", "ollama", "mcp-inspector", "mcp-endpoint"])
def test_the_probe_against_each_lab_role_names_that_platform_and_no_other(role, tmp_path):
    lab = LabRole(role)
    try:
        proc = run(probe_argv(lab.port), tmp_path)
    finally:
        lab.close()
    assert proc.returncode == 0 and proc.stderr == b""
    # The recorded-style fixture for the role is hand-built from the lab's tables and the probe's key set, so it holds
    # only while it is what the probe prints against that role; the probe prints compact JSON, so lines compare parsed.
    fixture = (FIXTURES / f"{role}.jsonl").read_text(encoding="utf-8")
    assert lines(proc.stdout.decode()) == lines(fixture)
    records = parse.agent_platform_v1(proc.stdout)
    assert [r["platform"] for r in records] == [role]
    # The answer key says which role is identified and asks for credentials; the probe's record must agree with it.
    (row,) = [r for r in yaml.safe_load(ANSWERS.read_text(encoding="utf-8"))["agents"]["platforms"] if r["id"] == role]
    assert records[0]["auth_required"] == ("yes" if row["expect"] == "identified_not_exposed" else "no")


def test_the_probe_is_standard_library_only_and_reads_no_file_and_no_environment():
    source = SCRIPT.read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    imported |= {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
    assert imported <= set(sys.stdlib_module_names) | {"__future__"}
    assert not imported & {"os", "subprocess", "shutil", "pathlib", "urllib", "http", "requests"}
    called = {n.func.id for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
    assert not called & {"open", "exec", "eval", "input", "compile", "__import__"}
    assert "environ" not in source and "getenv" not in source
    assert source.startswith("#!/usr/local/bin/python\n")


def test_the_probe_image_has_the_replay_images_shape():
    mine = (ROOT / "containers/agent-probe" / "Dockerfile").read_text(encoding="utf-8")
    theirs = (ROOT / "containers/replay" / "Dockerfile").read_text(encoding="utf-8")
    code = [x for x in mine.splitlines() if x and not x.startswith("#")]
    model = [x for x in theirs.splitlines() if x and not x.startswith("#")]
    # The same base by digest, the same hardening, one script copied in read only, no root, an exec-form entrypoint.
    # Every line but the last three is replay's, so its build step stays the probe's whatever lines it grows.
    assert code[:-3] == model[:-3] and len(model) > 3
    assert code[-3:] == ["COPY --chmod=0555 probe.py /opt/knight/probe.py", "USER 65534:65534", 'ENTRYPOINT ["/opt/knight/probe.py"]']
    assert not any(word in mine for word in ("curl", "wget", "apt-get", "apk", "ADD "))
    assert sorted(p.name for p in (ROOT / "containers/agent-probe").iterdir()) == ["Dockerfile", "probe.py"]
