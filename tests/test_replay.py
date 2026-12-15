"""The replay tool (replay/replay.py) and its profile, web/replay.request.

The script runs here with this interpreter against a loopback server, as it
runs inside its image, so no test needs Docker. The server records the raw
bytes of every request, so a test sees exactly what went on the wire.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import importlib.util
import ipaddress
import json
import socketserver
import ssl
import subprocess
import sys
import threading
import time
import types
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest
import yaml
from opabin import needs_opa

import sealed
import test_egress_proxy as egress_proxy
from test_egress_proxy import serve, start  # noqa: F401 - fixtures
from knight import approval, audit, findings, parse, profile, records, scope
from knight.verify import web
from knight import run as loop  # run() below starts the tool as a process
import test_run as run_lab
from test_run import FakeDocker, docker, home, net_scope, only_docker, verified, zap_findings  # noqa: F401 - fixtures

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "replay" / "replay.py"
AGENT = "knight-replay (authorized security test)"


def replay_module():
    spec = importlib.util.spec_from_file_location("replay_tool", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    # No __pycache__ in the build folder: the image hash would leave it out, so a build refuses it.
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = before
    return mod


class Target:
    """A loopback HTTP server that keeps every request's raw bytes and answers by path."""

    def __init__(self, replies: dict[str, bytes], drip: set[str] = frozenset(), silent: set[str] = frozenset()) -> None:
        self.requests: list[bytes] = []
        self.connections = 0
        outer = self

        class Handler(socketserver.StreamRequestHandler):
            def handle(self) -> None:
                outer.connections += 1
                raw = b""
                while (line := self.rfile.readline(65537)) not in (b"", b"\r\n", b"\n"):
                    raw += line
                raw += line
                # A request with a body: the bytes its Content-Length names are part of what went on the wire.
                length = next((int(x.split(b":", 1)[1]) for x in raw.split(b"\r\n") if x.lower().startswith(b"content-length:")), 0)
                raw += self.rfile.read(length) if length else b""
                outer.requests.append(raw)
                path = raw.split(b" ")[1].decode() if raw.count(b" ") >= 2 else ""
                try:
                    if path in silent:
                        time.sleep(5)
                        return
                    if path in drip:
                        self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n")
                        for _ in range(100):
                            self.wfile.write(b"x")
                            self.wfile.flush()
                            time.sleep(0.05)
                        return
                    self.wfile.write(replies.get(path, b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"))
                except OSError:
                    pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def target():
    made: list[Target] = []

    def make(replies: dict[str, bytes], **kw) -> Target:
        t = Target(replies, **kw)
        made.append(t)
        return t

    yield make
    for t in made:
        t.close()


def args(port: int, path: str = "/", method: str = "GET", host: str | None = None, sends: int = 3, target: str = "juice-shop.lab.test",
         ordinal: int | str | None = None) -> list[str]:
    argv = ["--address", "127.0.0.1", "--host-header", host or f"juice-shop.lab.test:{port}", "--target", target, "--scheme", "http",
            "--port", str(port), "--method", method, "--path", path, "--sends", str(sends), "--gap", "0"]
    # The send profile alone passes --state, and with it only a state-changing method (replay.py STATE_FLAG).
    if method in ("POST", "PUT", "PATCH", "DELETE"):
        argv.append("--state")
    return argv if ordinal is None else [*argv, "--ordinal", str(ordinal)]


def run(argv: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-I", "-B", str(SCRIPT), *argv], capture_output=True, timeout=60, check=False)


OK = b"HTTP/1.1 200 OK\r\nX-Content-Type-Options: nosniff\r\nServer: lab\r\nContent-Length: 5\r\n\r\nhello"


@pytest.mark.parametrize("method", ["GET", "HEAD"])
def test_the_replay_tool_sends_exactly_the_request_it_was_given(target, method):
    t = target({"/a?b=1": OK})
    proc = run(args(t.port, "/a?b=1", method))
    assert proc.returncode == 0, proc.stderr
    want = (f"{method} /a?b=1 HTTP/1.1\r\nHost: juice-shop.lab.test:{t.port}\r\nUser-Agent: {AGENT}\r\n"
            "Accept: */*\r\nConnection: close\r\n\r\n").encode()
    assert t.requests == [want] * 3 and t.connections == 3
    # The harness hashes the same bytes before the run, so a send that wrote anything else is named (run.replayed_otherwise).
    assert findings.request_bytes(method, "/a?b=1", f"juice-shop.lab.test:{t.port}") == (want, hashlib.sha256(want).hexdigest())
    lines = [json.loads(x) for x in proc.stdout.decode().splitlines()]
    assert [x["send"] for x in lines] == [1, 2, 3]
    for x in lines:
        assert x["request_sha256"] == hashlib.sha256(want).hexdigest()
        assert x["status"] == 200 and "error" not in x
        assert x["headers"][:2] == [["X-Content-Type-Options", "nosniff"], ["Server", "lab"]]
        assert base64.b64decode(x["body_b64"]) == (b"hello" if method == "GET" else b"") and x["body_truncated"] is False
        assert x["started"].endswith("Z")


def test_no_redirect_no_cookie(target):
    moved = b"HTTP/1.1 302 Found\r\nLocation: http://198.51.100.7/elsewhere\r\nSet-Cookie: s=canary\r\nContent-Length: 0\r\n\r\n"
    t = target({"/r": moved, "/elsewhere": OK})
    proc = run(args(t.port, "/r"))
    assert proc.returncode == 0, proc.stderr
    # Three requests, all to the path it was given: the redirect is reported, never followed.
    assert len(t.requests) == 3 and all(r.startswith(b"GET /r HTTP/1.1\r\n") for r in t.requests)
    # No cookie goes back, and no body: each request ends at its blank line.
    assert all(b"cookie" not in r.lower() and r.endswith(b"\r\n\r\n") and b"content-length" not in r.lower() for r in t.requests)
    lines = [json.loads(x) for x in proc.stdout.decode().splitlines()]
    assert [x["status"] for x in lines] == [302] * 3
    assert ["Location", "http://198.51.100.7/elsewhere"] in lines[0]["headers"]


@pytest.mark.parametrize("path", ["//evil", "http://x/", "/a\\b", "/a b", "/a#b", "/café", "", "/a\tb"])
def test_a_path_that_could_name_another_host_is_refused(target, path):
    t = target({"/": OK})
    proc = run(args(t.port, path))
    assert proc.returncode == 2 and proc.stdout == b"" and b"usage: replay.py" in proc.stderr
    assert t.connections == 0


@pytest.mark.parametrize("change", [
    {"--method": "OPTIONS"}, {"--method": "get"}, {"--scheme": "ftp"}, {"--address": "juice-shop.lab.test"},
    {"--host-header": "Juice-Shop"}, {"--host-header": "evil.test/x"}, {"--host-header": "a.test:1:2"},
    {"--host-header": "a.test:81"}, {"--sends": "4"}, {"--sends": "0"}, {"--gap": "-1"}, {"--port": "0"},
])
def test_arguments_out_of_form_are_refused_before_any_connection(target, change):
    t = target({"/": OK})
    argv = args(t.port)
    for flag, value in change.items():
        argv[argv.index(flag) + 1] = value
    proc = run(argv)
    assert proc.returncode == 2 and proc.stdout == b"" and b"usage: replay.py" in proc.stderr
    assert t.connections == 0


@pytest.mark.parametrize(("host", "sends"), [
    ("juice-shop.lab.test:{port}", True),  # the target's own name
    ("127.0.0.1:{port}", True),  # the approved address
    ("evil.test:{port}", False),  # another name on the right port
    ("127.0.0.2:{port}", False),  # another address on the right port
    ("[2001:db8::1]:{port}", False),  # another address, an IPv6 one
    ("juice-shop.lab.tes:{port}", False),  # a name the target only starts with
    ("juice-shop.lab.testing:{port}", False),  # a name that only starts like the target
    ("juice-shop.lab.test.evil.test:{port}", False),  # the target followed by another label
])
def test_a_host_header_that_is_not_the_approved_target_is_refused(target, host, sends):
    t = target({"/": OK})
    proc = run(args(t.port, host=host.format(port=t.port), sends=1))
    if sends:
        assert proc.returncode == 0, proc.stderr
        assert t.connections == 1 and len(proc.stdout.splitlines()) == 1
    else:
        # A form error like every other: exit 2, nothing on stdout, and no connection.
        assert proc.returncode == 2 and proc.stdout == b"" and b"usage: replay.py" in proc.stderr
        assert b"the approved target" in proc.stderr
        assert t.connections == 0


@pytest.mark.parametrize("given", ["Juice-Shop.Lab.Test.", "juice-shop.lab.test", "2001:DB8:0::1", "::ffff:127.0.0.9", "127.0.0.9"])
def test_the_target_flag_is_required_and_matches_after_lower_casing(target, given):
    t = target({"/": OK})
    argv = args(t.port, sends=1)
    del argv[argv.index("--target"):argv.index("--target") + 2]
    proc = run(argv)
    assert proc.returncode == 2 and proc.stdout == b"" and b"--target" in proc.stderr and t.connections == 0
    # The slot holds the call's target as written, and the harness builds the header from the gate's spelling of it
    # (findings.request), so the tool takes every header the harness builds for that target.
    header = findings.host_header(records.canonical_target(given), "http", t.port)
    proc = run(args(t.port, host=header, target=given, sends=1))
    assert proc.returncode == 0, proc.stderr
    assert t.requests == [findings.request_bytes("GET", "/", header)[0]]


@pytest.mark.parametrize("ordinal", [1, 2, 3])
def test_a_later_replay_waits_the_gap_before_its_one_send(target, monkeypatch, capsys, ordinal):
    r = replay_module()
    t = target({"/": OK})
    slept: list[tuple[float, int]] = []
    # The module's own clock: each sleep notes how many requests had arrived when it began.
    monkeypatch.setattr(r, "time", types.SimpleNamespace(monotonic=time.monotonic, sleep=lambda s: slept.append((s, len(t.requests)))))
    argv = args(t.port, sends=1, ordinal=ordinal)
    argv[argv.index("--gap") + 1] = "1"
    assert r.main(argv) == 0
    assert slept == ([] if ordinal == 1 else [(1.0, 0)])
    assert len(t.requests) == 1
    (line,) = [json.loads(x) for x in capsys.readouterr().out.splitlines()]
    # Nothing new is printed: the line is send 1 of this call, whatever its ordinal.
    assert line["send"] == 1 and set(line) == {"send", "request_sha256", "status", "headers", "body_b64", "body_truncated", "started"}
    for bad in ("0", "4", "two"):
        proc = run(args(t.port, sends=1, ordinal=bad))
        assert proc.returncode == 2 and proc.stdout == b"" and b"--ordinal" in proc.stderr
    assert len(t.requests) == 1


@pytest.mark.parametrize("how", ["drip", "silent"])
def test_a_slow_reply_is_cut_at_its_deadline(target, monkeypatch, capsys, how):
    r = replay_module()
    monkeypatch.setattr(r, "DEADLINE_SECONDS", 0.5)
    t = target({}, drip={"/slow"} if how == "drip" else set(), silent={"/slow"} if how == "silent" else set())
    started = time.monotonic()
    assert r.main(args(t.port, "/slow", sends=1)) == 0
    assert time.monotonic() - started < 3
    (line,) = [json.loads(x) for x in capsys.readouterr().out.splitlines()]
    assert "0.5 second deadline" in line["error"]
    assert line["status"] == (200 if how == "drip" else None)
    if how == "drip":
        assert 1 <= len(base64.b64decode(line["body_b64"])) < 100000


def test_a_reply_over_the_body_cap_is_cut_and_marked(target, monkeypatch, capsys):
    r = replay_module()
    monkeypatch.setattr(r, "MAX_BODY", 10)
    t = target({"/big": b"HTTP/1.1 200 OK\r\nContent-Length: 30\r\n\r\n" + b"y" * 30})
    assert r.main(args(t.port, "/big", sends=1)) == 0
    (line,) = [json.loads(x) for x in capsys.readouterr().out.splitlines()]
    assert base64.b64decode(line["body_b64"]) == b"y" * 10 and line["body_truncated"] is True and "error" not in line


class TlsTarget:
    """A loopback TLS server with a self-signed certificate made here; it keeps each request's raw bytes and the SNI it was sent."""

    def __init__(self, folder: Path, reply: bytes) -> None:
        import datetime as dt

        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID

        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "juice-shop.lab.test")])
        now = dt.datetime.now(dt.UTC)
        names = x509.SubjectAlternativeName([x509.DNSName("juice-shop.lab.test"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))])
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=1))
                .add_extension(names, critical=False).sign(key, hashes.SHA256()))
        self.cafile = folder / "cert.pem"
        cert_path, key_path = folder / "cert.pem", folder / "key.pem"
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        self.requests: list[bytes] = []
        self.sni: list[str | None] = []
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert_path, key_path)
        context.sni_callback = lambda sock, server_name, ctx: self.sni.append(server_name)
        outer = self

        class Handler(socketserver.StreamRequestHandler):
            def handle(self) -> None:
                raw = b""
                while (line := self.rfile.readline(65537)) not in (b"", b"\r\n", b"\n"):
                    raw += line
                outer.requests.append(raw + line)
                self.wfile.write(reply)

        class Server(socketserver.ThreadingTCPServer):
            daemon_threads = True

            def get_request(self):
                sock, addr = super().get_request()
                return context.wrap_socket(sock, server_side=True), addr

        self.server = Server(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.mark.parametrize("named", [True, False])
def test_https_sends_the_host_name_as_sni_and_verifies_the_certificate_against_the_trust(tmp_path, capsys, named):
    # https takes --trust and checks the certificate and the name against it. Before, the
    # tool read a reply under any certificate at all.
    r = replay_module()
    t = TlsTarget(tmp_path, b"HTTP/1.1 200 OK\r\nServer: lab\r\nContent-Length: 2\r\n\r\nok")
    other = tmp_path / "other"
    other.mkdir()
    o = TlsTarget(other, b"")
    o.close()
    try:
        host = f"juice-shop.lab.test:{t.port}" if named else f"127.0.0.1:{t.port}"
        argv = args(t.port, "/ftp", host=host, sends=1)
        argv[argv.index("--scheme") + 1] = "https"
        assert r.main([*argv, "--trust", str(t.cafile)]) == 0
        # Another certificate in the bundle: the handshake fails and nothing is written.
        assert r.main([*argv, "--trust", str(o.cafile)]) == 0
    finally:
        t.close()
    line, refused = [json.loads(x) for x in capsys.readouterr().out.splitlines()]
    assert "error" not in line and line["status"] == 200 and base64.b64decode(line["body_b64"]) == b"ok"
    want, sha256 = findings.request_bytes("GET", "/ftp", host)
    assert t.requests == [want] and line["request_sha256"] == sha256
    assert refused["status"] is None and refused["request_sha256"] is None and "CERTIFICATE_VERIFY_FAILED" in refused["error"]
    # SNI is the Host header's name without its port, and an address in the Host header sends none.
    assert t.sni == (["juice-shop.lab.test"] if named else [None]) * 2


def test_https_with_no_trust_is_refused_before_any_connection():
    argv = args(443, "/", sends=1, host="juice-shop.lab.test")
    argv[argv.index("--scheme") + 1] = "https"
    proc = run(argv)
    assert proc.returncode == 2 and b"--trust" in proc.stderr and proc.stdout == b""


PROXIED = "juice-shop.lab.test"


def proxied_args(scheme: str, proxy_port: int, trust: Path) -> list[str]:
    """One send of GET /ftp to the call's target through the proxy on `proxy_port`, as the profile asks for it."""
    port = 443 if scheme == "https" else 80
    return ["--address", egress_proxy.ADDRESS, "--host-header", PROXIED, "--target", PROXIED, "--scheme", scheme,
            "--port", str(port), "--method", "GET", "--path", "/ftp", "--sends", "1", "--gap", "0",
            "--proxy", f"http://127.0.0.1:{proxy_port}", "--trust", str(trust)]


@pytest.mark.usefixtures("threads_end_with_their_test")
@pytest.mark.parametrize("scheme", ["https", "http"])
def test_replay_through_the_proxy_verifies_the_bundle_and_refuses_cert_none(start, tmp_path, scheme):
    # The tool dials Knight's egress proxy (egress/serve.py, run here as its own tests run it)
    # and nothing else, opens https with `CONNECT` and verifies the proxy's leaf against the call's trust file, and sends
    # plain http in absolute form. The hash it prints is of the request the proxy forwards, which is the one the
    # harness built. Failed before: replay.py took no --proxy or --trust and turned the certificate check off.
    from datetime import UTC, datetime, timedelta

    from knight import egress

    port = 443 if scheme == "https" else 80
    proxy = start(egress_proxy.argv(host=PROXIED, port=port), tls=scheme == "https", name=PROXIED)
    trust = tmp_path / "trust.pem"
    trust.write_bytes(proxy.authority)
    proc = run(proxied_args(scheme, proxy.port, trust))
    assert proc.returncode == 0, proc.stderr
    (line,) = [json.loads(x) for x in proc.stdout.splitlines()]
    assert "error" not in line and line["status"] == 200, line
    want, sha256 = findings.request_bytes("GET", "/ftp", PROXIED)
    assert line["request_sha256"] == sha256
    assert proxy.upstream.requests == [want] and proxy.out.of(b"Q") == want
    assert proxy.dialled == [(egress_proxy.ADDRESS, port)]
    if scheme == "https":
        # Another call's authority in the bundle: the handshake with the proxy fails and no request is written.
        stranger = egress.issue(egress_proxy.ENGAGEMENT, "f" * 32, PROXIED, datetime.now(UTC) + timedelta(minutes=5))
        stranger.leaf.zero()
        other = tmp_path / "other.pem"
        other.write_bytes(stranger.authority.certificate)
        proc = run(proxied_args(scheme, proxy.port, other))
        (refused,) = [json.loads(x) for x in proc.stdout.splitlines()]
        assert refused["status"] is None and refused["request_sha256"] is None, refused
        assert "CERTIFICATE_VERIFY_FAILED" in refused["error"]
        assert proxy.upstream.requests == [want]
    # No path of the tool turns the check off.
    text = SCRIPT.read_text()
    assert "CERT_NONE" not in text and "check_hostname = False" not in text and "_create_unverified_context" not in text


@pytest.mark.usefixtures("threads_end_with_their_test")
def test_through_the_proxy_the_tool_refuses_tls_1_2_and_direct_to_a_target_it_keeps_it(tmp_path):
    # Failing before the fix: the tool's context took TLS 1.2 or later on every path, so the 1.3 floor
    # of Knight's own link to the proxy rested on the proxy's end alone. Through the proxy the tool needs TLS 1.3; a
    # direct path to a target keeps 1.2 or later, since the target chooses.
    import socket
    import ssl
    import threading
    from datetime import UTC, datetime, timedelta

    from knight import egress

    issued = egress.issue(egress_proxy.ENGAGEMENT, "a" * 32, PROXIED, datetime.now(UTC) + timedelta(minutes=5))
    (tmp_path / "leaf.pem").write_bytes(issued.leaf.certificate)
    (tmp_path / "leaf.key").write_bytes(bytes(issued.leaf.key))
    issued.leaf.zero()
    trust = tmp_path / "trust.pem"
    trust.write_bytes(issued.authority.certificate)
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.maximum_version = ssl.TLSVersion.TLSv1_2
    server.load_cert_chain(tmp_path / "leaf.pem", tmp_path / "leaf.key")
    listener = socket.create_server(("127.0.0.1", 0))
    seen = []

    def old_proxy():
        conn, _ = listener.accept()
        with conn:
            head = b""
            while b"\r\n\r\n" not in head:
                head += conn.recv(1)
            conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            try:
                with server.wrap_socket(conn, server_side=True) as tls:
                    seen.append(tls.recv(1))
            except (ssl.SSLError, OSError) as exc:
                seen.append(type(exc).__name__)

    thread = threading.Thread(target=old_proxy, daemon=True)
    thread.start()
    try:
        proc = run(proxied_args("https", listener.getsockname()[1], trust))
    finally:
        thread.join(30)
        listener.close()
    (refused,) = [json.loads(x) for x in proc.stdout.splitlines()]
    assert refused["status"] is None and refused["request_sha256"] is None, refused
    assert seen and seen[0] != b"", seen
    r = replay_module()
    assert r.tls_context(str(trust), proxied=True).minimum_version == ssl.TLSVersion.TLSv1_3
    assert r.tls_context(str(trust)).minimum_version == ssl.TLSVersion.TLSv1_2


def test_the_replay_profile_opts_in_to_the_proxy_and_hands_the_tool_its_url_and_trust():
    # 1b.6: three sends, no body, a reply up to 4 MiB and a log up to 16 MiB, each inside egress/serve.py's bounds.
    prof = profile.load("web", "replay", catalog_profile="request")
    assert prof.proxy == {"mode": "terminate", "max_exchanges": 3, "max_log_bytes": 16 << 20, "max_body": 0, "max_reply": 4 << 20}
    assert prof.proxy["max_exchanges"] == prof.data["inputs"]["sends"]["max"]
    for scheme in ("http", "https"):
        argv = prof.argv({"finding": FINDING, "scheme": scheme, "port": 443}, {"target": "juice-shop.lab.test"})
        assert argv[argv.index("--proxy") + 1] == "{proxy.url}" and argv[argv.index("--trust") + 1] == "{proxy.trust}"


@pytest.mark.parametrize("bad", ["http://10.0.0.1:9488", "https://127.0.0.1:9488", "http://127.0.0.1:0", "http://127.0.0.1:65536",
                                 "http://127.0.0.1", "http://localhost:9488", "http://127.0.0.1:9488/"])
def test_the_proxy_flag_names_a_loopback_port_and_nothing_else(bad, tmp_path):
    argv = proxied_args("http", 9488, tmp_path / "trust.pem")
    argv[argv.index("--proxy") + 1] = bad
    proc = run(argv)
    assert proc.returncode == 2 and b"--proxy" in proc.stderr and proc.stdout == b""


def test_a_send_that_cannot_connect_reports_its_error_and_the_next_send_still_runs(capsys):
    r = replay_module()
    # A port nothing listens on: every send fails on its own line, and nothing was written, so no request hash.
    with socketserver.TCPServer(("127.0.0.1", 0), socketserver.BaseRequestHandler) as s:
        port = s.server_address[1]
    assert r.main(args(port, "/", sends=2)) == 0
    lines = [json.loads(x) for x in capsys.readouterr().out.splitlines()]
    assert [x["send"] for x in lines] == [1, 2]
    assert all(x["error"] and x["status"] is None and x["request_sha256"] is None for x in lines)


def test_the_replay_profile_is_one_port_verify_class_and_built_from_replay():
    prof = profile.load("web", "replay", catalog_profile="request")
    assert prof.tool_class == "verify" and prof.image == "build:replay" and prof.egress_port_input == "port"
    assert prof.data["parser"] == "replay_v1"
    finding = "F-" + "0" * 24
    argv = prof.argv({"finding": finding, "scheme": "https", "port": 8443}, {"target": "juice-shop.lab.test"})
    assert argv[:2] == ["replay", "--address"]
    assert argv[argv.index("--scheme") + 1] == "https" and argv[argv.index("--port") + 1] == "8443" and argv[argv.index("--sends") + 1] == str(web.SENDS)
    # The method, path and Host header are slots only the harness fills, from the finding the call names.
    assert [argv[argv.index(f) + 1] for f in ("--host-header", "--method", "--path")] == ["{replay.host_header}", "{replay.method}", "{replay.path}"]
    assert prof.egress_port({"finding": finding, "scheme": "http", "port": 3000}) == 3000
    for bad in (None, "F-" + "0" * 23, "F-" + "0" * 24 + "\n", "F-" + "A" * 24, 7):
        with pytest.raises(profile.ProfileError, match="is not a finding id"):
            prof.values({"finding": bad, "scheme": "http", "port": 3000})


FINDING = "F-" + "0" * 24


def test_the_replay_profile_takes_a_send_count_and_an_ordinal():
    prof = profile.load("web", "replay", catalog_profile="request")
    for scheme in ("http", "https"):
        base = {"finding": FINDING, "scheme": scheme, "port": 3000}
        argv = prof.argv(base, {"target": "juice-shop.lab.test"})
        assert argv[argv.index("--sends") + 1] == "3" and argv[argv.index("--ordinal") + 1] == "1"
        argv = prof.argv({**base, "sends": 1, "ordinal": 2}, {"target": "juice-shop.lab.test"})
        assert argv[argv.index("--sends") + 1] == "1" and argv[argv.index("--ordinal") + 1] == "2"
        # The gap between sends and before a later replay's one send stays one second.
        assert argv[argv.index("--gap") + 1] == "1"
        for bad in ({"sends": 4}, {"sends": 0}, {"ordinal": 0}, {"ordinal": 4}, {"sends": "1"}, {"ordinal": True}):
            with pytest.raises(profile.ProfileError, match="is not a whole number from 1 to 3"):
                prof.argv({**base, **bad}, {"target": "juice-shop.lab.test"})


def test_two_ordinals_give_two_argument_vectors_that_differ_only_in_the_ordinal():
    prof = profile.load("web", "replay", catalog_profile="request")
    slots = {"target": "juice-shop.lab.test", "replay.host_header": "juice-shop.lab.test:3000", "replay.method": "GET", "replay.path": "/"}
    made = [prof.argv({"finding": FINDING, "scheme": "http", "port": 3000, "sends": 1, "ordinal": n}, slots) for n in (1, 2, 3)]
    at = made[0].index("--ordinal") + 1
    assert [a[at] for a in made] == ["1", "2", "3"]
    assert all(len(a) == len(made[0]) and a[:at] + a[at + 1:] == made[0][:at] + made[0][at + 1:] for a in made)
    # The argument hash binds the ordinal, so the three calls of one request are three distinct jobs.
    assert len({profile.args_sha256(a) for a in made}) == 3


def test_the_default_argv_still_sends_the_three_the_judge_needs():
    prof = profile.load("web", "replay", catalog_profile="request")
    assert prof.data["inputs"]["sends"]["default"] == web.SENDS and prof.data["inputs"]["ordinal"]["default"] == 1
    for template in prof.data["argv_by_profile"].values():
        assert template[template.index("--sends") + 1] == "{inputs.sends}" and template[template.index("--ordinal") + 1] == "{inputs.ordinal}"
    argv = prof.argv({"finding": FINDING, "scheme": "http", "port": 3000}, {"target": "juice-shop.lab.test"})
    assert argv[argv.index("--sends") + 1] == str(web.SENDS)


def unproxied(data: dict) -> dict:
    """The replay profile's data with no proxy map and no proxy flags, as it was before 1b.6."""
    data.pop("proxy")
    for name, argv in data["argv_by_profile"].items():
        at = argv.index("--proxy")
        assert argv[at:at + 4] == ["--proxy", "{proxy.url}", "--trust", "{proxy.trust}"]
        data["argv_by_profile"][name] = argv[:at] + argv[at + 4:]
    return data


@pytest.mark.parametrize(("change", "message"), [
    (lambda d: d["inputs"].update(other={"type": "finding"}), "at most one finding input"),
    # A proxied profile names its one port under egress_port for the proxy's sake first, so the proxy map goes too.
    (lambda d: unproxied(d).pop("egress_port"), "at most one finding input"),
    (lambda d: d["inputs"]["finding"].update(default="F-12"), "default that is not a finding id"),
    (lambda d: d["inputs"].pop("finding"), "replay slots are filled only from a finding input"),
])
def test_a_profile_uses_the_replay_slots_only_with_one_finding_input(change, message):
    data = yaml.safe_load((ROOT / "profiles" / "web" / "replay.request.yaml").read_text())
    profile.validate(copy.deepcopy(data), "web", "replay")
    change(data)
    with pytest.raises(profile.ProfileError, match=message):
        profile.validate(data, "web", "replay")


CALL = {
    "engagement": "lab-001",
    "run_id": "v1",
    "lane": "web",
    "tool": "replay",
    "profile": "request",
    "target": "juice-shop.lab.test",
    "inputs": {"scheme": "http", "port": 3000},
}


def printed(sha256: str, *headers: list[str]) -> bytes:
    """What the tool prints for three sends of the request with this hash that each got these headers, as replay.py writes it."""
    return b"".join(json.dumps({"send": n, "request_sha256": sha256, "status": 200, "headers": list(headers), "body_b64": "aGVsbG8=",
                                "body_truncated": False, "started": "2026-10-29T10:00:00.000000Z"}).encode() + b"\n" for n in (1, 2, 3))


@needs_opa
def test_a_replay_runs_through_the_loop_and_its_record_keeps_only_listed_header_values(verified, home, docker, monkeypatch):
    (root,) = [f for f in zap_findings(verified, docker, monkeypatch) if f["location"]["path"] == "/" and f["standards"]["zap_plugin_id"] == 10038]
    _, sha256 = findings.request_bytes("GET", "/", "juice-shop.lab.test:3000")
    docker.stdout = printed(sha256, ["Set-Cookie", "sid=KNIGHTCANARYREPLAY0001"], ["X-Content-Type-Options", "nosniff"])
    call = {**CALL, "inputs": {"finding": root["id"], "scheme": "http", "port": 3000}}
    # The reader knight run unlocks before its first call: the run loop never asks for a passphrase.
    result = loop.execute(call, verified[0], verified[2], reader=loop.replay_reader([call], call["engagement"]))
    assert result.status == "done", result.reasons
    tool_run = docker.calls[-1]
    assert "knight-replay:test" in tool_run and tool_run[tool_run.index("--entrypoint") + 1] == "/opt/knight/replay.py"
    tail = tool_run[tool_run.index("knight-replay:test") + 1:]
    assert tail[tail.index("--host-header") + 1] == "juice-shop.lab.test:3000" and tail[tail.index("--method") + 1] == "GET"
    assert tail[tail.index("--path") + 1] == "/" and tail[tail.index("--port") + 1] == "3000"
    assert result.call["egress_port"] == 3000 and result.alerts is None and result.assets is None
    text = sealed.text(result.record)
    record = json.loads(text)
    assert [r["send"] for r in record["responses"]] == [1, 2, 3] and "KNIGHTCANARYREPLAY0001" not in text
    assert record["responses"][0]["headers"] == [["set-cookie", None], ["x-content-type-options", "nosniff"]]


@needs_opa
def test_the_replay_profile_hands_the_tool_the_calls_target(verified, home, docker, monkeypatch):
    prof = profile.load("web", "replay", catalog_profile="request")
    finding = "F-" + "0" * 24
    for scheme in ("http", "https"):
        argv = prof.argv({"finding": finding, "scheme": scheme, "port": 3000}, {"target": "Juice-Shop.Lab.Test."})
        assert argv[argv.index("--target") + 1] == "Juice-Shop.Lab.Test."
    # Through the loop, a call whose target is written with capitals and a trailing dot hands the tool that target as
    # written and the Host header the harness built from the gate's spelling of it, and the tool takes the pair.
    (root,) = [f for f in zap_findings(verified, docker, monkeypatch) if f["location"]["path"] == "/" and f["standards"]["zap_plugin_id"] == 10038]
    _, sha256 = findings.request_bytes("GET", "/", "juice-shop.lab.test:3000")
    docker.stdout = printed(sha256, ["X-Content-Type-Options", "nosniff"])
    call = {**CALL, "target": "Juice-Shop.Lab.Test.", "inputs": {"finding": root["id"], "scheme": "http", "port": 3000}}
    result = loop.execute(call, verified[0], verified[2], reader=loop.replay_reader([call], call["engagement"]))
    assert result.status == "done", result.reasons
    tail = docker.calls[-1][docker.calls[-1].index("knight-replay:test") + 1:]
    assert tail[tail.index("--target") + 1] == "Juice-Shop.Lab.Test." and tail[tail.index("--host-header") + 1] == "juice-shop.lab.test:3000"
    parsed = replay_module().arguments(tail[tail.index("--address"):])
    assert (parsed.target, parsed.host_header, parsed.ordinal) == ("Juice-Shop.Lab.Test.", "juice-shop.lab.test:3000", 1)


def test_a_send_whose_request_hash_differs_from_the_built_one_is_named():
    sends = [{"send": 1, "request_sha256": "aa"}, {"send": 2, "request_sha256": None}, {"send": 3, "request_sha256": "bb"}]
    assert loop.replayed_otherwise(sends, "aa") == [3]
    # A send that wrote no whole request is not compared, and nothing is while the harness built no request.
    assert loop.replayed_otherwise(sends, None) == []


def test_a_reply_that_carries_the_egress_proxys_refusal_header_is_a_send_error(target):
    # The egress proxy answers a refusal it makes itself (a reply over the cap, or the target closing) with a 421 or 502
    # that carries X-Knight-Egress. On the http path that reply comes back as a normal reply; under the proxy option the
    # tool records it as a send error with no status, never as the target's, so a header_absent rule cannot reproduce on
    # Knight's own answer (the replay side).
    refused = b"HTTP/1.1 421 Misdirected Request\r\nX-Knight-Egress: reply_cap\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    t = target({"http://juice-shop.lab.test:3000/ftp": refused})
    argv = ["--address", "127.0.0.1", "--host-header", "juice-shop.lab.test:3000", "--target", "juice-shop.lab.test",
            "--scheme", "http", "--port", "3000", "--method", "GET", "--path", "/ftp", "--sends", "1", "--gap", "0",
            "--proxy", f"http://127.0.0.1:{t.port}"]
    proc = run(argv)
    assert proc.returncode == 0, proc.stderr
    (line,) = [json.loads(x) for x in proc.stdout.decode().splitlines()]
    assert line["status"] is None and line.get("error"), line
    assert "egress proxy refused" in line["error"] and "reply_cap" in line["error"], line
    assert line["body_b64"] == "" and line["body_truncated"] is False


def test_a_target_reply_that_merely_carries_the_egress_header_is_kept_as_the_reply(target):
    # A target can send a 200 that carries X-Knight-Egress, which the proxy relays. It is the target's
    # own reply, not the proxy's refusal (a 421 or 502 with no body), so the tool keeps it as the reply with its status
    # and body, never mislabelled a send error. The parent reads the proxy's framed replies for the verdict regardless.
    reply = b"HTTP/1.1 200 OK\r\nX-Knight-Egress: upstream\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
    t = target({"http://juice-shop.lab.test:3000/ftp": reply})
    argv = ["--address", "127.0.0.1", "--host-header", "juice-shop.lab.test:3000", "--target", "juice-shop.lab.test",
            "--scheme", "http", "--port", "3000", "--method", "GET", "--path", "/ftp", "--sends", "1", "--gap", "0",
            "--proxy", f"http://127.0.0.1:{t.port}"]
    proc = run(argv)
    assert proc.returncode == 0, proc.stderr
    (line,) = [json.loads(x) for x in proc.stdout.decode().splitlines()]
    assert line["status"] == 200 and line.get("error") is None, line
    assert base64.b64decode(line["body_b64"]) == b"ok", line


# --- The control send of a row verified on a body marker ---------------------------------------
# A replay of ZAP rule 40018 rested on one word in the reply. The call that asks for it (controls 1) now ends with one
# control send, the same request with the attacked parameter left empty, whose reply must lack the marker. These tests
# failed before the fix.

SQL_ERROR = b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 12\r\n\r\nSQLITE_ERROR"
EMPTY = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n[]"


def test_a_control_send_goes_to_the_control_path_after_the_payload_sends(target, monkeypatch, capsys):
    r = replay_module()
    t = target({"/s?q=%27": SQL_ERROR, "/s?q=": EMPTY})
    slept: list[tuple[float, int]] = []
    monkeypatch.setattr(r, "time", types.SimpleNamespace(monotonic=time.monotonic, sleep=lambda s: slept.append((s, len(t.requests)))))
    argv = args(t.port, "/s?q=%27", sends=1, ordinal=1) + ["--controls", "1", "--control-path", "/s?q="]
    argv[argv.index("--gap") + 1] = "1"
    assert r.main(argv) == 0
    host = f"juice-shop.lab.test:{t.port}"
    assert t.requests == [findings.request_bytes("GET", "/s?q=%27", host)[0], findings.request_bytes("GET", "/s?q=", host)[0]]
    # The control waits the gap after the payload send, as a second send of the call would.
    assert slept == [(1.0, 1)]
    lines = [json.loads(x) for x in capsys.readouterr().out.splitlines()]
    assert [(x["send"], x.get("control")) for x in lines] == [(1, None), (2, True)]
    assert lines[1]["request_sha256"] == findings.request_bytes("GET", "/s?q=", host)[1] and lines[1]["status"] == 200
    assert base64.b64decode(lines[1]["body_b64"]) == b"[]"
    # Three sends and the control: four lines, the control last.
    proc = run(args(t.port, "/s?q=%27") + ["--controls", "1", "--control-path", "/s?q="])
    assert proc.returncode == 0, proc.stderr
    assert [(x["send"], x.get("control")) for x in map(json.loads, proc.stdout.decode().splitlines())] == [(1, None), (2, None), (3, None), (4, True)]
    # No control is sent unless asked, and a control path out of origin form, or a count out of range, stops the run first.
    seen = len(t.requests)
    for bad in (["--controls", "1"], ["--controls", "2", "--control-path", "/s?q="], ["--controls", "1", "--control-path", "//other/s"],
                ["--controls", "1", "--control-path", "/s#q"], ["--control-path", "/s?q="]):
        proc = run(args(t.port, "/s?q=%27") + bad)
        assert proc.returncode == 2 and proc.stdout == b"" and b"--control" in proc.stderr, bad
    assert len(t.requests) == seen


def test_the_replay_profile_adds_the_control_arguments_only_when_a_call_asks_for_one():
    prof = profile.load("web", "replay", catalog_profile="request")
    slots = {"target": "juice-shop.lab.test", "replay.host_header": "juice-shop.lab.test:3000", "replay.method": "GET",
             "replay.path": "/s?q=%27", "replay.control_path": "/s?q="}
    base = {"finding": FINDING, "scheme": "http", "port": 3000, "sends": 1, "ordinal": 1}
    plain = prof.argv(base, slots)
    # A call that asks for no control has the command line, and so the argument hash, it had before.
    assert "--controls" not in plain and "--control-path" not in plain
    assert prof.argv({**base, "controls": 0}, slots) == plain
    asked = prof.argv({**base, "controls": 1}, slots)
    assert asked == [*plain, "--controls", "1", "--control-path", "/s?q="]
    # The argument hash an approval signs binds the control send.
    assert profile.args_sha256(asked) != profile.args_sha256(plain)
    assert prof.data["inputs"]["controls"] == {"type": "int", "min": 0, "max": 1, "default": 0}
    with pytest.raises(profile.ProfileError, match="controls 2 is not a whole number from 0 to 1"):
        prof.argv({**base, "controls": 2}, slots)


@pytest.mark.parametrize(("change", "message"), [
    (lambda d: d["argv_when_set"].update(other=["--x"]), "argv_when_set other must name an int input"),
    (lambda d: d["inputs"]["controls"].update(default=1), "argv_when_set controls must name an int input with min 0 and default 0"),
    (lambda d: d["argv_when_set"].update(controls=["--controls", "{inputs.nosuch}"]), "unknown slot"),
    (lambda d: d["argv_when_set"].update(controls=["--controls", "x{inputs.controls}"]), "must be a whole argument"),
    (lambda d: d["argv_when_set"].update(controls="--controls"), "argv_when_set controls must be a list"),
    (lambda d: d.update(forbidden_flags=["controls"]), "forbidden flag"),
    (lambda d: d["argv_when_set"]["controls"].append(7), "is not a string"),
])
def test_argv_when_set_is_checked_as_the_templates_are(change, message):
    data = yaml.safe_load((ROOT / "profiles" / "web" / "replay.request.yaml").read_text())
    profile.validate(copy.deepcopy(data), "web", "replay")
    change(data)
    with pytest.raises(profile.ProfileError, match=message):
        profile.validate(data, "web", "replay")


def test_a_control_send_is_held_to_the_control_request_hash():
    sends = [{"send": 1, "request_sha256": "aa"}, {"send": 2, "request_sha256": "cc", "control": True}]
    assert loop.replayed_otherwise(sends, "aa", "cc") == []
    # A control send that wrote the payload request, or any control send on a call that asked for none, is named.
    assert loop.replayed_otherwise(sends, "aa", "aa") == [2]
    assert loop.replayed_otherwise(sends, "aa") == [2]
    assert loop.replayed_otherwise([{"send": 1, "request_sha256": "cc"}, sends[1]], "aa", "cc") == [1]


# The tool resends a state-changing request (web.STATE_METHODS) once, with the body it is handed in
# its arguments, checked against the hash pinned beside it. The harness builds the same bytes (findings.request_bytes)
# and binds their hash before the run. Each test below failed before the tool took the four methods and the body flags,
# but the one whose comment says otherwise.
TYPES = ("application/json", "application/x-www-form-urlencoded", "text/plain")
BODIES = {
    "none": None,
    "empty": b"",
    "json": b'{"quantity": 1}',
    "at the cap": bytes(range(256)) * 32,
    "not text": "café ☃".encode() + b"\x00\xff\r\n\r\nGET / HTTP/1.1\r\n",
}


def body_args(port: int, method: str, body: bytes | None, kind: str = "application/json", path: str = "/a?b=1", **kw) -> list[str]:
    argv = args(port, path, method, sends=1, **kw)
    if body is None:
        return argv
    return [*argv, "--body-b64", "b64:" + base64.b64encode(body).decode("ascii"), "--body-sha256", hashlib.sha256(body).hexdigest(), "--content-type", kind]


def refused_unsent(proc: subprocess.CompletedProcess, t: Target) -> str:
    """The tool's one line of refusal, once the run is seen to have exited 2 with nothing printed and no connection
    made. The usage text before that line names every flag, so a test reads the flag a refusal names from this line."""
    assert proc.returncode == 2 and proc.stdout == b"" and b"usage: replay.py" in proc.stderr, proc.stderr
    assert t.connections == 0
    return proc.stderr.decode().splitlines()[-1]


def test_the_tools_body_bounds_are_the_harnesss():
    r = replay_module()
    assert r.STATE_METHODS == web.STATE_METHODS == ("POST", "PUT", "PATCH", "DELETE")
    assert r.BODY_METHODS == findings.REPLAY_BODY_METHODS == ("POST", "PUT", "PATCH")
    assert r.CONTENT_TYPES == findings.REPLAY_CONTENT_TYPES == TYPES
    assert r.BODY_MAX == findings.REPLAY_BODY_MAX == 8192 == len(BODIES["at the cap"])
    assert r.BODY_B64_MAX == 4 * ((r.BODY_MAX + 2) // 3) == len(base64.b64encode(BODIES["at the cap"]))
    assert r.BODY_PREFIX == findings.REPLAY_BODY_PREFIX == "b64:"
    # profile.validate holds a state profile to the same cap and types, by its own copies (profile.py imports no findings).
    assert profile.STATE_BODY_MAX == r.BODY_MAX and profile.STATE_CONTENT_TYPES == r.CONTENT_TYPES and profile.STATE_FLAG == r.STATE_FLAG == "--state"


@pytest.mark.parametrize(("method", "name"), [(m, n) for m in ("POST", "PUT", "PATCH", "DELETE") for n in BODIES
                                               if m != "DELETE" or not BODIES[n]])
def test_the_tool_and_the_harness_build_the_same_request_bytes_for_every_method_and_body(target, method, name):
    body = BODIES[name]
    # Each of the three types is sent by some body, so every type is held to the harness's bytes on the wire.
    kind = TYPES[list(BODIES).index(name) % len(TYPES)]
    t = target({"/a?b=1": OK})
    proc = run(body_args(t.port, method, body, kind))
    assert proc.returncode == 0, proc.stderr
    host = f"juice-shop.lab.test:{t.port}"
    head = f"{method} /a?b=1 HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {AGENT}\r\nAccept: */*\r\nConnection: close\r\n".encode()
    # The two body headers are written only when there is a body, after the four every request carries.
    named = f"Content-Type: {kind}\r\nContent-Length: {len(body)}\r\n".encode() if body else b""
    want = head + named + b"\r\n" + (body or b"")
    assert t.requests == [want] and t.connections == 1
    assert findings.request_bytes(method, "/a?b=1", host, kind, body or b"") == (want, hashlib.sha256(want).hexdigest())
    (line,) = [json.loads(x) for x in proc.stdout.decode().splitlines()]
    assert line["send"] == 1 and line["request_sha256"] == hashlib.sha256(want).hexdigest()
    assert line["status"] == 200 and "error" not in line


# The hashes of the two requests below, taken from their bytes before this change. Passes before and after.
SENT_BEFORE = {
    "GET": "40b7de10ebd8a8b7326e72bd39431f336f71837e68ac38a898297ae7d8199757",
    "HEAD": "734697dbfafd104cfac7c11b31e1720acdc0afee3bb3883cb0674b24638a7713",
}


@pytest.mark.parametrize("method", ["GET", "HEAD"])
def test_a_get_or_head_call_sends_the_bytes_it_sent_before(target, method):
    t = target({"/a?b=1": OK})
    proc = run(args(t.port, "/a?b=1", method, host="juice-shop.lab.test", sends=1))
    assert proc.returncode == 0, proc.stderr
    want = f"{method} /a?b=1 HTTP/1.1\r\nHost: juice-shop.lab.test\r\nUser-Agent: {AGENT}\r\nAccept: */*\r\nConnection: close\r\n\r\n".encode()
    assert t.requests == [want]
    (line,) = [json.loads(x) for x in proc.stdout.decode().splitlines()]
    assert line["request_sha256"] == SENT_BEFORE[method] == hashlib.sha256(want).hexdigest()
    assert findings.request_bytes(method, "/a?b=1", "juice-shop.lab.test") == (want, SENT_BEFORE[method])


@pytest.mark.parametrize(("method", "body"), [("GET", b"x"), ("HEAD", b"x"), ("GET", b""), ("HEAD", b""), ("DELETE", b"x")])
def test_a_body_with_get_head_or_delete_is_refused_before_any_connection(target, method, body):
    t = target({"/": OK})
    said = refused_unsent(run(body_args(t.port, method, body, path="/")), t)
    assert said == ("replay.py: error: --method DELETE takes no body" if method == "DELETE" else "replay.py: error: --method GET or HEAD takes no body flag")


def test_a_body_over_the_cap_is_refused_before_it_is_decoded(target, monkeypatch, capsys):
    r = replay_module()
    t = target({"/": OK})
    decoded: list[int] = []

    def decode(text, **kw):
        decoded.append(len(text))
        return base64.b64decode(text, **kw)

    monkeypatch.setattr(r, "base64", types.SimpleNamespace(b64decode=decode, b64encode=base64.b64encode))
    # Four more characters than the cap's own encoding: refused on its length, never decoded.
    over = b"x" * (r.BODY_MAX + 2)
    assert len(base64.b64encode(over)) == r.BODY_B64_MAX + 4
    with pytest.raises(SystemExit) as stop:
        r.main(body_args(t.port, "POST", over, path="/"))
    assert stop.value.code == 2 and decoded == [] and t.connections == 0
    assert capsys.readouterr().err.splitlines()[-1] == f"replay.py: error: --body-b64 is longer than a body of {r.BODY_MAX} bytes encodes to"
    # One byte over the cap encodes to the cap's own length, so it is decoded and then refused on its decoded length.
    one_over = b"x" * (r.BODY_MAX + 1)
    assert len(base64.b64encode(one_over)) == r.BODY_B64_MAX
    with pytest.raises(SystemExit) as stop:
        r.main(body_args(t.port, "POST", one_over, path="/"))
    assert stop.value.code == 2 and decoded == [r.BODY_B64_MAX] and t.connections == 0
    assert capsys.readouterr().err.splitlines()[-1] == f"replay.py: error: --body-b64 decodes to more than {r.BODY_MAX} bytes"


def test_a_body_whose_hash_differs_from_its_pin_is_refused(target):
    t = target({"/": OK})
    argv = body_args(t.port, "POST", b'{"quantity": 1}', path="/")
    argv[argv.index("--body-sha256") + 1] = hashlib.sha256(b'{"quantity": 2}').hexdigest()
    assert refused_unsent(run(argv), t) == "replay.py: error: --body-b64 does not hash to --body-sha256"


@pytest.mark.parametrize("text", ["b64:!!!!", "b64:QQ=", "b64:QQ", "b64:QQ==\n", "b64:Q Q==", "b64:QR==", "b64:QQ==QQ==", "b64:e30", "b64:QQ-_",
                                  "QQ==", "B64:QQ==", " b64:QQ==", "b64QQ==", "b64:b64:QQ==", "x"])
def test_invalid_base64_is_refused(target, text):
    t = target({"/": OK})
    argv = body_args(t.port, "POST", b"A", path="/")
    argv[argv.index("--body-b64") + 1] = text
    # Refused on its form, in the words for that, whatever a lenient decoder would have made of it.
    assert refused_unsent(run(argv), t) == "replay.py: error: --body-b64 must be b64: and then the body in standard base64, in its one spelling"


@pytest.mark.parametrize("change", [
    {"--body-sha256": "A" * 64}, {"--body-sha256": "abc"}, {"--body-sha256": ""},
    {"--content-type": "text/html"}, {"--content-type": "text/plain\r\nX-Added: 1"}, {"--content-type": "TEXT/PLAIN"},
    {"--content-type": ""},
])
def test_a_body_pin_or_a_content_type_out_of_form_is_refused(target, change):
    t = target({"/": OK})
    argv = body_args(t.port, "POST", b"A", "text/plain", path="/")
    for flag, value in change.items():
        argv[argv.index(flag) + 1] = value
    (flag,) = change
    assert refused_unsent(run(argv), t).startswith(f"replay.py: error: {flag} must be ")


@pytest.mark.parametrize("dropped", ["--body-b64", "--body-sha256", "--content-type"])
def test_the_three_body_flags_come_together_or_not_at_all(target, dropped):
    t = target({"/": OK})
    argv = body_args(t.port, "POST", b"A", path="/")
    del argv[argv.index(dropped):argv.index(dropped) + 2]
    together = "replay.py: error: --body-b64, --body-sha256 and --content-type are given together or not at all"
    assert refused_unsent(run(argv), t) == together
    # That one flag alone is refused too.
    only = body_args(t.port, "POST", b"A", path="/")
    kept = only[only.index(dropped):only.index(dropped) + 2]
    assert refused_unsent(run([*args(t.port, "/", "POST", sends=1), *kept]), t) == together


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
@pytest.mark.parametrize("extra", [{"--sends": "2"}, {"--sends": "3"}, {"--ordinal": "2"}, {"--controls": "1"}])
def test_a_state_method_with_sends_above_one_or_ordinal_above_one_is_refused(target, method, extra):
    t = target({"/": OK})
    argv = [*args(t.port, "/", method, sends=1), "--ordinal", "1", "--controls", "0"]
    for flag, value in extra.items():
        argv[argv.index(flag) + 1] = value
    if "--controls" in extra:
        argv += ["--control-path", "/"]
    assert refused_unsent(run(argv), t) == "replay.py: error: a state-changing method is sent once: --sends 1, --ordinal 1 and no control"
    # The same request as one send, ordinal 1, with no control, goes out once.
    proc = run(args(t.port, "/", method, sends=1))
    assert proc.returncode == 0 and t.connections == 1 and len(proc.stdout.splitlines()) == 1


MARK = "zq9marker7xk"


@pytest.mark.parametrize("change", [
    {"--body-b64": MARK + "!"}, {"--body-b64": MARK}, {"--body-b64": "b64:" + MARK}, {"--body-b64": "b64:" + MARK + "!"}, {"--body-sha256": MARK},
    {"--body-sha256": (MARK * 6)[:64]},
    {"--content-type": "text/" + MARK}, {"--content-type": MARK},
])
def test_no_refusal_quotes_a_flag_value(target, change):
    t = target({"/": OK})
    argv = body_args(t.port, "POST", (MARK * 3).encode(), "text/plain", path="/")
    for flag, value in change.items():
        argv[argv.index(flag) + 1] = value
    given = [argv[argv.index(flag) + 1] for flag in ("--body-b64", "--body-sha256", "--content-type")]
    proc = run(argv)
    refused_unsent(proc, t)
    said = proc.stderr.decode()
    assert MARK not in said and not [value for value in given if value != "text/plain" and value in said]
    # A body over the cap and a body with a method that takes none are refused in the same fixed words.
    for bad in (body_args(t.port, "POST", (MARK * 700).encode(), path="/"), body_args(t.port, "GET", MARK.encode(), path="/")):
        proc = run(bad)
        refused_unsent(proc, t)
        assert MARK not in proc.stderr.decode() and bad[bad.index("--body-b64") + 1] not in proc.stderr.decode()


# The send profile, the one profile that resends a state-changing request. It is exploit class with
# the never-auto effect data_change, so it runs only on its own signed approval, on knight-net; it is not proxied, as
# the active profile beside it is not; and its body is a pinned input member the harness reads, checks and hands the
# tool in its arguments, so the argument hash an approval signs binds every byte of it. Each test below failed before
# the profile file existed.
EMPTY_PIN = hashlib.sha256(b"").hexdigest()
NEEDS_OWN_SIGNATURE = "a replay of zap/active is exploit class work and needs its own signed approval: knight approve --call for this replay; a standing approval never covers it"
NO_HTTPS_SEND = ("replay.send has no trust source for an https certificate, so Knight refuses an https origin for it before the call connects; "
                 "a state-changing request to an https origin is not sent until replay.send has a trust source")


def test_the_send_profile_fills_typed_inputs_and_is_built_from_replay():
    prof = profile.load("web", "replay", catalog_profile="send")
    assert prof.tool_class == "exploit" and prof.image == "build:replay" and prof.egress_port_input == "port"
    assert prof.seccomp == "replay" and prof.proxy is None and prof.replay_methods == "state"
    assert prof.data["parser"] == "replay_v1" and prof.data["estimate"] == {"requests_at_most": "sends"}
    assert tuple(prof.data["inputs"]["content_type"]["values"]) == findings.REPLAY_CONTENT_TYPES
    assert prof.data["inputs"]["body"] == {"type": "sha256", "max_bytes": findings.REPLAY_BODY_MAX}
    pin = hashlib.sha256(b"{}").hexdigest()
    for scheme in ("http", "https"):
        argv = prof.argv({"finding": FINDING, "scheme": scheme, "port": 8443, "body": pin}, {"target": "juice-shop.lab.test"})
        assert argv[:2] == ["replay", "--address"]
        assert [argv[argv.index(f) + 1] for f in ("--scheme", "--port", "--sends", "--ordinal", "--gap")] == [scheme, "8443", "1", "1", "0"]
        # The method, the path, the Host header and the body are slots only the harness fills.
        assert [argv[argv.index(f) + 1] for f in ("--host-header", "--method", "--path", "--body-b64")] == [
            "{replay.host_header}", "{replay.method}", "{replay.path}", "{replay.body_encoded}"]
        assert [argv[argv.index(f) + 1] for f in ("--body-sha256", "--content-type")] == [pin, "application/json"]
        # Not proxied, and no control send.
        assert not {"--proxy", "--trust", "--controls", "--control-path"} & set(argv)
    # The two profiles beside it resend GET and HEAD, as a profile that names no replay_methods does.
    for name in ("request", "active"):
        other = profile.load("web", "replay", catalog_profile=name)
        assert other.replay_methods == "read" and "replay_methods" not in other.data and "--body-b64" not in other.argv(
            {"finding": FINDING, "scheme": "http", "port": 3000}, {"target": "juice-shop.lab.test"})


@pytest.mark.parametrize(("bad", "message"), [
    ({"sends": 2}, "sends 2 is not a whole number from 1 to 1"), ({"sends": 0}, "sends 0 is not a whole number from 1 to 1"),
    ({"ordinal": 2}, "ordinal 2 is not a whole number from 1 to 1"), ({"content_type": "text/html"}, "content_type 'text/html' is not one of"),
    ({"body": "A" * 64}, "is not a SHA-256"), ({"body": None}, "is not a SHA-256"), ({"controls": 1}, "unknown input 'controls'"),
])
def test_send_inputs_are_bounded(bad, message):
    prof = profile.load("web", "replay", catalog_profile="send")
    base = {"finding": FINDING, "scheme": "http", "port": 3000, "body": EMPTY_PIN}
    assert prof.values(base)["content_type"] == "application/json"
    with pytest.raises(profile.ProfileError, match=message):
        prof.values({**base, **bad})


def _reclass(data: dict) -> None:
    data["class"] = "verify"


def _read_with_the_body_slot(data: dict) -> None:
    del data["replay_methods"]


def _two_sends(data: dict) -> None:
    data["inputs"]["sends"]["max"] = 2


def _no_ordinal(data: dict) -> None:
    del data["inputs"]["ordinal"]
    data["argv_by_profile"] = {mode: [a for a in argv if a not in ("--ordinal", "{inputs.ordinal}")] for mode, argv in data["argv_by_profile"].items()}


def _a_control(data: dict) -> None:
    data["inputs"]["controls"] = {"type": "int", "min": 0, "max": 1, "default": 0}


def _no_body_input(data: dict) -> None:
    del data["inputs"]["body"]
    data["argv_by_profile"] = {mode: [a for a in argv if a not in ("--body-sha256", "{inputs.body}")] for mode, argv in data["argv_by_profile"].items()}


def _two_body_inputs(data: dict) -> None:
    data["inputs"]["other"] = {"type": "sha256", "max_bytes": 16}
    data["argv_by_profile"] = {mode: [*argv, "{inputs.other}"] for mode, argv in data["argv_by_profile"].items()}


def _proxied(data: dict) -> None:
    data["proxy"] = copy.deepcopy(profile.load("web", "replay", catalog_profile="request").data["proxy"])


def _misnamed(data: dict) -> None:
    data["replay_methods"] = "write"



def _no_body_slot(data: dict) -> None:
    data["argv_by_profile"] = {mode: [a for a in argv if a not in ("--body-b64", "{replay.body_encoded}")] for mode, argv in data["argv_by_profile"].items()}


def _no_body_slot_in_https(data: dict) -> None:
    argv = data["argv_by_profile"]["https"]
    data["argv_by_profile"]["https"] = [a for a in argv if a not in ("--body-b64", "{replay.body_encoded}")]


def _zero_sends(data: dict) -> None:
    data["inputs"]["sends"]["min"] = 0


def _zero_ordinal(data: dict) -> None:
    data["inputs"]["ordinal"]["min"] = 0


def _no_finding(data: dict) -> None:
    del data["inputs"]["finding"]
    slots = {"{replay.host_header}", "{replay.method}", "{replay.path}", "{replay.body_encoded}"}
    data["argv_by_profile"] = {mode: [a for a in argv if a not in slots] for mode, argv in data["argv_by_profile"].items()}


def _when_set(data: dict) -> None:
    # An int input under another name than controls, whose flag list would ask for a control send.
    data["inputs"]["ctl"] = {"type": "int", "min": 0, "max": 1, "default": 0}
    data["argv_when_set"] = {"ctl": ["--controls", "1", "--control-path", "{replay.body_encoded}"]}


def _control_flag(data: dict) -> None:
    data["argv_by_profile"]["http"] = [*data["argv_by_profile"]["http"], "--controls", "1"]


def _control_slot(data: dict) -> None:
    data["argv_by_profile"]["https"] = [*data["argv_by_profile"]["https"], "--control-path", "{replay.control_path}"]


def _literal_sends(data: dict) -> None:
    argv = data["argv_by_profile"]["http"]
    data["argv_by_profile"]["http"] = [*argv[:argv.index("--sends") + 1], "3", *argv[argv.index("--sends") + 2:]]


def _literal_ordinal(data: dict) -> None:
    argv = data["argv_by_profile"]["https"]
    data["argv_by_profile"]["https"] = [*argv[:argv.index("--ordinal") + 1], "2", *argv[argv.index("--ordinal") + 2:]]


def _no_content_type_flag(data: dict) -> None:
    data["argv_by_profile"] = {mode: [a for a in argv if a not in ("--content-type", "{inputs.content_type}")] for mode, argv in data["argv_by_profile"].items()}


def _big_body(data: dict) -> None:
    data["inputs"]["body"]["max_bytes"] = 8193


def _fourth_type(data: dict) -> None:
    data["inputs"]["content_type"]["values"] = [*data["inputs"]["content_type"]["values"], "text/html"]


def _no_content_type(data: dict) -> None:
    del data["inputs"]["content_type"]
    data["argv_by_profile"] = {mode: [a for a in argv if a not in ("--content-type", "{inputs.content_type}")] for mode, argv in data["argv_by_profile"].items()}


def _content_type_not_enum(data: dict) -> None:
    data["inputs"]["content_type"] = {"type": "int", "min": 0, "max": 1, "default": 0}

@pytest.mark.parametrize(("change", "message"), [
    (_reclass, "replay_methods state is for an exploit class profile that takes a finding"),
    (_read_with_the_body_slot, "the slot {replay.body_encoded} is filled only for a profile whose replay_methods is state"),
    (_two_sends, "a profile whose replay_methods is state sends once: its sends and ordinal inputs are whole numbers from 1 to 1, and it has no controls input"),
    (_no_ordinal, "a profile whose replay_methods is state sends once: its sends and ordinal inputs are whole numbers from 1 to 1, and it has no controls input"),
    (_a_control, "a profile whose replay_methods is state sends once: its sends and ordinal inputs are whole numbers from 1 to 1, and it has no controls input"),
    (_no_body_input, "a profile whose replay_methods is state names exactly one sha256 input, its request body"),
    (_two_body_inputs, "a profile whose replay_methods is state names exactly one sha256 input, its request body"),
    (_proxied, "a profile whose replay_methods is state names no proxy map: it runs on knight-net alone, where a proxied call does not run"),
    (_misnamed, "replay_methods 'write' must be read or state"),
    (_no_body_slot, "a profile whose replay_methods is state passes {replay.body_encoded} in every argument template, so the tool sends the body the hashes bind"),
    (_no_body_slot_in_https, "a profile whose replay_methods is state passes {replay.body_encoded} in every argument template, so the tool sends the body the hashes bind"),
    (_zero_sends, "a profile whose replay_methods is state sends once: its sends and ordinal inputs are whole numbers from 1 to 1, and it has no controls input"),
    (_zero_ordinal, "a profile whose replay_methods is state sends once: its sends and ordinal inputs are whole numbers from 1 to 1, and it has no controls input"),
    (_no_finding, "replay_methods state is for an exploit class profile that takes a finding"),
    (_when_set, "a profile whose replay_methods is state passes no argv_when_set, no --controls or --control-path and no {replay.control_path}, so nothing in it asks for a second request"),
    (_control_flag, "a profile whose replay_methods is state passes no argv_when_set, no --controls or --control-path and no {replay.control_path}, so nothing in it asks for a second request"),
    (_control_slot, "a profile whose replay_methods is state passes no argv_when_set, no --controls or --control-path and no {replay.control_path}, so nothing in it asks for a second request"),
    (_literal_sends, "a profile whose replay_methods is state passes --sends {inputs.sends}, --ordinal {inputs.ordinal}, --body-sha256 {inputs.body} and --content-type {inputs.content_type} in every argument template"),
    (_literal_ordinal, "a profile whose replay_methods is state passes --sends {inputs.sends}, --ordinal {inputs.ordinal}, --body-sha256 {inputs.body} and --content-type {inputs.content_type} in every argument template"),
    (_no_content_type_flag, "a profile whose replay_methods is state passes --sends {inputs.sends}, --ordinal {inputs.ordinal}, --body-sha256 {inputs.body} and --content-type {inputs.content_type} in every argument template"),
    (_big_body, "a profile whose replay_methods is state has a content_type enum input of application/json, application/x-www-form-urlencoded or text/plain, and a body input of at most 8192 bytes"),
    (_fourth_type, "a profile whose replay_methods is state has a content_type enum input of application/json, application/x-www-form-urlencoded or text/plain, and a body input of at most 8192 bytes"),
    (_no_content_type, "a profile whose replay_methods is state has a content_type enum input of application/json, application/x-www-form-urlencoded or text/plain, and a body input of at most 8192 bytes"),
    (_content_type_not_enum, "a profile whose replay_methods is state has a content_type enum input of application/json, application/x-www-form-urlencoded or text/plain, and a body input of at most 8192 bytes"),
])
def test_replay_methods_state_is_refused_on_a_non_exploit_profile(change, message):
    data = copy.deepcopy(profile.load("web", "replay", catalog_profile="send").data)
    profile.validate(copy.deepcopy(data), "web", "replay")
    change(data)
    with pytest.raises(profile.ProfileError) as refused:
        profile.validate(data, "web", "replay")
    assert str(refused.value) == message
    # The request profile, verify class, may not name state either, with or without the body slot.
    if change is _reclass:
        request = copy.deepcopy(profile.load("web", "replay", catalog_profile="request").data)
        request["replay_methods"] = "state"
        with pytest.raises(profile.ProfileError) as refused:
            profile.validate(request, "web", "replay")
        assert str(refused.value) == message


def net_lab(monkeypatch, tmp_path):
    """The lanes daemon's fake and knight-net's as the CI runner stands in for it, with knight-net's rows passing."""
    lanes, net, _ = run_lab._two_daemons(monkeypatch, tmp_path)
    run_lab._net_rows(monkeypatch, macos=False)
    run_lab._ci_marker(monkeypatch, tmp_path, "root")
    return lanes, net


def active_findings(*methods: str, scheme: str = "http", uri: str | None = None) -> dict[str, dict]:
    """The candidates finished ZAP active scans left for one request seen with each of `methods`, written as the run
    loop writes a finished scan, by method; `uri`, when given, is the URL the alert names in place of the report's."""
    from test_verifier import ACTIVE_REPORT, ACTIVE_REPORT_HTTPS

    port = 443 if scheme == "https" else 3000
    sealed.key("lab-001")
    for method in methods:
        report = copy.deepcopy(ACTIVE_REPORT_HTTPS if scheme == "https" else ACTIVE_REPORT)
        report["site"][0]["alerts"][0]["instances"][0]["method"] = method
        if uri is not None:
            report["site"][0]["alerts"][0]["instances"][0]["uri"] = uri
        raw = json.dumps(report).encode()
        alerts = [{"target": "juice-shop.lab.test", **a} for a in parse.zap_json_v1(raw)]
        scanned = {**run_lab.ZAP_ACTIVE, "run_id": f"za-{method.lower()}", "resolved_address": "172.18.0.2",
                   "inputs": {**run_lab.ZAP_ACTIVE["inputs"], "scheme": scheme, "port": port}}
        loop.write_record(loop.Result("done", scanned, evidence_sha256=loop.store_evidence("lab-001", raw), alerts=alerts), {"origin": {"scheme": scheme, "port": port}})
    found = {f["location"]["method"]: f for f in findings.collect("lab-001") if f["found_by"]["profile"] == "active"}
    assert set(found) == set(methods)
    return found


def member(home: Path, body: bytes, name: str | None = None) -> str:
    """Write `body` as an input member under the Knight home and return its pin: its own hash, or `name` for a member
    that does not hash to the name it is kept under."""
    pin = name or hashlib.sha256(body).hexdigest()
    (home / "inputs").mkdir(parents=True, exist_ok=True)
    (home / "inputs" / pin).write_bytes(body)
    return pin


def send_call(finding: dict, pin: str, **inputs) -> dict:
    loc = finding["location"]
    return {**run_lab.REPLAY, "profile": "send", "inputs": {"finding": finding["id"], "scheme": loc["scheme"], "port": loc["port"], "body": pin, **inputs}}


def built(finding: dict, kind: str | None = None, body: bytes = b"") -> str:
    """The hash of the request the harness builds for the finding with this body."""
    loc = finding["location"]
    return findings.request_bytes(loc["method"], loc["path"], findings.host_header(loc["host"], loc["scheme"], loc["port"]), kind, body)[1]


@needs_opa
def test_a_send_call_fills_the_body_slot_from_its_pinned_member_and_the_args_hash_covers_the_body(net_scope, home, tmp_path, monkeypatch):
    net_lab(monkeypatch, tmp_path)
    f = active_findings("POST")["POST"]
    dries = []
    for body, kind in ((b'{"quantity": 1}', "application/json"), (b'{"quantity": 2}', "application/json"), (b'{"quantity": 1}', "text/plain")):
        dry = loop.execute(send_call(f, member(home, body), content_type=kind), *net_scope, dry_run=True)
        assert dry.status == "dry_run", dry.reasons
        said = {flag: dry.argv[dry.argv.index(flag) + 1] for flag in ("--method", "--path", "--body-b64", "--body-sha256", "--content-type", "--sends", "--ordinal")}
        assert said == {"--method": "POST", "--path": f["location"]["path"], "--body-b64": "b64:" + base64.b64encode(body).decode("ascii"),
                        "--body-sha256": hashlib.sha256(body).hexdigest(), "--content-type": kind, "--sends": "1", "--ordinal": "1"}
        # The call's chain entry will name the request with its body: the hash the tool's own send must print.
        assert dry.call["replay_of"] == {"finding": f["id"], "tool": "zap", "profile": "active", "request_sha256": built(f, kind, body)}
        dries.append(dry.call)
    # Another body, or the same body under another content type, is another call to sign; what runs it is the same.
    assert len({call["args_sha256"] for call in dries}) == 3 and len({call["replay_of"]["request_sha256"] for call in dries}) == 3
    assert len({call["exec_sha256"] for call in dries}) == 1


@needs_opa
def test_a_send_call_with_no_member_a_wrong_hash_or_an_oversized_member_is_refused_before_the_gate(net_scope, home, tmp_path, monkeypatch):
    lanes, net = net_lab(monkeypatch, tmp_path)
    f = active_findings("POST")["POST"]
    absent = hashlib.sha256(b"never written").hexdigest()
    wrong = member(home, b"other bytes", name=hashlib.sha256(b"the bytes its name pins").hexdigest())
    over = member(home, b"x" * (findings.REPLAY_BODY_MAX + 1))
    for pin, why in (
        (absent, f"input body: no member file inputs/{absent} under the Knight home for its pinned hash"),
        (wrong, f"input body: the member inputs/{wrong} does not hash to its pinned value"),
        (over, f"input body: the member inputs/{over} is 8193 bytes, larger than its 8192 byte cap"),
    ):
        call = send_call(f, pin)
        # Refused as the request is built, so a dry run, which is what an approval is signed from, is refused too.
        dry = loop.execute(dict(call), *net_scope, dry_run=True)
        assert (dry.status, dry.reasons) == ("refused", [why])
        result = loop.execute(dict(call), *net_scope, allow_rootful=True, reader=loop.replay_reader([call], "lab-001"))
        # The one reason, with no word from the gate beside it: the call never reached it.
        assert (result.status, result.reasons, result.failure_class) == ("refused", [why], "policy")
    assert net.tools == [] and lanes.tools == []
    # A member at the cap is taken.
    at_cap = b"x" * findings.REPLAY_BODY_MAX
    assert loop.execute(send_call(f, member(home, at_cap)), *net_scope, dry_run=True).status == "dry_run"


@needs_opa
def test_a_send_call_on_a_get_finding_is_refused_and_a_request_call_on_a_post_finding_is_refused(net_scope, home, tmp_path, monkeypatch):
    lanes, net = net_lab(monkeypatch, tmp_path)
    found = active_findings("GET", "POST")
    pin = member(home, b'{"quantity": 1}')
    on_get = loop.execute(send_call(found["GET"], pin), *net_scope, dry_run=True)
    assert (on_get.status, on_get.reasons) == (
        "refused", [f"finding {found['GET']['id']} was seen with method GET; only POST, PUT, PATCH and DELETE are replayed by this profile"])
    # The two profiles that resend GET and HEAD refuse the POST finding in the words they always had.
    for name in ("active", "request"):
        call = {**run_lab.REPLAY, "profile": name, "inputs": {"finding": found["POST"]["id"], "scheme": "http", "port": 3000, "sends": 1, "ordinal": 1}}
        on_post = loop.execute(call, *net_scope, dry_run=True)
        assert (on_post.status, on_post.reasons) == ("refused", [f"finding {found['POST']['id']} was seen with method POST; only GET and HEAD are replayed"])
    assert net.tools == [] and lanes.tools == []


@needs_opa
def test_send_is_refused_unsigned_and_off_knight_net_and_runs_signed_on_it(net_scope, verified, home, tmp_path, monkeypatch):
    lanes, net = net_lab(monkeypatch, tmp_path)
    f = active_findings("POST")["POST"]
    body = b'{"quantity": 1}'
    call = send_call(f, member(home, body))
    sha256 = built(f, "application/json", body)
    for fake in (lanes, net):
        fake.answers["replay.send"] = lambda r: run_lab.replies(sha256, sends=1)
    reader = loop.replay_reader([call], "lab-001")
    # With no approval the gate refuses it, in the replay's own words for exploit work, and no tool starts.
    unsigned = loop.execute(dict(call), *net_scope, allow_rootful=True, reader=reader)
    assert (unsigned.status, unsigned.reasons) == ("refused", [NEEDS_OWN_SIGNATURE])
    # Signed under a scope whose web daemon is the lanes daemon: refused by the daemon rule, whatever the signature.
    lanes_signed = approval.sign(loop.execute(dict(call), verified[0], verified[2], dry_run=True).call, "operator-1", verified[1])
    off_net = loop.execute(dict(call), verified[0], verified[2], approval_doc=lanes_signed, allow_rootful=True, reader=reader)
    assert off_net.status == "refused"
    assert "replay/send is exploit class web work, which runs only on knight-net (decision 0020, as amended); the harness reports daemon lanes" in off_net.reasons
    assert net.tools == [] and lanes.tools == []
    # Signed under the scope that names knight-net: the tool runs once, there, with the body in its arguments.
    signed = approval.sign(loop.execute(dict(call), *net_scope, dry_run=True).call, "operator-1", tmp_path / "net.key")
    done = loop.execute(dict(call), *net_scope, approval_doc=signed, allow_rootful=True, reader=reader)
    assert done.status == "done", done.reasons
    assert [r.profile_id for r in net.tools] == ["replay.send"] and lanes.tools == []
    argv = net.tools[0].argv
    assert [argv[argv.index(flag) + 1] for flag in ("--method", "--body-b64", "--body-sha256", "--sends")] == [
        "POST", "b64:" + base64.b64encode(body).decode("ascii"), hashlib.sha256(body).hexdigest(), "1"]
    assert "--proxy" not in argv and "--trust" not in argv
    entry = run_lab._calls()[-1]
    assert entry["status"] == "done" and entry["profile"] == "send" and entry["approval_basis"] == "signed" and entry["isolation_basis"] == "ci_stand_in"
    assert entry["replay_of"] == {"finding": f["id"], "tool": "zap", "profile": "active", "request_sha256": sha256}


@needs_opa
def test_a_send_whose_tool_wrote_another_request_fails_the_call(net_scope, home, tmp_path, monkeypatch):
    lanes, net = net_lab(monkeypatch, tmp_path)
    f = active_findings("POST")["POST"]
    body = b'{"quantity": 1}'
    call = send_call(f, member(home, body))
    # The tool prints the hash of the same request with no body: not the request the harness built and the approval signed.
    net.answers["replay.send"] = lambda r: run_lab.replies(built(f), sends=1)
    signed = approval.sign(loop.execute(dict(call), *net_scope, dry_run=True).call, "operator-1", tmp_path / "net.key")
    result = loop.execute(dict(call), *net_scope, approval_doc=signed, allow_rootful=True, reader=loop.replay_reader([call], "lab-001"))
    assert result.status == "failed" and [r.profile_id for r in net.tools] == ["replay.send"]
    assert result.reasons == ["the replay tool wrote a request other than the one built for this call (send 1); nothing from it is used"]
    assert built(f) != built(f, "application/json", body)


@needs_opa
def test_an_empty_pin_is_accepted_for_a_delete_and_a_bodiless_post(net_scope, home, tmp_path, monkeypatch):
    lanes, net = net_lab(monkeypatch, tmp_path)
    found = active_findings("POST", "DELETE")
    assert member(home, b"") == EMPTY_PIN
    for method in ("POST", "DELETE"):
        call = send_call(found[method], EMPTY_PIN)
        dry = loop.execute(dict(call), *net_scope, dry_run=True)
        assert dry.status == "dry_run", dry.reasons
        # An empty body: the slot is the prefix alone, never an empty argument, and the request has no body and no body header.
        assert dry.argv[dry.argv.index("--body-b64") + 1] == "b64:" and dry.argv[dry.argv.index("--body-sha256") + 1] == EMPTY_PIN
        assert dry.call["replay_of"]["request_sha256"] == built(found[method])
        net.answers["replay.send"] = lambda r, method=method: run_lab.replies(built(found[method]), sends=1)
        signed = approval.sign(dry.call, "operator-1", tmp_path / "net.key")
        done = loop.execute(dict(call), *net_scope, approval_doc=signed, allow_rootful=True, reader=loop.replay_reader([call], "lab-001"))
        assert done.status == "done", done.reasons
        assert net.tools[-1].argv[net.tools[-1].argv.index("--method") + 1] == method
    # A DELETE carries no body: a member that is not empty is refused as the request is built.
    refused = loop.execute(send_call(found["DELETE"], member(home, b'{"quantity": 1}')), *net_scope, dry_run=True)
    assert (refused.status, refused.reasons) == ("refused", ["a request body is sent only with POST, PUT or PATCH"])
    assert [r.profile_id for r in net.tools] == ["replay.send", "replay.send"] and lanes.tools == []


@needs_opa
def test_replay_send_refuses_an_https_origin_before_it_connects(net_scope, home, tmp_path, monkeypatch):
    lanes, net = net_lab(monkeypatch, tmp_path)
    f = active_findings("POST", scheme="https")["POST"]
    assert f["location"]["scheme"] == "https"
    call = send_call(f, member(home, b'{"quantity": 1}'))
    # Refused before the request is built, so the dry run an approval is signed from is refused too.
    dry = loop.execute(dict(call), *net_scope, dry_run=True)
    assert (dry.status, dry.reasons) == ("refused", [NO_HTTPS_SEND])
    result = loop.execute(dict(call), *net_scope, allow_rootful=True, reader=loop.replay_reader([call], "lab-001"))
    assert (result.status, result.reasons) == ("refused", [NO_HTTPS_SEND])
    assert net.tools == [] and lanes.tools == []
    # Before the finding is read and before the body is: a finding the chain never vouched for, with a pin that names no
    # member, gets the same reason and no other.
    unknown = {**call, "inputs": {**call["inputs"], "finding": "F-" + "0" * 24, "body": hashlib.sha256(b"never written").hexdigest()}}
    assert loop.execute(unknown, *net_scope, dry_run=True).reasons == [NO_HTTPS_SEND]


@needs_opa
def test_replay_send_resends_only_a_finding_from_zaps_active_scan(net_scope, home, tmp_path, monkeypatch):
    # Decision 4 of the plan: the send profile resends a finding ZAP's active scan left, and no other. A baseline
    # finding seen with POST is refused as the request is built, before the gate and before the body is read, so its
    # dry run is refused too. Failed before replay_request held the source.
    lanes, net = net_lab(monkeypatch, tmp_path)
    sealed.key("lab-001")
    raw = run_lab.zap_report(("POST", "/api/BasketItems"))
    alerts = [{"target": "juice-shop.lab.test", **a} for a in parse.zap_json_v1(raw)]
    scanned = {**run_lab.ZAP_SCAN, "run_id": "zb-post", "resolved_address": "172.18.0.2"}
    loop.write_record(loop.Result("done", scanned, evidence_sha256=loop.store_evidence("lab-001", raw), alerts=alerts), {"origin": {"scheme": "http", "port": 3000}})
    (baseline,) = [f for f in findings.collect("lab-001") if f["found_by"]["profile"] == "baseline"]
    assert baseline["location"]["method"] == "POST"
    why = f"finding {baseline['id']} was found by zap/baseline; only a finding from ZAP's active scan is resent by this profile"
    call = send_call(baseline, member(home, b'{"quantity": 1}'))
    dry = loop.execute(dict(call), *net_scope, dry_run=True)
    assert (dry.status, dry.reasons) == ("refused", [why])
    result = loop.execute(dict(call), *net_scope, allow_rootful=True, reader=loop.replay_reader([call], "lab-001"))
    assert (result.status, result.reasons, result.failure_class) == ("refused", [why], "policy")
    assert net.tools == [] and lanes.tools == []
    # Before the body is read: with a pin that names no member, the reason is still the source's.
    absent = send_call(baseline, hashlib.sha256(b"never written").hexdigest())
    assert loop.execute(absent, *net_scope, dry_run=True).reasons == [why]


@needs_opa
def test_a_state_profile_whose_bound_catalog_row_lacks_data_change_is_refused(net_scope, home, tmp_path, monkeypatch):
    # The profile file says state and the gate's signed-only rule reads the catalog's
    # data_change. A catalog row that lost the effect is refused at run time, before the dry run returns, so no
    # approval is signed for it and nothing runs. Failed before run._execute held the two together.
    from knight import binding

    lanes, net = net_lab(monkeypatch, tmp_path)
    f = active_findings("POST")["POST"]
    call = send_call(f, member(home, b'{"quantity": 1}'))
    real = binding.members

    def lost(*args, **kwargs):
        bound = real(*args, **kwargs)
        bound["catalog"] = {**bound["catalog"], "profile_never_auto": [e for e in bound["catalog"]["profile_never_auto"] if e != "data_change"]}
        return bound

    monkeypatch.setattr(binding, "members", lost)
    for dry_run in (True, False):
        result = loop.execute(dict(call), *net_scope, dry_run=dry_run, allow_rootful=True, reader=loop.replay_reader([call], "lab-001"))
        assert (result.status, result.reasons) == ("refused", [loop.STATE_WITHOUT_DATA_CHANGE])
    assert net.tools == [] and lanes.tools == []
    assert loop.STATE_WITHOUT_DATA_CHANGE == ("replay.send changes data on its target, and the catalog row bound for this call names no data_change "
                                              "effect, so the gate's signed-only rule would not hold it; the call is refused")


@pytest.mark.parametrize(("method", "state"), [(m, False) for m in ("POST", "PUT", "PATCH", "DELETE")] + [(m, True) for m in ("GET", "HEAD")])
def test_the_tool_sends_a_state_method_only_with_the_send_profiles_state_flag(target, method, state):
    # The image itself refused POST before this slice, and with the four methods among its
    # choices only the harness held the verify profiles to GET and HEAD. Now a state-changing method needs --state,
    # which only the send profile's templates pass, and --state takes no other method. Failed before replay.py read it.
    t = target({"/": OK})
    argv = [a for a in args(t.port, "/", method, sends=1) if a != "--state"] + (["--state"] if state else [])
    said = "replay.py: error: a state-changing method is sent with --state, which only the send profile passes, and --state with no other method"
    assert refused_unsent(run(argv), t) == said


def test_only_the_send_profiles_templates_pass_the_state_flag():
    for name in ("request", "active", "send"):
        prof = profile.load("web", "replay", catalog_profile=name)
        for mode, argv in prof.data["argv_by_profile"].items():
            assert (argv.count("--state") == 1) == (name == "send"), (name, mode)


def _no_state_flag(data: dict) -> None:
    data["argv_by_profile"]["https"] = [a for a in data["argv_by_profile"]["https"] if a != "--state"]


def test_a_state_profile_passes_the_state_flag_and_no_other_profile_does():
    send = copy.deepcopy(profile.load("web", "replay", catalog_profile="send").data)
    _no_state_flag(send)
    with pytest.raises(profile.ProfileError) as refused:
        profile.validate(send, "web", "replay")
    assert str(refused.value) == "a profile whose replay_methods is state passes --state in every argument template, and no other profile passes it"
    request = copy.deepcopy(profile.load("web", "replay", catalog_profile="request").data)
    request["argv_by_profile"]["http"] = [*request["argv_by_profile"]["http"], "--state"]
    with pytest.raises(profile.ProfileError) as refused:
        profile.validate(request, "web", "replay")
    assert str(refused.value) == "a profile whose replay_methods is state passes --state in every argument template, and no other profile passes it"


SPELLED = ("a replay profile passes --state, --burst, --limit, --sends, --ordinal, --controls, --control-path, --body-b64, --body-sha256 and --content-type "
           "whole and as words of their own, never abbreviated or joined to a value with =")
STATE_ONLY = "a profile whose replay_methods is state passes --state in every argument template, and no other profile passes it"
NO_SECOND = ("a profile whose replay_methods is state passes no argv_when_set, no --controls or --control-path and no {replay.control_path}, "
             "so nothing in it asks for a second request")
PAIRS = ("a profile whose replay_methods is state passes --sends {inputs.sends}, --ordinal {inputs.ordinal}, --body-sha256 {inputs.body} and "
         "--content-type {inputs.content_type} in every argument template")


@pytest.mark.parametrize(("name", "change", "message"), [
    ("send", lambda d: d.update(family_args={"6": ["--controls", "1"]}), NO_SECOND),
    ("send", lambda d: d.update(family_args={"6": ["--sends", "3"]}), PAIRS),
    ("send", lambda d: d["argv_by_profile"]["http"].append("--sends=2"), SPELLED),
    ("send", lambda d: d["argv_by_profile"]["https"].extend(["--sen", "3"]), SPELLED),
    ("send", lambda d: d["argv_by_profile"]["http"].extend(["--sends", "3"]), PAIRS),
    ("send", lambda d: d["argv_by_profile"]["http"].append("--state"), STATE_ONLY),
    ("request", lambda d: d.update(family_args={"6": ["--state"]}), STATE_ONLY),
    ("request", lambda d: d["argv_by_profile"]["http"].append("--stat"), SPELLED),
    ("request", lambda d: d["argv_when_set"]["controls"].append("--state"), STATE_ONLY),
    ("active", lambda d: d["argv_by_profile"]["http"].append("--controls=1"), SPELLED),
])
def test_the_replay_flags_are_held_in_every_list_and_every_spelling(name, change, message):
    # The flags that say how many requests go out and with which method are held in family_args too, spelled whole,
    # and given once. Each failed before profile.validate read them so.
    data = copy.deepcopy(profile.load("web", "replay", catalog_profile=name).data)
    profile.validate(copy.deepcopy(data), "web", "replay")
    change(data)
    with pytest.raises(profile.ProfileError) as refused:
        profile.validate(data, "web", "replay")
    assert str(refused.value) == message


# --- A callback token in a request's target ---------------------------------------------------------------------
# A callback token reaches Knight's listener in a request's target. A finding's recorded path is the scanner's text and
# keeps its query, so a path holding a token's one shape (web.CALLBACK_TOKEN, a lowercase UUID), as written or with its
# percent escapes undone once, is refused by findings.request, the one place all three replay profiles pass through,
# before any call is signed: a replay of it, aimed at a name that points at the listener, could carry a scan's token
# there. Each case failed before the refusal.
PLANTED = {"plain": "http%3A%2F%2F172.18.0.9%3A8888%2Fcafecafe-cafe-cafe-cafe-cafecafecafe",  # gitleaks:allow
           "escaped": "cafecafe%2Dcafe%2Dcafe%2Dcafe%2Dcafecafecafe"}  # gitleaks:allow


@needs_opa
@pytest.mark.parametrize("form", sorted(PLANTED))
@pytest.mark.parametrize("profile", ["request", "active", "send"])
def test_a_finding_whose_path_holds_a_callback_tokens_shape_is_replayed_by_no_profile(net_scope, home, tmp_path, monkeypatch, profile, form):
    lanes, net = net_lab(monkeypatch, tmp_path)
    method = "POST" if profile == "send" else "GET"
    f = active_findings(method, uri=f"http://juice-shop.lab.test:3000/rest/products/search?q={PLANTED[form]}")[method]
    if profile == "send":
        call = send_call(f, member(home, b'{"quantity": 1}'))
    else:
        call = {**run_lab.REPLAY, "profile": profile, "inputs": {"finding": f["id"], "scheme": "http", "port": 3000, "sends": 1, "ordinal": 1}}
    result = loop.execute(call, *net_scope, dry_run=True)
    assert (result.status, result.reasons) == ("refused", [
        f"finding {f['id']} has a path that holds the shape of a callback token, so a replay of it could carry a scan's token "
        "to Knight's listener, and it is not replayed"])
    assert net.tools == [] and lanes.tools == []


# --- Race mode -------------------------------------------------------------------
# The race profile sends one recorded state-changing request as a burst of copies, all opened first and released
# together by their last byte, so a single-use action on the target can be seen to take more than one. Each test below
# failed before the burst was built.
RACE_BODY = b'{"code": "lab-one-time"}'


def race_args(port: int, copies: int = 5, *, burst: bool = True, state: bool = True, limit: int | None = 1) -> list[str]:
    """The send profile's arguments for one POST with RACE_BODY, sending `copies` with --burst and --limit `limit` (None:
    no --limit)."""
    argv = body_args(port, "POST", RACE_BODY, path="/api/redeem")
    argv[argv.index("--sends") + 1] = str(copies)
    if not state:
        argv.remove("--state")
    argv = [*argv, "--burst"] if burst else argv
    return argv if limit is None else [*argv, "--limit", str(limit)]


# The tool takes the call's limit, so the argument hash an approval signs binds it.
BURST_LIMIT = "a burst names --limit, the uses the action allows, from 1 to below its --sends copies, and no other run names --limit"


class BurstTarget:
    """A loopback server that keeps each whole request and answers it 200, and counts the connections it accepted, so
    a test can see a refused burst opened none and a burst cut before its release left no request whole."""

    def __init__(self) -> None:
        self.requests: list[bytes] = []
        self.accepted = 0
        lock = threading.Lock()
        outer = self

        class Handler(socketserver.StreamRequestHandler):
            def handle(self) -> None:
                with lock:
                    outer.accepted += 1
                raw = b""
                while True:
                    line = self.rfile.readline(65537)
                    if line == b"":
                        return  # closed before its head was whole: not a request
                    raw += line
                    if line in (b"\r\n", b"\n"):
                        break
                length = next((int(x.split(b":", 1)[1]) for x in raw.split(b"\r\n") if x.lower().startswith(b"content-length:")), 0)
                if length:
                    rest = self.rfile.read(length)
                    if len(rest) < length:
                        return  # the last byte never came: not a whole request
                    raw += rest
                with lock:
                    outer.requests.append(raw)
                try:
                    self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                except OSError:
                    pass

        self.server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def burst_target():
    t = BurstTarget()
    yield t
    t.close()


def test_the_tools_burst_bounds_are_the_parsers():
    r = replay_module()
    assert (r.BURST_MIN, r.BURST_MAX) == (parse.REPLAY_BURST_MIN, parse.REPLAY_BURST_MAX) == (2, 10)
    assert r.BURST_FLAG == profile.BURST_FLAG == "--burst"


@pytest.mark.parametrize(("argv", "message"), [
    (lambda p: [*args(p, "/a", "GET", sends=2), "--burst"], "--burst sends copies of a state-changing request, with --state, and of no other"),
    (lambda p: race_args(p, state=False), "a state-changing method is sent with --state, which only the send profile passes, and --state with no other method"),
    (lambda p: race_args(p, copies=1), "a burst is from 2 to 10 copies, as --sends gives it, with --ordinal 1 and no control"),
    (lambda p: race_args(p, copies=11), "a burst is from 2 to 10 copies, as --sends gives it, with --ordinal 1 and no control"),
    (lambda p: [*race_args(p), "--ordinal", "2"], "a burst is from 2 to 10 copies, as --sends gives it, with --ordinal 1 and no control"),
    (lambda p: [*race_args(p), "--controls", "1", "--control-path", "/api/redeem"], "a burst is from 2 to 10 copies, as --sends gives it, with --ordinal 1 and no control"),
    (lambda p: [*race_args(p), "--proxy", "http://127.0.0.1:9"], "a burst goes straight to the approved address over plain http, never through --proxy or over https"),
    (lambda p: race_args(p, limit=None), BURST_LIMIT),
    (lambda p: race_args(p, limit=0), BURST_LIMIT),
    (lambda p: race_args(p, copies=5, limit=5), BURST_LIMIT),
    (lambda p: [*race_args(p, burst=False, copies=1, limit=None), "--limit", "1"], BURST_LIMIT),
])
def test_a_burst_out_of_its_bounds_is_refused_before_any_connection(burst_target, argv, message):
    proc = run(argv(burst_target.port))
    assert proc.returncode == 2 and proc.stdout == b"", proc.stderr
    assert proc.stderr.decode().splitlines()[-1].endswith(message)
    assert burst_target.accepted == 0


def test_a_burst_over_https_is_refused_before_any_connection(burst_target, tmp_path):
    argv = race_args(burst_target.port)
    argv[argv.index("--scheme") + 1] = "https"
    trust = tmp_path / "trust.pem"
    trust.write_text("")
    proc = run([*argv, "--trust", str(trust)])
    assert proc.returncode == 2 and proc.stderr.decode().splitlines()[-1].endswith(
        "a burst goes straight to the approved address over plain http, never through --proxy or over https")
    assert burst_target.accepted == 0


def test_a_burst_sends_the_send_profiles_request_as_every_copy_and_prints_one_line_per_copy(burst_target):
    proc = run(race_args(burst_target.port, copies=5))
    assert proc.returncode == 0, proc.stderr
    sent, sha256 = findings.request_bytes("POST", "/api/redeem", f"juice-shop.lab.test:{burst_target.port}", "application/json", RACE_BODY)
    # Five whole requests, each the send profile's bytes exactly.
    assert burst_target.requests == [sent] * 5
    lines = [json.loads(x) for x in proc.stdout.decode().splitlines()]
    assert [x["send"] for x in lines] == [1, 2, 3, 4, 5]
    assert {x["request_sha256"] for x in lines} == {sha256} and {x["status"] for x in lines} == {200}
    assert all("error" not in x and "control" not in x for x in lines)
    # The lines are the race parser's input as they stand.
    assert [r["send"] for r in parse.parse("replay_burst_v1", proc.stdout)] == [1, 2, 3, 4, 5]


def test_a_burst_opens_every_connection_then_writes_all_but_the_last_byte_then_releases(burst_target, monkeypatch, capsys):
    # The order of the tool's own socket calls, logged in the process: every connect, then every copy but its last
    # byte, then every last byte, one loop each. A server cannot see this order, since its kernel accepts connections
    # before its threads read them.
    r = replay_module()
    real = r.socket.create_connection
    log: list[tuple[str, int]] = []

    class Logged:
        def __init__(self, sock, n):
            self._sock, self._n = sock, n

        def sendall(self, data):
            log.append(("write", len(data)))
            return self._sock.sendall(data)

        def __getattr__(self, name):
            return getattr(self._sock, name)

    def connect(address, timeout=None, *rest):
        log.append(("connect", 0))
        return Logged(real(address, timeout, *rest), len(log))

    monkeypatch.setattr(r.socket, "create_connection", connect)
    assert r.main(race_args(burst_target.port, copies=5)) == 0
    size = len(findings.request_bytes("POST", "/api/redeem", f"juice-shop.lab.test:{burst_target.port}", "application/json", RACE_BODY)[0])
    assert log == [("connect", 0)] * 5 + [("write", size - 1)] * 5 + [("write", 1)] * 5
    assert len([json.loads(x) for x in capsys.readouterr().out.splitlines()]) == 5


def test_a_burst_that_cannot_open_every_connection_sends_no_copy(burst_target, monkeypatch, capsys):
    r = replay_module()
    real = r.socket.create_connection
    opened: list[int] = []

    def third_fails(address, timeout=None, *rest):
        opened.append(1)
        if len(opened) == 3:
            raise ConnectionRefusedError("refused for the test")
        return real(address, timeout, *rest)

    monkeypatch.setattr(r.socket, "create_connection", third_fails)
    assert r.main(race_args(burst_target.port, copies=5)) == 0
    lines = [json.loads(x) for x in capsys.readouterr().out.splitlines()]
    # Every copy is reported, none with a request hash: no byte of the request went out on any connection.
    assert [x["send"] for x in lines] == [1, 2, 3, 4, 5]
    assert all(x["request_sha256"] is None and x["status"] is None and "error" in x for x in lines)
    time.sleep(0.2)
    assert burst_target.requests == []


def test_the_race_profile_is_exploit_class_with_data_change_and_bursts_from_two_to_ten():
    prof = profile.load("web", "replay", catalog_profile="race")
    data = prof.data
    assert (data["id"], data["class"], prof.replay_methods, data["parser"], data["build"], data["seccomp"]) == (
        "replay.race", "exploit", "state", "replay_burst_v1", "replay", "replay")
    assert data["inputs"]["sends"] == {"type": "int", "min": 2, "max": 10, "default": 5}
    assert data["inputs"]["limit"] == {"type": "int", "min": 1, "max": 9, "default": 1}
    assert data["inputs"]["ordinal"] == {"type": "int", "min": 1, "max": 1, "default": 1}
    assert "proxy" not in data and data["estimate"] == {"requests_at_most": "sends"}
    for argv in data["argv_by_profile"].values():
        assert argv.count("--burst") == 1 and argv.count("--state") == 1
    # The send profile does not burst.
    send = profile.load("web", "replay", catalog_profile="send").data
    assert all("--burst" not in argv for argv in send["argv_by_profile"].values())
    entry = yaml.safe_load((ROOT / "catalog" / "tools.yaml").read_text())["catalog"]["tools"]["replay"]
    assert entry["profiles"]["race"] == "exploit" and entry["profile_never_auto"]["race"] == ["data_change"]
    assert "race" in entry["single_port"]


def _burst_on_send(data: dict) -> None:
    for argv in data["argv_by_profile"].values():
        argv.append("--burst")


def _no_burst_flag(data: dict) -> None:
    for argv in data["argv_by_profile"].values():
        argv.remove("--burst")


def _eleven(data: dict) -> None:
    data["inputs"]["sends"]["max"] = 11


def _one_copy(data: dict) -> None:
    data["inputs"]["sends"]["min"] = 1


def _no_limit(data: dict) -> None:
    del data["inputs"]["limit"]
    _no_limit_flag(data)


def _no_limit_flag(data: dict) -> None:
    for argv in data["argv_by_profile"].values():
        at = argv.index("--limit")
        del argv[at:at + 2]


def _limit_literal(data: dict) -> None:
    for argv in data["argv_by_profile"].values():
        argv[argv.index("--limit") + 1] = "1"


def _limit_on_send(data: dict) -> None:
    for argv in data["argv_by_profile"].values():
        argv += ["--limit", "1"]


LIMIT_RULE = ("a profile that passes --burst passes --limit {inputs.limit} once in every argument template, and no other profile "
              "passes --limit, so args_sha256 binds the limit an approval covers")


def _limit_reaches_the_burst(data: dict) -> None:
    data["inputs"]["limit"]["max"] = 10


def _burst_twice(data: dict) -> None:
    for argv in data["argv_by_profile"].values():
        argv.append("--burst")


BURST_RULE = ("a profile whose replay_methods is state and that passes --burst sends from 2 to 10 copies: its sends input is "
              "a whole number from at least 2 to at most 10, its ordinal from 1 to 1, and its limit input a whole number from "
              "1 to below its sends")


@pytest.mark.parametrize(("name", "change", "message"), [
    ("send", _burst_on_send, BURST_RULE),
    ("race", _no_burst_flag, "a profile whose replay_methods is state sends once: its sends and ordinal inputs are whole numbers from 1 to 1, and it has no controls input"),
    ("race", _eleven, BURST_RULE),
    ("race", _one_copy, BURST_RULE),
    ("race", _no_limit, BURST_RULE),
    ("race", _limit_reaches_the_burst, BURST_RULE),
    ("race", _burst_twice, "a profile whose replay_methods is state passes --burst once in every argument template or in none, and no other profile passes it"),
    ("request", _burst_on_send, "a profile whose replay_methods is state passes --burst once in every argument template or in none, and no other profile passes it"),
    ("race", _no_limit_flag, LIMIT_RULE),
    ("race", _limit_literal, LIMIT_RULE),
    ("send", _limit_on_send, LIMIT_RULE),
    ("request", _limit_on_send, LIMIT_RULE),
])
def test_only_a_state_profile_that_sends_two_to_ten_copies_passes_the_burst_flag(name, change, message):
    data = copy.deepcopy(profile.load("web", "replay", catalog_profile=name).data)
    profile.validate(copy.deepcopy(data), "web", "replay")
    change(data)
    with pytest.raises(profile.ProfileError) as refused:
        profile.validate(data, "web", "replay")
    assert str(refused.value) == message


def race_call(finding: dict, pin: str, **inputs) -> dict:
    return {**send_call(finding, pin), "profile": "race", "inputs": {**send_call(finding, pin)["inputs"], **inputs}}


@needs_opa
def test_a_race_call_builds_the_send_profiles_request_and_asks_for_its_burst(net_scope, home, tmp_path, monkeypatch):
    net_lab(monkeypatch, tmp_path)
    f = active_findings("POST")["POST"]
    pin = member(home, RACE_BODY)
    dry = loop.execute(race_call(f, pin), *net_scope, dry_run=True)
    assert dry.status == "dry_run", dry.reasons
    argv = dry.argv
    assert argv[argv.index("--sends") + 1] == "5" and argv.count("--burst") == 1 and argv[argv.index("--ordinal") + 1] == "1"
    # The request is the one a send call builds for the same finding and body, so the hash its copies print is that one.
    send = loop.execute(send_call(f, pin), *net_scope, dry_run=True)
    assert dry.call["replay_of"] == send.call["replay_of"] == {
        "finding": f["id"], "tool": "zap", "profile": "active", "request_sha256": built(f, "application/json", RACE_BODY)}
    assert dry.call["exec_sha256"] != send.call["exec_sha256"]
    # Another burst size or limit is another call to sign.
    other = loop.execute(race_call(f, pin, sends=3, limit=2), *net_scope, dry_run=True)
    assert other.status == "dry_run" and other.call["args_sha256"] != dry.call["args_sha256"]
    # The limit alone is in the argument hash too, so an approval of limit 1 does not cover
    # limit 4. Failed before: the template passed no limit, and both calls had one argument hash.
    four = loop.execute(race_call(f, pin, limit=4), *net_scope, dry_run=True)
    assert four.status == "dry_run" and four.call["args_sha256"] != dry.call["args_sha256"]
    assert argv[argv.index("--limit") + 1] == "1" and four.argv[four.argv.index("--limit") + 1] == "4"


@needs_opa
def test_a_race_call_above_the_scopes_rate_or_with_its_limit_at_its_burst_is_refused_before_the_gate(net_scope, home, tmp_path, monkeypatch):
    lanes, net = net_lab(monkeypatch, tmp_path)
    f = active_findings("POST")["POST"]
    pin = member(home, RACE_BODY)
    scope_doc, public = net_scope
    slow = {**scope_doc, "limits": {**(scope_doc.get("limits") or {}), "requests_per_second_per_target": 4}}
    above = loop.execute(race_call(f, pin, sends=5), slow, public, dry_run=True)
    assert (above.status, above.reasons) == ("refused", [
        "this race call sends 5 copies at once, more than the 4 requests a second the signed scope allows to one target "
        "(limits.requests_per_second_per_target); ask for 4 copies or fewer"])
    assert loop.execute(race_call(f, pin, sends=4), slow, public, dry_run=True).status == "dry_run"
    at_burst = loop.execute(race_call(f, pin, sends=3, limit=3), *net_scope, dry_run=True)
    assert (at_burst.status, at_burst.reasons) == ("refused", [
        "this race call allows 3 uses and sends 3 copies, so no count of successes could show a race; its limit must be below its copies"])
    assert net.tools == [] and lanes.tools == []


@needs_opa
def test_a_race_is_refused_unsigned_and_runs_signed_on_knight_net_with_one_record_per_copy(net_scope, home, tmp_path, monkeypatch):
    lanes, net = net_lab(monkeypatch, tmp_path)
    f = active_findings("POST")["POST"]
    call = race_call(f, member(home, RACE_BODY))
    sha256 = built(f, "application/json", RACE_BODY)
    net.answers["replay.race"] = lambda r: run_lab.replies(sha256, sends=5)
    reader = loop.replay_reader([call], "lab-001")
    unsigned = loop.execute(dict(call), *net_scope, allow_rootful=True, reader=reader)
    assert (unsigned.status, unsigned.reasons) == ("refused", [NEEDS_OWN_SIGNATURE])
    assert net.tools == []
    signed = approval.sign(loop.execute(dict(call), *net_scope, dry_run=True).call, "operator-1", tmp_path / "net.key")
    done = loop.execute(dict(call), *net_scope, approval_doc=signed, allow_rootful=True, reader=reader)
    assert done.status == "done", done.reasons
    assert [t.profile_id for t in net.tools] == ["replay.race"] and lanes.tools == []
    assert [r["send"] for r in done.responses] == [1, 2, 3, 4, 5]
    started = [e for e in audit.read("lab-001") if e["kind"] == "call_started"][-1]["data"]["change"]
    assert started["burst"] == 5 and started["profile"] == "race" and started["request_sha256"] == sha256
    # The closing entry's outcome is the burst's, with the copies that went out and each
    # copy's status, where it had described one copy. Failed before: it held sent, status and replied alone.
    outcomes = [e["data"]["change_outcome"] for e in audit.read("lab-001") if e["kind"] == "call" and "change_outcome" in e["data"]]
    statuses = [r["status"] for r in done.responses]
    assert outcomes[-1] == {"sent": True, "status": statuses[0], "replied": True, "copies_sent": 5, "statuses": statuses} and len(statuses) == 5
    # Fewer copies than the call asked for fail it, as a replay's miscount does.
    net.answers["replay.race"] = lambda r: run_lab.replies(sha256, sends=4)
    short = loop.execute(dict(call), *net_scope, approval_doc=approval.sign(loop.execute(dict(call), *net_scope, dry_run=True).call, "operator-1", tmp_path / "net.key"),
                         allow_rootful=True, reader=reader)
    assert short.status == "failed" and short.reasons == [
        "the replay tool printed 4 replies and 0 control replies, and this call was built for 5 sends and 0 control sends; nothing from it is used"]
    # Nothing from a miscounted burst is used, its count included: the outcome says Knight cannot tell (treat as changed).
    outcomes = [e["data"]["change_outcome"] for e in audit.read("lab-001") if e["kind"] == "call" and "change_outcome" in e["data"]]
    assert outcomes[-1] == {"sent": None, "status": None, "replied": False, "copies_sent": None, "statuses": None}


# --- The lab's two single-use redeem actions, as the race tool and the race judge see them ------
# The test below failed before the change: apishop had no redeem route, so every copy got 404, a status no race row names.

def apishop_server():
    """lab/apishop/server.py, loaded fresh (its used codes are the module's), and served on a loopback port."""
    spec = importlib.util.spec_from_file_location("apishop_for_the_race", ROOT / "lab" / "apishop" / "server.py")
    mod = importlib.util.module_from_spec(spec)
    before, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = before
    server = ThreadingHTTPServer(("127.0.0.1", 0), mod.Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return mod, server


@pytest.mark.parametrize(("row", "result", "took"), [("coupon_redeem", "reproduced", None), ("gift_card_redeem", "not_reproduced", 1)])
def test_the_tools_burst_on_the_labs_redeem_actions_is_a_race_on_the_weak_one_and_dropped_on_the_guarded_one(row, result, took):
    # The real tool, the real fixture over loopback, the real parser and the real judge: a burst of five copies of one
    # redeem request with limit 1. The weak action lets more than one copy take the code's use; the guarded one lets one.
    key = {r["row"]: r for r in yaml.safe_load((ROOT / "lab" / "answers" / "api.yaml").read_text())["race"]}[row]
    mod, server = apishop_server()
    try:
        port = server.server_address[1]
        host, body = f"{mod.HOST}:{port}", json.dumps({key["input"]: key["codes"][0]}).encode()
        argv = body_args(port, key["method"], body, path=key["path"], host=host, target=mod.HOST)
        argv[argv.index("--sends") + 1] = "5"
        proc = run([*argv, "--burst", "--limit", "1"])
        assert proc.returncode == 0, proc.stderr
        _, sha256 = findings.request_bytes(key["method"], key["path"], host, "application/json", body)
        finding = {"location": {"scheme": "http", "method": key["method"], "path": key["path"]}}
        records = parse.parse("replay_burst_v1", proc.stdout)
        verdict = web.judge_race(finding, records, copies=5, limit=1, request_sha256=sha256)
        assert verdict.result == result, verdict.reason
        assert (verdict.successes == took) if took else (verdict.successes >= 2), verdict.reason
        # The code is spent: the same burst again finds no use to take, which the judge leaves a candidate.
        again = web.judge_race(finding, parse.parse("replay_burst_v1", run([*argv, "--burst", "--limit", "1"]).stdout), copies=5, limit=1, request_sha256=sha256)
        assert (again.result, again.successes) == ("inconclusive", 0), again.reason
        # A burst naming a code the shop did not make is not judged either way: 200 without the row's marker.
        other = json.dumps({key["input"]: "no-such-code"}).encode()
        argv = body_args(port, key["method"], other, path=key["path"], host=host, target=mod.HOST)
        argv[argv.index("--sends") + 1] = "5"
        _, other_sha256 = findings.request_bytes(key["method"], key["path"], host, "application/json", other)
        unknown = web.judge_race(finding, parse.parse("replay_burst_v1", run([*argv, "--burst", "--limit", "1"]).stdout), copies=5, limit=1, request_sha256=other_sha256)
        assert unknown.result == "inconclusive" and "names neither as a success nor as a refusal" in unknown.reason
    finally:
        server.shutdown()
        server.server_close()


# --- The live race test's own helpers, rehearsed against the fake daemons ----------------------
# The live test (tests/test_m3b_state_change.py, tests 6 to 8) needs the lab and knight-net. This runs its helpers, the
# hand built finding, the call, the scope with apishop as a target and the reading of the sealed replies, through the
# run loop with knight-net's daemon faked, and hands that fake what the real fixture answered the real tool's burst
# over loopback, so a slip in a helper is found without a lab. It failed before the helpers were written.

@needs_opa
@pytest.mark.parametrize(("row", "result"), [("coupon_redeem", "reproduced"), ("gift_card_redeem", "not_reproduced")])
def test_the_live_race_tests_helpers_build_a_call_the_loop_runs_and_replies_the_judge_reads(row, result, home, tmp_path, monkeypatch):
    import test_m3b_state_change as live

    _lanes, net = net_lab(monkeypatch, tmp_path)
    eng, key = "lab-001", live.REDEEMS[row]
    # The fake daemons know Juice Shop's name alone; apishop gets an address on knight-net's as the lab gives it one.
    net.names[live.API_HOST] = "172.18.0.9"
    # The scope as the live test signs it, here by hand: knight-net, apishop beside Juice Shop, ten requests a second.
    doc = yaml.safe_load(run_lab.EXAMPLE.read_text())
    doc["scope"].update(web_daemon="knight-net", targets=[live.TARGET, live.API_HOST], limits={"requests_per_second_per_target": 10})
    path, private, public = tmp_path / "race.yaml", tmp_path / "race.key", tmp_path / "race.pub"
    path.write_text(yaml.safe_dump(doc))
    scope.generate_key(private, public)
    scope.sign(path, private)
    verified = scope.verify(path, public)
    found, pin = live.seed_redeem(eng, verified, key, key["codes"][0])
    call = json.loads(live.race_call(tmp_path, eng, "race-1", found, pin).read_text())
    dry = loop.execute(dict(call), verified, public, dry_run=True)
    assert dry.status == "dry_run", dry.reasons
    assert dry.call["replay_of"] == {"finding": found["id"], "tool": "zap", "profile": "active",
                                     "request_sha256": built(found, "application/json", json.dumps({key["input"]: key["codes"][0]}).encode())}
    assert dry.argv[dry.argv.index("--path") + 1] == key["path"] and dry.argv[dry.argv.index("--sends") + 1] == "5"
    # What the real fixture answers the real tool's burst of that body, over loopback. The tool holds its Host header
    # to the port it dials, so its lines carry the loopback request's hash; each line is restamped with the hash of
    # the request this call signs, which differs in the Host header alone. The statuses and bodies are the fixture's.
    mod, server = apishop_server()
    try:
        port = server.server_address[1]
        argv = body_args(port, key["method"], json.dumps({key["input"]: key["codes"][0]}).encode(), path=key["path"],
                         host=f"{mod.HOST}:{port}", target=mod.HOST)
        argv[argv.index("--sends") + 1] = "5"
        printed = run([*argv, "--burst", "--limit", "1"])
        assert printed.returncode == 0, printed.stderr
    finally:
        server.shutdown()
        server.server_close()
    lines = [json.loads(line) for line in printed.stdout.decode().splitlines()]
    assert len({line["request_sha256"] for line in lines}) == 1 and len(lines) == 5
    stamped = b"".join(json.dumps({**line, "request_sha256": dry.call["replay_of"]["request_sha256"]}).encode() + b"\n" for line in lines)
    net.answers["replay.race"] = lambda r: stamped
    reader = loop.replay_reader([call], eng)
    signed = approval.sign(dry.call, "operator-1", private)
    done = loop.execute(dict(call), verified, public, approval_doc=signed, allow_rootful=True, reader=reader)
    assert done.status == "done", done.reasons
    replies = live.replies_of(eng, "race-1")
    assert [r["send"] for r in replies] == [1, 2, 3, 4, 5]
    (logged,) = live.changes(eng)
    assert logged["change"]["burst"] == 5 and logged["outcome"]["copies_sent"] == 5 and logged["outcome"]["statuses"] == [r["status"] for r in replies]
    verdict = web.judge_race(found, replies, copies=5, limit=1, request_sha256=logged["change"]["request_sha256"])
    assert verdict.result == result, verdict.reason
    # The words the live test waits for are the run loop's own.
    slow = loop.execute(dict(call), {**verified, "limits": {"requests_per_second_per_target": 4}}, public, dry_run=True)
    assert (slow.status, slow.reasons) == ("refused", [live.ABOVE_THE_RATE])
    unsigned = loop.execute(dict(call, run_id="race-2"), verified, public, allow_rootful=True, reader=reader)
    assert (unsigned.status, unsigned.reasons) == ("refused", [live.RACE_NEEDS_OWN_SIGNATURE])
