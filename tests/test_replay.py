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
from knight import findings, profile, records
from knight.verify import web
from knight import run as loop  # run() below starts the tool as a process
from test_run import FakeDocker, docker, home, only_docker, verified, zap_findings  # noqa: F401 - fixtures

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
    {"--method": "POST"}, {"--method": "get"}, {"--scheme": "ftp"}, {"--address": "juice-shop.lab.test"},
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
