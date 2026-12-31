"""The real subfinder behind the real egress proxy, asking a stand-in of the test's own on the internal lab network.

No outside service is asked. The stand-in speaks TLS on port 443 as the one service each test names, with a certificate of an
authority made here, and answers in the shape subfinder's source reads from that service. It writes down each request line.

Each call goes through container.Docker.run with the shipped profile, its image and an egress.Launch, so the guard, the proxy
and the program start in Knight's own order with Knight's own flags. The road before and after it (the gate, the owner's
proof, the lock, the audit chain) is held by tests/test_osint.py: the gate refuses every private address as a destination,
so a whole `knight osint run` can never be pointed at the lab.
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

import livelab
from livelab import lab_tools  # noqa: F401 - the installed tools in each live lab test's home
from knight import container, daemons, egress, images, lab, osint, osint_parse, profile, run, services, tools

pytestmark = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running and the lab up",
)

PYTHON = "/usr/local/bin/python"
DOMAIN = "example.com"
READY_SECONDS = 20

# The stand-in: its certificate, key and answers come in one environment variable; each request line goes to /tmp/seen.
STANDIN = """\
import http.server, json, os, ssl

told = json.loads(os.environ["TOLD"])


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        with open("/tmp/seen", "a") as f:
            f.write(json.dumps([self.headers.get("Host"), self.path]) + "\\n")
        status, body = told["answers"].get(self.path, [404, ""])
        self.send_response(status)
        self.send_header("Content-Length", str(len(body.encode())))
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *a):
        pass


with open("/tmp/pair.pem", "w") as f:
    f.write(told["pair"])
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain("/tmp/pair.pem")
server = http.server.ThreadingHTTPServer(("0.0.0.0", 443), Handler)
server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
open("/tmp/listening", "w").close()
server.serve_forever()
"""


def pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def authority(host: str) -> tuple[bytes, str]:
    """A throwaway authority's certificate, and the pair it signs for `host`: certificate and key in one PEM text."""
    now = datetime.now(UTC)

    def made(name: str, key: ec.EllipticCurvePrivateKey, issuer: x509.Name | None, by: ec.EllipticCurvePrivateKey, ca: bool) -> x509.Certificate:
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        built = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer or subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
                 .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(hours=1))
                 .add_extension(x509.BasicConstraints(ca=ca, path_length=0 if ca else None), critical=True)
                 .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
                 .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(by.public_key()), critical=False)
                 .add_extension(x509.KeyUsage(digital_signature=not ca, content_commitment=False, key_encipherment=False, data_encipherment=False, key_agreement=False,
                                              key_cert_sign=ca, crl_sign=ca, encipher_only=False, decipher_only=False), critical=True))
        if not ca:
            built = built.add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
        return built.sign(by, hashes.SHA256())

    root_key, leaf_key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    root = made("knight live test", root_key, None, root_key, ca=True)
    leaf = made(host, leaf_key, root.subject, root_key, ca=False)
    key = leaf_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return pem(root), (pem(leaf) + key).decode()


@dataclass(frozen=True)
class Standin:
    name: str
    address: str
    host: str
    trust: bytes

    def seen(self) -> list[list[str]]:
        out = livelab.docker("exec", self.name, PYTHON, "-c", "import os\nif os.path.exists('/tmp/seen'):\n    print(open('/tmp/seen').read(), end='')", timeout=30)
        assert out.returncode == 0, f"what the stand-in heard could not be read: {out.stderr.strip()[-300:]}"
        return [json.loads(line) for line in out.stdout.splitlines()]


def _docker(*args: str) -> str:
    out = livelab.docker(*args)
    assert out.returncode == 0, f"docker {args[0]} failed: {out.stderr.strip()[-300:]}"
    return out.stdout


@pytest.fixture
def standin() -> Iterator[Callable[..., Standin]]:
    """Starts a stand-in for one service with the answers a test gives, by path; each is taken away at the end."""
    lab.up()
    names: list[str] = []
    python = images.ensure("osint", daemon=daemons.lanes(), engagement=livelab.engagement("standin"))

    def start(service: str, answers: dict[str, tuple[int, str]]) -> Standin:
        [host] = tools.catalog()["subfinder"]["osint"]["services"][service]["hosts"]
        trust, pair = authority(host)
        name = f"knight-test-subfinder-{secrets.token_hex(4)}"
        names.append(name)
        _docker("run", "-d", "--name", name, "--network", lab.NETWORK, "--cap-drop", "ALL", "--user", "65534:65534", "--read-only", "--tmpfs", "/tmp",
                "--sysctl", "net.ipv4.ip_unprivileged_port_start=0", "--env", f"TOLD={json.dumps({'pair': pair, 'answers': answers})}", "--entrypoint", PYTHON, python, "-c", STANDIN)
        end = time.monotonic() + READY_SECONDS
        while livelab.docker("exec", name, PYTHON, "-c", "import os, sys\nsys.exit(0 if os.path.exists('/tmp/listening') else 3)", timeout=30).returncode != 0:
            assert time.monotonic() < end, f"the stand-in did not listen within {READY_SECONDS} seconds"
            time.sleep(0.5)
        address = _docker("inspect", "--format", f'{{{{ (index .NetworkSettings.Networks "{lab.NETWORK}").IPAddress }}}}', name).strip()
        assert address, f"the stand-in holds no address on {lab.NETWORK}"
        return Standin(name, address, host, trust)

    try:
        yield start
    finally:
        for name in names:
            livelab.docker("rm", "-f", name)


def asked(service: str, there: Standin, *, trust: bytes | None = None, forms: tuple[str, ...] | None = None) -> tuple[container.Outcome, list[str]]:
    """One call of the shipped profile to `there` as `service`: its outcome, and the names Knight's parser keeps of what it printed."""
    box, eng = container.Docker(daemons.lanes()), livelab.engagement("subfinder")
    prof = profile.load("osint", "subfinder")
    name, call = f"knight-test-subfinder-{secrets.token_hex(6)}", secrets.token_hex(16)
    deadline = datetime.now(UTC) + timedelta(minutes=5)
    until = deadline + timedelta(seconds=120)
    caps = prof.proxy
    assert caps is not None
    spec = egress.Spec(there.host, there.address, 443, caps["max_exchanges"], caps["max_log_bytes"], caps["max_body"], caps["max_reply"], until=int(until.timestamp()), scheme="https",
                       forms=services.questions("subfinder", service, DOMAIN) if forms is None else forms, interval=0.2)
    launch = egress.Launch(spec, egress.issue(eng, call, there.host, until), there.trust if trust is None else trust, images.ensure("egress", daemon=box.daemon, engagement=eng))
    argv = prof.argv({}, {"subject": DOMAIN, "subject_kind": "domain", profile.SERVICE_SLOT: tools.catalog()["subfinder"]["osint"]["asks"][service], **run.PROXY_SLOTS})
    isolation = container.Isolation(lab.NETWORK, "subfinder-live", eng, "osint", allowed=there.address, port=443, guard_image=box.guard_image(eng), holder_image=box.holder_image(eng),
                                    call_id=call, attempt=1, deadline=deadline, until=until)
    try:
        outcome = box.run(prof, argv, box.image(prof, eng), isolation, name=name, timeout=prof.timeout_seconds, egress=launch)
    finally:
        livelab.docker("rm", "-f", name, f"{name}-egress", f"{name}-guard", f"{name}-holder")
    assert outcome.proc is not None and outcome.egress is not None and not outcome.unstopped, f"the program never ran: {outcome.stopped}"
    assert outcome.egress.complete and not outcome.egress.garbled, outcome.egress
    print(outcome.proc.stderr[-1500:])
    # Standard output holds the names' own lines and nothing else, though the program is not told to be silent.
    assert all(set(json.loads(line)) >= {"host", "input", "source"} for line in outcome.proc.stdout.splitlines()), outcome.proc.stdout[:500]
    read = osint_parse.subfinder_jsonl_v1(outcome.proc.stdout, DOMAIN, osint_parse.Redactor(b"0" * 32, "redact"))
    return outcome, sorted(fact["value"] for fact in read["facts"])


def test_one_page_of_names_comes_back_and_the_service_heard_the_one_question(standin) -> None:
    there = standin("hackertarget", {f"/hostsearch/?q={DOMAIN}": (200, "www.example.com,192.0.2.10\nmail.example.com,192.0.2.11\nwww.example.net,192.0.2.12\n")})
    outcome, names = asked("hackertarget", there)
    assert names == ["mail.example.com", "www.example.com"] and outcome.proc.returncode == 0
    assert there.seen() == [["api.hackertarget.com", f"/hostsearch/?q={DOMAIN}"]]
    assert outcome.egress.exchanges == 1 and outcome.egress.refused == {}


def test_a_second_page_is_asked_for_when_the_first_is_full(standin) -> None:
    """The archive's page holds a hundred results, and a shorter one is the last."""
    rows = [{"url": f"https://h{n}.example.com/", "final_url": f"https://h{n}.example.com/"} for n in range(101)]
    page = "/api/v1/search/smql?limit=100&page={}&q=domain%3A%2A.example.com"
    there = standin("scanmalware", {
        "/api/v1/ct/dns/example.com?subdomain_limit=5000": (200, json.dumps({"subdomains": ["ct.example.com"], "subdomains_truncated": False})),
        page.format(1): (200, json.dumps({"results": rows[:100]})), page.format(2): (200, json.dumps({"results": rows[100:]})),
        "/api/v1/hosts/example.com?subdomains_only=true": (200, json.dumps({"subdomains": ["seen.example.com"], "truncated": {}}))})
    outcome, names = asked("scanmalware", there)
    assert names == sorted(["ct.example.com", "seen.example.com", *(f"h{n}.example.com" for n in range(101))])
    assert outcome.egress.exchanges == 4 and outcome.egress.refused == {} and {path for _, path in there.seen()} >= {page.format(1), page.format(2)}


def test_crtsh_is_asked_over_https_though_the_program_tries_its_database_first(standin) -> None:
    """For this one service subfinder first opens a connection of its own to crt.sh's database, past the proxy. The guard lets
    nothing out but the proxy, so it counts one error, as Knight expects of it (osint.ALWAYS_FAILED), and then asks the listed question."""
    question = f"/?q=%25.{DOMAIN}&output=json"
    there = standin("crtsh", {question: (200, json.dumps([{"id": 1, "name_value": "www.example.com\n*.dev.example.com"}]))})
    began = time.monotonic()
    outcome, names = asked("crtsh", there)
    took = time.monotonic() - began
    assert names == ["dev.example.com", "www.example.com"] and outcome.proc.returncode == 0
    assert there.seen() == [["crt.sh", question]]
    assert osint.own_errors(outcome.proc.stderr, "crtsh") == osint.ALWAYS_FAILED["crtsh"] == 1, outcome.proc.stderr[-1500:]
    assert took < profile.load("osint", "subfinder").timeout_seconds, f"the database's wait took the whole call: {took:.0f} s"


def test_a_429_ends_the_program_well_and_the_proxys_report_says_what_it_does_not(standin) -> None:
    """subfinder exits 0 on it, so its own exit reads as a domain with no names: Knight goes by the proxy's report."""
    there = standin("hackertarget", {f"/hostsearch/?q={DOMAIN}": (429, "")})
    outcome, names = asked("hackertarget", there)
    assert (names, outcome.proc.returncode) == ([], 0)
    assert len(there.seen()) >= 1 and outcome.egress.statuses.get("4xx") == outcome.egress.exchanges, outcome.egress


def test_a_question_off_the_list_never_leaves(standin) -> None:
    there = standin("hackertarget", {f"/hostsearch/?q={DOMAIN}": (200, "www.example.com,192.0.2.10\n")})
    outcome, names = asked("hackertarget", there, forms=("/another/question",))
    assert names == [] and there.seen() == []
    assert outcome.egress.refused.get("form", 0) >= 1 and outcome.egress.exchanges == 0, outcome.egress


def test_a_service_whose_certificate_nobody_vouches_for_hears_nothing(standin) -> None:
    """subfinder checks no certificate at all, so the proxy's check is the only one."""
    there = standin("hackertarget", {f"/hostsearch/?q={DOMAIN}": (200, "www.example.com,192.0.2.10\n")})
    outcome, names = asked("hackertarget", there, trust=authority("somebody.example")[0])
    assert names == [] and there.seen() == []
    assert outcome.egress.refused.get("certificate", 0) >= 1, outcome.egress
