"""The real dnsx behind the real egress proxy, asking a stand-in resolver of the test's own on the internal lab network.

No public resolver is asked. The stand-in speaks TLS on port 443 as the one resolver each test names, with a certificate of an
authority made here, and answers by the question's path, which Knight wrote beforehand. It writes down each path it is asked for.

Each call goes through container.Docker.run with the shipped profile, its image and an egress.Launch, as
tests/live/test_subfinder_live.py does and for the reason it gives.
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import time
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta

import pytest

import livelab
from dnsanswer import answer
from livelab import lab_tools  # noqa: F401 - the installed tools in each live lab test's home
from test_subfinder_live import PYTHON, READY_SECONDS, Standin, _docker, authority
from knight import container, daemons, dnsnames, egress, images, lab, osint, osint_parse, profile, run, services, tools

pytestmark = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running and the lab up",
)

RESOLVER = "cloudflare-dns"
HERE, GONE, LOST, EVERY, LONG = "www.example.com", "gone.example.com", "lost.example.com", "any.example.com", "long.example.com"
NXDOMAIN = 3


def zone() -> dict[str, str]:
    """The whole answer to each question, by its path, in hex. A path that is not here gets HTTP 503."""
    out: dict[str, str] = {}

    def put(name: str, v4: bytes, v6: bytes, below: Callable[[str, str], bytes]) -> None:
        under = dnsnames.below(name)
        out.update(zip(dnsnames.questions(name), (a.hex() for a in (v4, v6, below(under, "A"), below(under, "AAAA"))), strict=True))

    def none(name: str, kind: str) -> bytes:
        return answer(name, kind, code=NXDOMAIN)

    put(HERE, answer(HERE, "A", (HERE, "CNAME", "shop.example.net."), ("shop.example.net", "A", "192.0.2.10")), answer(HERE, "AAAA", (HERE, "CNAME", "shop.example.net.")), none)
    put(GONE, none(GONE, "A"), none(GONE, "AAAA"), none)
    put(EVERY, answer(EVERY, "A", (EVERY, "A", "192.0.2.20")), answer(EVERY, "AAAA"), lambda name, kind: answer(name, kind, *([(name, "A", "192.0.2.20")] if kind == "A" else [])))
    many = [(LONG, "A", f"{net}.{n}") for net in ("192.0.2", "198.51.100") for n in range(1, 200)]
    put(LONG, answer(LONG, "A", *many), answer(LONG, "AAAA"), none)
    return out


STANDIN = """\
import http.server, json, os, ssl

told = json.loads(os.environ["TOLD"])


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        with open("/tmp/seen", "a") as f:
            f.write(json.dumps([self.path, sorted(k.lower() for k in self.headers)]) + "\\n")
        body = bytes.fromhex(told["zone"].get(self.path, ""))
        self.send_response(200 if body else 503)
        self.send_header("Content-Type", "application/dns-message")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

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


@pytest.fixture
def resolver() -> Iterator[Standin]:
    """One stand-in resolver that knows the names of zone(); taken away at the end."""
    lab.up()
    python = images.ensure("osint", daemon=daemons.lanes(), engagement=livelab.engagement("resolver"))
    [host] = tools.catalog()["dnsx"]["osint"]["services"][RESOLVER]["hosts"]
    trust, pair = authority(host)
    name = f"knight-test-dnsx-{secrets.token_hex(4)}"
    try:
        _docker("run", "-d", "--name", name, "--network", lab.NETWORK, "--cap-drop", "ALL", "--user", "65534:65534", "--read-only", "--tmpfs", "/tmp", "--sysctl", "net.ipv4.ip_unprivileged_port_start=0",
                "--env", f"TOLD={json.dumps({'pair': pair, 'zone': zone()})}", "--entrypoint", PYTHON, python, "-c", STANDIN)
        end = time.monotonic() + READY_SECONDS
        while livelab.docker("exec", name, PYTHON, "-c", "import os, sys\nsys.exit(0 if os.path.exists('/tmp/listening') else 3)", timeout=30).returncode != 0:
            assert time.monotonic() < end, f"the stand-in did not listen within {READY_SECONDS} seconds"
            time.sleep(0.5)
        address = _docker("inspect", "--format", f'{{{{ (index .NetworkSettings.Networks "{lab.NETWORK}").IPAddress }}}}', name).strip()
        assert address, f"the stand-in holds no address on {lab.NETWORK}"
        yield Standin(name, address, host, trust)
    finally:
        livelab.docker("rm", "-f", name)


@pytest.fixture
def looked(resolver: Standin) -> Callable[..., tuple[container.Outcome, dict[str, object], str | None]]:
    """One call of the shipped profile about one name: its outcome, the fact Knight's parser makes and why it is not whole, if so."""
    box, eng = container.Docker(daemons.lanes()), livelab.engagement("dnsx")
    prof = profile.load("osint", "dnsx")
    row = tools.catalog()["dnsx"]["osint"]

    def look(name: str, *, trust: bytes | None = None) -> tuple[container.Outcome, dict[str, object], str | None]:
        called, call = f"knight-test-dnsx-{secrets.token_hex(6)}", secrets.token_hex(16)
        deadline = datetime.now(UTC) + timedelta(minutes=5)
        until = deadline + timedelta(seconds=120)
        caps = prof.proxy
        assert caps is not None
        spec = egress.Spec(resolver.host, resolver.address, 443, caps["max_exchanges"], caps["max_log_bytes"], caps["max_body"], caps["max_reply"], until=int(until.timestamp()), scheme="https",
                           forms=services.questions("dnsx", RESOLVER, name), interval=0.2)
        launch = egress.Launch(spec, egress.issue(eng, call, resolver.host, until), resolver.trust if trust is None else trust, images.ensure("egress", daemon=box.daemon, engagement=eng))
        argv = prof.argv({}, {"subject": name, "subject_kind": "hostname", profile.SERVICE_SLOT: row["asks"][RESOLVER], **run.PROXY_SLOTS})
        isolation = container.Isolation(lab.NETWORK, "dnsx-live", eng, "osint", allowed=resolver.address, port=443, guard_image=box.guard_image(eng), holder_image=box.holder_image(eng),
                                        call_id=call, attempt=1, deadline=deadline, until=until)
        try:
            outcome = box.run(prof, argv, box.image(prof, eng), isolation, name=called, timeout=prof.timeout_seconds, egress=launch)
        finally:
            livelab.docker("rm", "-f", called, f"{called}-egress", f"{called}-guard", f"{called}-holder")
        assert outcome.proc is not None and not outcome.unstopped, outcome
        assert outcome.egress is not None and outcome.egress.complete and not outcome.egress.garbled, outcome.egress
        print(outcome.proc.stdout, outcome.proc.stderr[-800:], outcome.egress)
        envs = osint.door_envelopes(outcome.egress, spec) if outcome.egress.exchanges else []
        parsed = osint_parse.dnsx_json_v1(json.dumps(dnsnames.handed(name, envs, outcome.proc.stdout)).encode(), name, osint_parse.Redactor(b"0" * 32, "redact"))
        return outcome, parsed["facts"][0], dnsnames.short(parsed["counts"])
    return look


def test_a_name_that_is_there_is_followed_to_its_address_by_four_questions(looked, resolver) -> None:
    outcome, fact, short = looked(HERE)
    assert (fact["exists"], fact["addresses"], fact["aliases"], fact["any_below"], short) == ("yes", ["192.0.2.10"], ["shop.example.net"], "no", None)
    seen = resolver.seen()
    assert sorted(path for path, _ in seen) == sorted(dnsnames.questions(HERE)) and outcome.egress.refused == {}
    # The proxy writes the request itself: no word of the program's reaches the resolver.
    assert {tuple(headers) for _, headers in seen} == {("accept", "accept-encoding", "connection", "host")}


def test_a_name_that_is_not_there_and_a_lost_answer_are_told_apart(looked) -> None:
    """dnsx prints nothing on either, and ends with 0 on both."""
    outcome, fact, short = looked(GONE)
    assert (outcome.proc.returncode, fact["exists"], short) == (0, "no", None)
    outcome, fact, short = looked(LOST)
    assert (outcome.proc.returncode, fact["exists"]) == (0, "not known") and "got no answer" in (short or "")


def test_a_domain_where_every_name_answers_and_an_answer_too_long_for_a_packet(looked) -> None:
    _, fact, short = looked(EVERY)
    assert (fact["exists"], fact["any_below"], fact["addresses"], short) == ("any name answers", "yes", ["192.0.2.20"], None)
    _, fact, short = looked(LONG)
    assert len(fact["addresses"]) == 398 and short is None


def test_a_resolver_whose_certificate_nobody_vouches_for_hears_nothing(looked, resolver) -> None:
    outcome, fact, _ = looked(HERE, trust=authority("somebody.example")[0])
    assert resolver.seen() == [] and outcome.egress.refused.get("certificate", 0) >= 1 and fact["exists"] == "not known"
