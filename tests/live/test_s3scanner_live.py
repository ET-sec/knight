"""The real S3Scanner behind the real egress proxy, asking a stand-in store of the test's own on the internal lab network.

No cloud is asked. The stand-in speaks TLS on port 443 as the one store each test names, with a certificate of an authority made
here, and answers by the bucket's name. It writes down each request line with the names of its headers.

Each call goes through container.Docker.run with the shipped profile, its image and an egress.Launch, as
tests/live/test_subfinder_live.py does and for the reason it gives. What the answers mean is judged by src/knight/buckets.py from
the proxy's report, as a lookup judges them.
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
from livelab import lab_tools  # noqa: F401 - the installed tools in each live lab test's home
from test_subfinder_live import PYTHON, READY_SECONDS, Standin, _docker, authority
from knight import buckets, container, daemons, egress, images, lab, osint, osint_parse, profile, run, services, tools

pytestmark = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running and the lab up",
)

STORE = "aws-s3-eu-west-1"
ACL = ('<?xml version="1.0" encoding="UTF-8"?><AccessControlPolicy xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Owner><ID>0f1e2d3c4b5a</ID><DisplayName>lab-owner</DisplayName></Owner>'
       '<AccessControlList><Grant><Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="Group"><URI>http://acs.amazonaws.com/groups/global/AllUsers</URI></Grantee>'
       "<Permission>READ</Permission></Grant></AccessControlList></AccessControlPolicy>")
DENIED = '<?xml version="1.0" encoding="UTF-8"?><Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>'
# By bucket: the statuses of HEAD one after another, the last one kept, then the status of the permission list.
BUCKETS = {"closed-files": [[403], 403], "open-files": [[200], 200], "no-such-files": [[404], 404], "busy-files": [[503, 403], 403], "moved-files": [[301], 301]}
STANDIN = """\
import http.server, json, os, ssl

told = json.loads(os.environ["TOLD"])
heads = {}


class Handler(http.server.BaseHTTPRequestHandler):
    def answer(self):
        with open("/tmp/seen", "a") as f:
            f.write(json.dumps([self.command, self.path, sorted(k.lower() for k in self.headers)]) + "\\n")
        name = self.path.partition("?")[0].strip("/")
        head, acl = told["buckets"].get(name, [[404], 404])
        if self.command == "HEAD":
            n = heads[name] = heads.get(name, -1) + 1
            status = head[min(n, len(head) - 1)]
        else:
            status = acl
        body = (told["acl"] if status == 200 and self.command == "GET" else told["denied"]).encode()
        self.send_response(status)
        if status == 301:
            self.send_header("Location", "https://elsewhere.example.net/" + name)
        self.send_header("Content-Type", "application/xml")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = do_HEAD = do_PUT = do_POST = do_DELETE = answer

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
def store() -> Iterator[Standin]:
    """One stand-in store that holds every bucket of BUCKETS; taken away at the end."""
    lab.up()
    python = images.ensure("osint", daemon=daemons.lanes(), engagement=livelab.engagement("store"))
    [host] = tools.catalog()["s3scanner"]["osint"]["services"][STORE]["hosts"]
    trust, pair = authority(host)
    name = f"knight-test-s3scanner-{secrets.token_hex(4)}"
    try:
        _docker("run", "-d", "--name", name, "--network", lab.NETWORK, "--cap-drop", "ALL", "--user", "65534:65534", "--read-only", "--tmpfs", "/tmp", "--sysctl", "net.ipv4.ip_unprivileged_port_start=0",
                "--env", f"TOLD={json.dumps({'pair': pair, 'buckets': BUCKETS, 'acl': ACL, 'denied': DENIED})}", "--entrypoint", PYTHON, python, "-c", STANDIN)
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
def looked(store: Standin) -> Callable[..., tuple[container.Outcome, dict[str, str], dict[str, object]]]:
    """One call of the shipped profile about one bucket: its outcome, Knight's verdict and the fact the parser makes of both."""
    box, eng = container.Docker(daemons.lanes()), livelab.engagement("s3scanner")
    prof = profile.load("osint", "s3scanner")
    row = tools.catalog()["s3scanner"]["osint"]

    def look(name: str, *, trust: bytes | None = None, service: str = STORE) -> tuple[container.Outcome, dict[str, str], dict[str, object]]:
        subject = f"{service}/{name}"
        called, call = f"knight-test-s3scanner-{secrets.token_hex(6)}", secrets.token_hex(16)
        deadline = datetime.now(UTC) + timedelta(minutes=5)
        until = deadline + timedelta(seconds=120)
        caps = prof.proxy
        assert caps is not None
        spec = egress.Spec(store.host, store.address, 443, caps["max_exchanges"], caps["max_log_bytes"], caps["max_body"], caps["max_reply"], until=int(until.timestamp()), scheme="https",
                           forms=services.questions("s3scanner", service, subject), interval=0.2, stops=tuple(row["services"][service]["stops"]))
        launch = egress.Launch(spec, egress.issue(eng, call, store.host, until), store.trust if trust is None else trust, images.ensure("egress", daemon=box.daemon, engagement=eng))
        argv = prof.argv({}, {"subject": subject, "subject_kind": "bucket", profile.SERVICE_SLOT: row["asks"][service], **run.PROXY_SLOTS})
        isolation = container.Isolation(lab.NETWORK, "s3scanner-live", eng, "osint", allowed=store.address, port=443, guard_image=box.guard_image(eng), holder_image=box.holder_image(eng),
                                        call_id=call, attempt=1, deadline=deadline, until=until)
        try:
            outcome = box.run(prof, argv, box.image(prof, eng), isolation, name=called, timeout=prof.timeout_seconds, egress=launch)
        finally:
            livelab.docker("rm", "-f", called, f"{called}-egress", f"{called}-guard", f"{called}-holder")
        assert outcome.proc is not None and not outcome.unstopped, outcome
        assert outcome.egress is not None and outcome.egress.complete and not outcome.egress.garbled, outcome.egress
        print(outcome.proc.stdout, outcome.proc.stderr[-800:], outcome.egress)
        verdict = buckets.judged(osint.door_envelopes(outcome.egress, spec) if outcome.egress.exchanges else [], subject)
        [fact] = osint_parse.s3scanner_json_v1(buckets.handed(verdict, outcome.proc.stdout), subject, osint_parse.Redactor(b"0" * 32, "redact"))["facts"]
        return outcome, verdict, fact
    return look


def test_a_closed_bucket_is_asked_three_questions_and_reads_as_closed(looked, store) -> None:
    outcome, verdict, fact = looked("closed-files")
    assert (fact["exists"], fact["listing"], fact["permissions"], fact["everyone"]) == ("yes", "no", "no", []) and buckets.short(verdict, STORE + "/") is None
    assert [line[:2] for line in store.seen()] == [["HEAD", "/closed-files"], ["GET", "/closed-files?acl="], ["HEAD", "/closed-files"]]
    # The proxy writes the request itself: no word of the program's or of its library's reaches the store.
    assert {tuple(line[2]) for line in store.seen()} == {("accept", "accept-encoding", "connection", "host")}
    assert outcome.egress.refused == {}


def test_an_open_bucket_reads_as_open_and_its_owner_stays_in_the_container(looked) -> None:
    outcome, _, fact = looked("open-files")
    assert (fact["exists"], fact["listing"], fact["permissions"], fact["everyone"], fact["signed_in"]) == ("yes", "yes", "yes", ["list its files"], [])
    assert b"lab-owner" not in outcome.proc.stdout + outcome.proc.stderr and b"0f1e2d3c4b5a" not in outcome.proc.stdout + outcome.proc.stderr


def test_a_name_nobody_holds_a_busy_store_and_a_moved_bucket_each_read_as_what_they_are(looked, store) -> None:
    _, verdict, _ = looked("no-such-files")
    assert verdict["exists"] == "no" and buckets.short(verdict, STORE + "/") is None
    _, verdict, _ = looked("busy-files")
    assert (verdict["listing"], buckets.short(verdict, STORE + "/")) == ("no", None), "the library's second try after a 503 counts"
    outcome, verdict, _ = looked("moved-files")
    assert verdict["elsewhere"] == "yes" and "sent the caller on" in (buckets.short(verdict, STORE + "/") or "")
    # It follows the redirect, and the proxy lets it reach nobody else.
    assert outcome.egress.refused.get("host", 0) >= 1, outcome.egress
    assert not any(line[1].startswith("/moved-files?") for line in store.seen())


def test_a_store_whose_certificate_nobody_vouches_for_hears_nothing(looked, store) -> None:
    outcome, verdict, fact = looked("open-files", trust=authority("somebody.example")[0])
    assert store.seen() == [] and outcome.egress.refused.get("certificate", 0) >= 1
    assert verdict["exists"] == fact["exists"] == "not known"
