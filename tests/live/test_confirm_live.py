"""The real confirm image, asking a stand-in system of the test's own on the internal lab network, over https and http.

Knight runs a confirm on knight-net alone, a virtual machine on a Mac, so no call of `knight run` is made here. Each run
goes through container.Docker.run with the shipped profile, its image, its seccomp filter and its key on standard input, as
the run loop hands them over, and shows that the image builds and does in its container what tests/test_confirm.py shows of
the script alone. The stand-in writes down each request it reads, with the SHA-256 of the key it was sent and never the key.

The certificates are the ones `knight lab up --https` makes (lab.make_https_pairs), and the image reads the lab's authority
after its pinned trust list, as a lab call's image does.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import shutil
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import pytest

import livelab
from livelab import lab_tools  # noqa: F401 - the installed tools in each live lab test's home
from test_subfinder_live import PYTHON, READY_SECONDS, _docker
from knight import broker, container, daemons, images, lab, parse, profile, trust

pytestmark = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running and the lab up",
)

# The ports the stand-in listens on, by the pair each serves (lab.HTTPS_SLOTS); the last speaks http.
PORTS = {"edge": 8443, "edge-name": 8444, "edge-untrusted": 8446, "http": 8080}
BODY = b'{"account": "knight-lab"}'
STANDIN = """\
import hashlib, http.server, json, os, ssl, threading

told = json.loads(os.environ["TOLD"])


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        word, _, key = self.headers.get("Authorization", "").partition(" ")
        sent = hashlib.sha256(key.encode()).hexdigest()
        with open("/tmp/seen", "a") as f:
            f.write(json.dumps([self.server.server_port, self.path, word, sent, self.headers.get("Host")]) + "\\n")
        body = told["body"].encode()
        self.send_response(200 if sent == told["good"] else 401)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


for slot, port in told["ports"].items():
    server = http.server.ThreadingHTTPServer(("0.0.0.0", port), Handler)
    if slot in told["pairs"]:
        with open(f"/tmp/{slot}.pem", "w") as f:
            f.write(told["pairs"][slot])
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(f"/tmp/{slot}.pem")
        server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    threading.Thread(target=server.serve_forever).start()
open("/tmp/listening", "w").close()
"""


@dataclass(frozen=True)
class System:
    name: str
    address: str
    bundle: bytes
    good: str

    def seen(self) -> list[list[object]]:
        out = livelab.docker("exec", self.name, PYTHON, "-c", "import os\nif os.path.exists('/tmp/seen'):\n    print(open('/tmp/seen').read(), end='')", timeout=30)
        assert out.returncode == 0, f"what the stand-in heard could not be read: {out.stderr.strip()[-300:]}"
        return [json.loads(line) for line in out.stdout.splitlines()]


@pytest.fixture
def system() -> Iterator[System]:
    """One stand-in system that lets in one key made for the test; taken away at the end."""
    lab.up()
    python = images.ensure("osint", daemon=daemons.lanes(), engagement=livelab.engagement("system"))
    authority, pairs = lab.make_https_pairs()
    good = secrets.token_hex(20)
    told = {"ports": PORTS, "pairs": {slot: pairs[slot].decode() for slot in PORTS if slot in pairs}, "body": BODY.decode(),
            "good": hashlib.sha256(good.encode()).hexdigest()}
    name = f"knight-test-confirm-{secrets.token_hex(4)}"
    try:
        _docker("run", "-d", "--name", name, "--network", lab.NETWORK, "--cap-drop", "ALL", "--user", "65534:65534", "--read-only", "--tmpfs", "/tmp",
                "--env", f"TOLD={json.dumps(told)}", "--entrypoint", PYTHON, python, "-c", STANDIN)
        end = time.monotonic() + READY_SECONDS
        while livelab.docker("exec", name, PYTHON, "-c", "import os, sys\nsys.exit(0 if os.path.exists('/tmp/listening') else 3)", timeout=30).returncode != 0:
            assert time.monotonic() < end, f"the stand-in did not listen within {READY_SECONDS} seconds"
            time.sleep(0.5)
        address = _docker("inspect", "--format", f'{{{{ (index .NetworkSettings.Networks "{lab.NETWORK}").IPAddress }}}}', name).strip()
        assert address, f"the stand-in holds no address on {lab.NETWORK}"
        yield System(name, address, trust.verified(trust.CA_BUNDLE) + authority, good)
    finally:
        livelab.docker("rm", "-f", name)


@pytest.fixture
def tried(system: System) -> Callable[..., dict[str, object]]:
    """One run of the shipped profile with `key` against one port of the stand-in: the row Knight's parser keeps of it."""
    box, eng = container.Docker(daemons.lanes()), livelab.engagement("confirm")
    prof = profile.load("web", "confirm", catalog_profile="bearer")

    def run(key: str, slot: str) -> dict[str, object]:
        port, scheme = PORTS[slot], "http" if slot == "http" else "https"
        called = f"knight-test-confirm-run-{secrets.token_hex(6)}"
        deadline = datetime.now(UTC) + timedelta(minutes=5)
        argv = prof.argv({"port": port, "obtain": "billing-api-key"}, {"resolved_ip": system.address, "confirm.scheme": scheme, "confirm.path": "/v1/me",
                                                                      "confirm.host_header": f"{lab.EDGE_HOST}:{port}", profile.OBTAIN_FORM_SLOT: "jwt",
                                                                      profile.CONFIRM_SEAL_SLOT: profile.SEAL_OF_PLAN})
        isolation = container.Isolation(lab.NETWORK, "confirm-live", eng, "web", allowed=system.address, port=port, guard_image=box.guard_image(eng),
                                        holder_image=box.holder_image(eng), call_id=secrets.token_hex(16), attempt=1, deadline=deadline, until=deadline + timedelta(seconds=120),
                                        seccomp_sha256=hashlib.sha256(profile.seccomp_path(prof.seccomp).read_bytes()).hexdigest())
        frame = bytearray(key.encode())
        try:
            outcome = box.run(prof, argv, box.image(prof, eng), isolation, name=called, timeout=prof.timeout_seconds,
                              credential=broker.Credential(secrets.token_hex(8), frame), **({} if slot == "http" else {"bundle": system.bundle}))
        finally:
            livelab.docker("rm", "-f", called, f"{called}-guard", f"{called}-holder")
        assert outcome.proc is not None and not outcome.unstopped and outcome.proc.returncode == 0, outcome
        assert set(frame) <= {0}, "the key's own buffer was not zeroed"
        assert key.encode() not in outcome.proc.stdout + outcome.proc.stderr
        [row] = parse.confirm_v1(outcome.proc.stdout)
        return row
    return run


def test_the_image_gets_in_over_https_and_over_http_with_the_key_it_was_handed(tried, system) -> None:
    for slot in ("edge", "http"):
        row = tried(system.good, slot)
        assert (row["record"], row["state"], row["http_status"], row["body_bytes"], row["body_whole"]) == ("bearer", "accepted", None, len(BODY), True)
        assert row["body_sha256"] == hashlib.sha256(BODY).hexdigest()
    sent = hashlib.sha256(system.good.encode()).hexdigest()
    assert system.seen() == [[PORTS[slot], "/v1/me", "Bearer", sent, f"{lab.EDGE_HOST}:{PORTS[slot]}"] for slot in ("edge", "http")]


def test_a_key_the_system_does_not_know_is_refused(tried, system) -> None:
    row = tried(secrets.token_hex(20), "edge")
    assert (row["state"], row["http_status"], row["body_bytes"]) == ("refused", None, len(BODY)) and len(system.seen()) == 1


@pytest.mark.parametrize("slot", ["edge-name", "edge-untrusted"])
def test_a_certificate_for_another_name_or_of_a_foreign_authority_hears_no_key(tried, system, slot) -> None:
    row = tried(system.good, slot)
    assert (row["state"], row["http_status"], row["body_sha256"], row["body_bytes"], row["body_whole"]) == ("tls_failed", None, None, None, None)
    assert system.seen() == []
