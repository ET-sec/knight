"""A proxied call on the lanes daemon, as Knight runs one: the guard opens the call's one address to the egress proxy's
user alone, so the tool reaches nothing past loopback and the proxy still dials the address.

Each call goes through container.Docker.run with an egress.Launch, so the guard, the proxy and the tool start in the
harness's own order, with the harness's own flags. The proxy serves the call's one address as its name, as an
address target does, and dials it on port 443. The tool is a probe from the osint image: the censys profile with
/usr/local/bin/python as its binary and a `-c` program. The probe dials the address on 443 itself, then sends the
proxy on 127.0.0.1 one plain HTTP request in absolute form for that address and port, and prints both answers.

The address is a listener of the test's own on the internal lab network, on port 443, which writes down each
connection it accepts and closes it. It speaks no HTTP, so the proxy, which reads the reply whole, answers
`upstream` once its request went out. The listener must have seen the proxy's connection alone. Its packets stay on
the internal lab network, inside this test's own window, which no witness test judges. egress.start is wrapped so the
test reads the guard's `iptables -S OUTPUT` once the proxy is ready, while the guard still stands.

The control is the same probe and the same dial on a guarded call with no proxy, whose guard is started with no
owner, so its rule to the address holds no owner match. There the tool's own dial connects and the listener sees it,
which shows the first test's dial would get through if the owner rule were gone. guard.start is wrapped in the control
so the test reads the guard's rules once its firewall is in place.

The guard, the proxy and the probe carry this test's own engagement id (livelab.engagement), so a halt of any other
engagement leaves them alone. Every docker command goes through livelab.docker, never docker logs.
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import time
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

import brokerrules
import livelab
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
from knight import container, daemons, egress, guard, images, lab, profile

pytestmark = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running and the lab up",
)

PYTHON = "/usr/local/bin/python"
LANE = "osint"
SOURCE = "censys"
PORT = 443
DIAL_SECONDS = 5
READY_SECONDS = 20
REAL_START = egress.start
REAL_GUARD = guard.start

# The probe: its own dial of the address first, then one request through the proxy, so the listener's count says
# which of the two got through.
PROBE = """\
import json, socket

ADDRESS, PORT, SECONDS, PROXY = @ADDRESS@, @PORT@, @SECONDS@, @PROXY@


def dial():
    try:
        socket.create_connection((ADDRESS, PORT), timeout=SECONDS).close()
    except ConnectionRefusedError:
        return "refused"
    except TimeoutError:
        return "timeout"
    except OSError as exc:
        return type(exc).__name__
    return "connected"


def through_proxy():
    request = (
        f"GET http://{ADDRESS}:{PORT}/ HTTP/1.1\\r\\nHost: {ADDRESS}:{PORT}\\r\\nConnection: close\\r\\n\\r\\n"
    ).encode()
    try:
        with socket.create_connection(("127.0.0.1", PROXY), timeout=60) as s:
            s.sendall(request)
            got = b""
            while chunk := s.recv(65536):
                got += chunk
    except OSError as exc:
        return {"error": type(exc).__name__}
    head = got.split(b"\\r\\n\\r\\n", 1)[0].decode("ascii", "replace").split("\\r\\n")
    fields = dict(line.split(": ", 1) for line in head[1:] if ": " in line)
    return {"status": head[0], "egress": fields.get("X-Knight-Egress")}


print(json.dumps({"direct": dial(), "proxied": through_proxy()}))
"""

LISTENER = """\
import socket

s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", @PORT@))
s.listen(16)
open("/tmp/listening", "w").close()
while True:
    conn, peer = s.accept()
    with open("/tmp/seen", "a") as f:
        f.write(peer[0] + "\\n")
    conn.close()
""".replace("@PORT@", str(PORT))
LISTENER_SEEN = "import os\nif os.path.exists('/tmp/seen'):\n    print(open('/tmp/seen').read(), end='')"
UPSTREAM = {"status": "HTTP/1.1 502 Bad Gateway", "egress": "upstream"}
NO_PROXY = {"error": "ConnectionRefusedError"}


@dataclass(frozen=True)
class Lab:
    box: container.Docker
    engagement: str
    prof: profile.Profile
    image: str
    guard_image: str
    egress_image: str
    holder_image: str


@dataclass(frozen=True)
class Listener:
    name: str
    address: str

    def seen(self) -> list[str]:
        out = livelab.docker("exec", self.name, PYTHON, "-c", LISTENER_SEEN, timeout=30)
        assert out.returncode == 0, f"the listener's count could not be read: {out.stderr.strip()[-300:]}"
        return out.stdout.split()


def _docker(*args: str, **options: Any) -> str:
    """One docker command on the lanes daemon that must succeed; what it printed."""
    out = livelab.docker(*args, **options)
    assert out.returncode == 0, f"docker {' '.join(args[:2])} failed: {out.stderr.strip()[-300:]}"
    return out.stdout


@pytest.fixture
def where() -> Lab:
    """The lab up, an engagement id of this test's own, and the guard, egress and osint images made ready under it."""
    lab.up()
    return made(livelab.engagement("egress"))


def made(eng: str) -> Lab:
    """The guard, egress and osint images made ready under `eng`, with the probe's profile, on a lab already up; the
    proxy exit test (tests/live/test_m5_proxy_exit.py) takes its controls' calls from here too."""
    box = container.Docker(daemons.lanes())
    censys = profile.load(LANE, SOURCE)
    assert censys.data.get("build") == "osint", "the censys profile names no osint build"
    prof = profile.Profile({**censys.data, "binary": PYTHON})
    return Lab(box=box, engagement=eng, prof=prof, image=box.image(prof, eng), guard_image=box.guard_image(eng),
               egress_image=images.ensure("egress", daemon=box.daemon, engagement=eng), holder_image=box.holder_image(eng))


@pytest.fixture
def listener(where: Lab) -> Iterator[Listener]:
    """A listener on port 443 of the lab network, run from the osint image as nobody, which accepts each connection,
    writes its peer down and closes it. It carries no knight.engagement label, so a halt leaves it; the test removes it."""
    name = f"knight-test-egress-target-{secrets.token_hex(4)}"
    _docker("run", "-d", "--name", name, "--network", lab.NETWORK, "--cap-drop", "ALL", "--user", "65534:65534",
            "--read-only", "--tmpfs", "/tmp", "--sysctl", "net.ipv4.ip_unprivileged_port_start=0",
            "--entrypoint", PYTHON, where.image, "-c", LISTENER)
    try:
        ready = "import os, sys\nsys.exit(0 if os.path.exists('/tmp/listening') else 3)"
        end = time.monotonic() + READY_SECONDS
        while livelab.docker("exec", name, PYTHON, "-c", ready, timeout=30).returncode != 0:
            assert time.monotonic() < end, f"the listener did not listen within {READY_SECONDS} seconds"
            time.sleep(0.5)
        address = _docker("inspect", "--format", f'{{{{ (index .NetworkSettings.Networks "{lab.NETWORK}").IPAddress }}}}', name).strip()
        assert address, f"the listener holds no address on {lab.NETWORK}"
        yield Listener(name, address)
    finally:
        livelab.docker("rm", "-f", name)


def proxied(where: Lab, monkeypatch: pytest.MonkeyPatch, address: str,
            proxy: bool = True) -> tuple[container.Outcome, dict[str, Any], str]:
    """One guarded call to `address` through box.run: its outcome, the probe's report, and the rules of the guard's
    output chain. With `proxy` the call runs the egress proxy and the rules are read once the proxy said it was ready.
    Without it, the control, the call runs no proxy, its guard is started with no owner, and the rules are read once
    the guard's firewall is in place."""
    name = f"knight-test-egress-{secrets.token_hex(6)}"
    call = secrets.token_hex(16)
    deadline = datetime.now(UTC) + timedelta(minutes=10)
    until = deadline + timedelta(seconds=120)
    rules: list[str] = []
    launch: egress.Launch | None = None

    def start(*args: Any, **kwargs: Any) -> egress.Handle:
        handle = REAL_START(*args, **kwargs)
        rules.append(_docker("exec", f"{name}-guard", "iptables", "-S", "OUTPUT"))
        return handle

    def start_guard(*args: Any, **kwargs: Any) -> str:
        assert kwargs.get("owner") is None, f"the control's guard was given an owner: {kwargs.get('owner')}"
        started = REAL_GUARD(*args, **kwargs)
        rules.append(_docker("exec", f"{name}-guard", "iptables", "-S", "OUTPUT"))
        return started

    if proxy:
        monkeypatch.setattr(egress, "start", start)
        spec = egress.Spec(host=address, address=address, port=PORT, max_exchanges=4, max_log_bytes=1 << 20,
                           max_body=0, max_reply=1 << 16, until=int(until.timestamp()), scheme="http")
        launch = egress.Launch(spec, egress.issue(where.engagement, call, address, until), b"", where.egress_image)
    else:
        monkeypatch.setattr(guard, "start", start_guard)
    program = PROBE
    for slot, value in {"@ADDRESS@": repr(address), "@PORT@": str(PORT), "@SECONDS@": str(DIAL_SECONDS),
                        "@PROXY@": str(egress.PORT)}.items():
        program = program.replace(slot, value)
    isolation = container.Isolation(lab.NETWORK, "egress-live", where.engagement, LANE, allowed=address, port=PORT,
                                    guard_image=where.guard_image, holder_image=where.holder_image,
                                    call_id=call, attempt=1, deadline=deadline, until=until)
    try:
        outcome = where.box.run(where.prof, [PYTHON, "-c", program], where.image, isolation, name=name,
                                timeout=where.prof.timeout_seconds, egress=launch)
    finally:
        livelab.docker("rm", "-f", name, f"{name}-egress", f"{name}-guard", f"{name}-holder")
    assert outcome.proc is not None, f"the probe never ran: {outcome.stopped}"
    assert outcome.proc.returncode == 0, f"the probe exited {outcome.proc.returncode}: {outcome.proc.stderr[-500:]!r}"
    assert len(rules) == 1, "the proxy never said it was ready" if proxy else "the guard's rules were never read"
    # The holder ran beside the tool and read the call's clean parent, so the count is False (a holder or an
    # after-read skipped for a proxied call would leave it None), and its removal was confirmed (an unconfirmed removal
    # marks the call unstopped). Read from the outcome, which _run built before the finally's force-remove.
    assert outcome.memory is not None and outcome.memory.counted is False, f"the holder count was {outcome.memory}"
    assert not outcome.unstopped, f"a container may still stand: {outcome.cleanup}"
    return outcome, json.loads(outcome.proc.stdout), rules[0]


def test_the_tool_of_a_proxied_call_cannot_reach_the_target_itself(where, monkeypatch, listener):
    outcome, probe, rules = proxied(where, monkeypatch, listener.address)
    # The guard drops the tool's SYN, so its dial times out, or the kernel refuses the dropped packet to the socket, or
    # a reset comes back. Any of those leaves the listener untouched.
    assert probe["direct"] in ("timeout", "refused", "PermissionError"), f"the tool's own dial came to: {probe['direct']}"
    uid = egress.UID.split(":")[0]
    # The one rule that accepts packets to the address is the proxy's user's, last of the guard's rules to it.
    problems = brokerrules.destination_problems(rules, listener.address, uid)
    assert not problems, f"{problems}; the guard's OUTPUT rules: {rules}"
    owned = brokerrules.destination_rules(rules, listener.address)
    assert "--dport 443" in owned[-1] and f"-m owner --uid-owner {uid}" in owned[-1], owned[-1]
    assert outcome.egress is not None and not outcome.egress.unstopped


def test_without_the_owner_rule_the_tool_reaches_the_target(where, monkeypatch, listener):
    # The control for the test above: the same probe and the same dial, on a guarded call with no proxy, whose guard
    # holds no owner match. The tool's dial connects and the listener writes it down, so a guard that lost its owner
    # rule would fail the test above.
    outcome, probe, rules = proxied(where, monkeypatch, listener.address, proxy=False)
    owned = brokerrules.destination_rules(rules, listener.address)
    assert owned and brokerrules.target(owned[-1]) == ["ACCEPT"] and "--dport 443" in owned[-1], owned
    assert not any("-m owner" in line for line in owned), f"the control's guard holds an owner match: {owned}"
    assert probe["direct"] == "connected", f"the tool's own dial came to: {probe['direct']}"
    assert probe["proxied"] == NO_PROXY, probe["proxied"]
    seen = listener.seen()
    assert len(seen) == 1, f"the address accepted {len(seen)} connections for the tool's one dial: {seen}"
    assert outcome.egress is None


def test_the_proxy_user_can(where, monkeypatch, listener):
    outcome, probe, _ = proxied(where, monkeypatch, listener.address)
    # The proxy dialled the address and sent its one request; the listener speaks no HTTP, so the proxy answered
    # upstream. The listener accepted exactly one connection, and it is the proxy's: the tool's own dial came first.
    assert probe["proxied"] == UPSTREAM, probe["proxied"]
    seen = listener.seen()
    assert len(seen) == 1, f"the address accepted {len(seen)} connections, the proxy's and the tool's: {seen}"
    report = outcome.egress
    assert report is not None and report.complete and not report.garbled
    assert report.exchanges == 1 and report.refused == {"upstream": 1} and report.response_bytes == 0
    assert report.log.startswith(b"\x00") and b"GET / HTTP/1.1" in report.log
