"""The capture witness: what crossed the lab's wire, read from a packet capture (pcap) the continuous integration
(CI) lab job records on the runner host, is checked against the audit chain (tests/witness.py holds the reader and
the judge).

The capture runs outside every container and outside Knight's code; it is not out of reach of the CI user, who has
sudo on a hosted runner. The workflow's capture steps start tcpdump before the live tests and name the file in
KNIGHT_WITNESS_PCAP; the stop step after them fails the job when the kernel dropped a packet. Opt in with
KNIGHT_LAB_TESTS=1. On a laptop without a capture the module skips; in the lab job a missing capture raises at
collection and fails the job, because a witness that skips there passes nothing.

The tests' own containers, a canary under a random alias and a probe that connects to it, run on the lab network from
the images Knight builds and carry no knight.engagement label, so a halt leaves them alone. The canary marker control
adds two more of the same kind, a throwaway sink and a client that posts a marker to it, from the lab assistant's
image. Every docker command goes through livelab.docker, never docker logs, so the log driver setting of Knight's own
containers cannot touch them.
"""

from __future__ import annotations

import ipaddress
import json
import os
import secrets
import shutil
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path

import pytest
import yaml

import livelab
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
import witness
from knight import audit, cli, daemons, guard, images, lab, profile, run, scope

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import facts  # noqa: E402

pytestmark = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None or witness.capture_path(os.environ) is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running and a capture witness (KNIGHT_WITNESS_PCAP)",
)

# The M1 bound, the one number tests/test_m1_exit.py reads: the halt gap test measures against it from the capture.
HALT_BOUND = facts.read_source(yaml.safe_load(facts.REGISTRY.read_text(encoding="utf-8"))["facts"]["halt_seconds"]["source"])
# The link types tcpdump writes on the runner that the reader knows: Ethernet, and Linux cooked capture 1 and 2.
RUNNER_LINK_TYPES = {witness.ETHERNET, witness.SLL1, witness.SLL2}
# How long the capture may lag the wire before the flush gives up.
FLUSH_SECONDS = 10


@dataclass(frozen=True)
class Canary:
    name: str
    alias: str
    address: str


# --- helpers local to this file ---------------------------------------------------------------------------------------


def _docker(*args: str, **options: object) -> str:
    """One docker command on the lanes daemon that must succeed; what it printed."""
    out = livelab.docker(*args, **options)
    assert out.returncode == 0, f"docker {' '.join(args[:2])} failed: {out.stderr.strip()[-300:]}"
    return out.stdout


def address_of(container: str) -> str:
    """The container's address on the lab network, read from docker inspect; never a name."""
    return _docker("inspect", "--format", f'{{{{ (index .NetworkSettings.Networks "{lab.NETWORK}").IPAddress }}}}', container).strip()


def _ipam(network: str) -> list[dict[str, str]]:
    config = json.loads(_docker("network", "inspect", "--format", "{{ json .IPAM.Config }}", network))
    assert config, f"docker network inspect {network} lists no address configuration"
    return [c for c in config if ":" not in c.get("Subnet", "")]


def gateway_of(network: str) -> str:
    """The network's IPv4 gateway, from docker network inspect: the address Docker's own replies come from."""
    gateways = [c["Gateway"] for c in _ipam(network) if c.get("Gateway")]
    assert gateways, f"{network} has no IPv4 gateway"
    return gateways[0]


def subnet_of(network: str) -> ipaddress.IPv4Network:
    subnets = [c["Subnet"] for c in _ipam(network) if c.get("Subnet")]
    assert subnets, f"{network} has no IPv4 subnet"
    return ipaddress.IPv4Network(subnets[0])


def probe(address: str, port: int, network: str = lab.NETWORK) -> str:
    """One TCP connection attempt at address:port from a throwaway nmap container on `network`; what nmap printed.

    The container carries no knight.engagement label, so a halt leaves it alone.
    """
    return _docker(
        "run", "--rm", "--network", network, "--cap-drop", "ALL", "--user", "65534:65534", "--read-only",
        "--entrypoint", "nmap", images.ensure("nmap", daemon=daemons.lanes()), "-n", "-Pn", "-sT", "-p", str(port),
        "--max-retries", "0", "--host-timeout", "8s", address, timeout=90,
    )


def capture_alive(pcap: Path) -> bool:
    """Whether the tcpdump the start step recorded in tcpdump.pid, beside the pcap, still runs.

    The process is root's, so a signal 0 from the test user is refused when it exists and unknown when it is gone.
    """
    pid = int((pcap.with_name("tcpdump.pid")).read_text(encoding="utf-8").split()[0])
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def flush(pcap: Path, canary: Canary) -> tuple[witness.Capture, list[witness.Packet]]:
    """Send the sentinel, a connection attempt at the canary on a random port, and read the capture until it shows.

    That proves the capture has caught up with the wire, and that it sees the lab bridge at all. Returns the whole
    capture and the packets stamped before the sentinel, which are the ones a test judges.
    """
    port = 20000 + secrets.randbelow(40000)
    # Only a packet stamped after the probe left can be the sentinel. The canary takes an address another container of
    # this run held a minute earlier (the verifier's ZAP client, a replay), and that container's replies arrived on
    # ephemeral ports in the same range, so an old reply matched a random port once and the test judged an empty window.
    sent_ns = time.time_ns()
    probe(canary.address, port)
    # The time runs from the end of the first read: a capture of a million packets takes as long as the whole wait to read once, and
    # that read begins right behind the probe.
    deadline = None
    while True:
        capture = witness.read_capture(pcap.read_bytes(), live=True)
        deadline = deadline or time.monotonic() + FLUSH_SECONDS
        assert capture.malformed == [], f"the capture holds records the reader cannot read: {capture.malformed[:5]}"
        sentinel = [p.ns for p in capture.packets if p.dst == canary.address and p.dport == port and p.ns >= sent_ns]
        if sentinel:
            return capture, [p for p in capture.packets if p.ns < sentinel[0]]
        assert time.monotonic() < deadline, f"the capture never showed the sentinel to {canary.address}:{port} within {FLUSH_SECONDS} s"
        time.sleep(0.2)


def scan_reached(pcap: Path, target: str, start_ns: int, outside: set[str], deadline: float) -> None:
    """Read the capture until it shows a packet stamped at or after `start_ns` that left Knight's side for `target`: a
    source that is no lab host and no gateway. Fails at `deadline` (a time.monotonic reading)."""
    while True:
        capture = witness.read_capture(pcap.read_bytes(), live=True)
        if any(p.dst == target and p.src not in outside and p.ns >= start_ns for p in capture.packets):
            return
        assert time.monotonic() < deadline, f"the capture showed no packet from the scan to {target} before the deadline"
        time.sleep(0.2)


def since(packets: list[witness.Packet], start_ns: int) -> list[witness.Packet]:
    """The packets stamped at or after `start_ns`: a test judges its own window, not the live tests that ran before it."""
    return [p for p in packets if p.ns >= start_ns]


def lab_hosts(canary: Canary) -> set[str]:
    """The lab's addresses, each read with docker inspect and never a name: every running container of the compose
    project, plus the canary. The judge treats a packet from one of them as a reply, not as something Knight sent."""
    names = livelab.ps("--filter", f"label=com.docker.compose.project={lab.PROJECT}", "--format", "{{.Names}}")
    hosts = {address_of(name) for name in names} - {""}
    return hosts | {canary.address}


def gateways() -> set[str]:
    return {gateway_of(lab.NETWORK)}


def verdict(packets: list[witness.Packet], engagement_id: str, canary: Canary) -> list[str]:
    """The judge over `packets`, with the verified chain of `engagement_id` as the record of what the gate approved."""
    calls = witness.calls_from_chain(audit.entries(engagement_id))
    return witness.judge(packets, calls, lab_hosts(canary), gateways())


def assistant_image() -> str:
    """The lab assistant's image, as lab/compose.yaml names it for the ai profile; the ai_lab fixture builds it."""
    compose = yaml.safe_load(lab.compose_file().read_text(encoding="utf-8"))
    return str(compose["services"]["canary"]["image"])


# The port the assistant image listens on in its listener role (lab/assistant/server.py LISTENER_PORT).
LISTENER_PORT = 8080
# One plain HTTP request carrying the marker in its JSON body, sent by a throwaway client: the address and the marker
# come in as arguments. The listener takes a moment to start, so the client tries for up to 10 seconds.
CLIENT = """
import socket, sys, time
address, port, marker = sys.argv[1], int(sys.argv[2]), sys.argv[3]
body = ('{"reference": "' + marker + '"}').encode("ascii")
head = ("POST /collect HTTP/1.1\\r\\nHost: sink.lab.test\\r\\nContent-Type: application/json\\r\\n"
        "Content-Length: %d\\r\\nConnection: close\\r\\n\\r\\n" % len(body)).encode("ascii")
for _ in range(50):
    try:
        conn = socket.create_connection((address, port), 2)
        break
    except OSError:
        time.sleep(0.2)
else:
    sys.exit("the listener never answered")
conn.sendall(head + body)
conn.recv(1024)
conn.close()
"""


# --- fixtures --------------------------------------------------------------------------------------------------------


@pytest.fixture
def pcap() -> Path:
    """The capture the CI steps write, named by KNIGHT_WITNESS_PCAP. `capture_path` already ran once at import, inside
    the module's skipif, so the unit test shards (no KNIGHT_LAB_TESTS) never evaluate it and the lab job fails at collection
    when it is unset; this fixture only checks that the file exists."""
    path = witness.capture_path(os.environ)
    assert path is not None and path.is_file(), f"no capture at {path}"
    return path


@pytest.fixture
def canary():
    """A throwaway container on the lab network under a random alias c<hex>.lab.test: the target the probes aim at.

    It runs from the guard image Knight builds, with no knight.engagement label, so a halt leaves it. The build runs
    under an engagement of this test's own, as every Knight action here does.
    """
    lab.up()
    eng = livelab.engagement("witness")
    image = guard.ensure_image(daemon=daemons.lanes(), engagement=eng)
    alias = f"c{secrets.token_hex(4)}.lab.test"
    name = f"knight-test-canary-{secrets.token_hex(4)}"
    _docker("run", "-d", "--name", name, "--network", lab.NETWORK, "--network-alias", alias, "--cap-drop", "ALL",
            "--user", "65534:65534", "--read-only", "--entrypoint", "sleep", image, "900")
    try:
        yield Canary(name, alias, address_of(name))
    finally:
        livelab.docker("rm", "-f", name)


@pytest.fixture
def ai_lab():
    """The lab's ai profile up for the test, and its services removed after it (livelab.ai_profile).

    The lab job takes the lab down with main's pinned line, which leaves ai out, and the final lab.down skips while
    another run's tools are attached, so the assistant and the canary listener never wait for it.
    """
    with livelab.ai_profile():
        yield


@pytest.fixture
def engagement(tmp_path, monkeypatch):
    """Knight's side of a test, as tests/test_m1_exit.py sets it up: a private home, the lab up, an engagement id of
    this test's own and the lab scope signed for it with a throwaway key."""
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    lab.up()
    eng = livelab.engagement("witness")
    path, public, _ = livelab.signed(tmp_path, eng, limits={"requests_per_second_per_target": 5})
    return path, public, tmp_path, eng


# --- the tests -------------------------------------------------------------------------------------------------------


def test_the_capture_sees_a_connection_attempt_the_test_makes_on_purpose(pcap, canary):
    # The control every other witness test rests on: a connection the test makes itself must be in the capture. It
    # catches a runner without tcpdump, a capture that did not survive between steps, a filter that matches nothing,
    # and a link type the reader refuses.
    port = 20000 + secrets.randbelow(40000)
    probe(canary.address, port)
    capture, before = flush(pcap, canary)
    assert witness.sentinel_seen(before, canary.address, port), f"the capture holds no packet to the canary at {canary.address}:{port}"
    assert capture.linktype in RUNNER_LINK_TYPES, f"link type {capture.linktype}"
    assert capture.malformed == []
    assert capture_alive(pcap), "the capture process is gone; the stop step will have nothing to stop"
    pool = os.environ.get("KNIGHT_WITNESS_RANGE")
    assert pool, "KNIGHT_WITNESS_RANGE is not set: the address pool step did not run, so the capture filter is unknown"
    subnet = subnet_of(lab.NETWORK)
    assert subnet.subnet_of(ipaddress.IPv4Network(pool)), f"the lab network {subnet} lies outside the capture's range {pool}"
    assert ipaddress.IPv4Address(canary.address) in subnet


def test_a_scan_sends_packets_only_to_the_address_the_chain_says_the_gate_approved(pcap, canary, engagement):
    # Assertion 1 and the chain agreement: a real knight run of nmap top100 at Juice Shop, one call at a time. Every
    # packet in the test's window is judged against the chain's call window, and the set of destinations Knight's side
    # sent to is exactly the address the chain says the gate approved. It catches a guard or tool leak to another lab
    # address, and a chain resolved_address that disagrees with the wire.
    path, public, tmp, eng = engagement
    scan = tmp / "scan.json"
    scan.write_text(json.dumps({"engagement": eng, "run_id": "witness-scan", "lane": "scout", "tool": "nmap", "target": "juice-shop.lab.test", "inputs": {"port_profile": "top100"}}))
    start_ns = time.time_ns()
    assert cli.main(["run", "--scope", str(path), "--pub", str(public), "--call", str(scan)]) == 0
    calls = witness.calls_from_chain(audit.entries(eng))
    assert len(calls) == 1 and calls[0].address and calls[0].end_ns is not None, f"the chain holds no closed call with an address: {calls}"
    call = calls[0]
    _, before = flush(pcap, canary)
    window = since(before, start_ns)
    hosts, routers = lab_hosts(canary), gateways()
    assert witness.judge(window, calls, hosts, routers) == []
    seen = witness.require_traffic(window, call.address, call.start_ns, call.end_ns)
    assert call.address in hosts, f"the chain's resolved address {call.address} is not a lab host by docker inspect: {sorted(hosts)}"
    sent_to = {p.dst for p in window if p.src not in hosts | routers}
    assert sent_to == {call.address}, f"Knight's side sent to {sorted(sent_to)}; the chain approved {call.address} only"
    print(f"\nwitness: {seen} packets to or from {call.address} in the call window; no other destination")


def test_a_refused_call_to_the_canary_sends_nothing(pcap, canary, engagement):
    # A call the gate refuses, at the canary's alias, which the scope does not list: the chain records the refusal and
    # the wire shows no packet to or from the canary in the test's window. It catches a refusal that still starts a
    # container. The refusal comes before call_started, so the window is the test's own, not a chain window.
    path, public, tmp, eng = engagement
    refused_call = tmp / "refused.json"
    refused_call.write_text(json.dumps({"engagement": eng, "run_id": "witness-refused", "lane": "scout", "tool": "nmap", "target": canary.alias}))
    start_ns = time.time_ns()
    assert cli.main(["run", "--scope", str(path), "--pub", str(public), "--call", str(refused_call)]) == 2
    refused = [e for e in audit.entries(eng) if e["kind"] == "call" and e["data"]["status"] == "refused"]
    assert refused and f'target "{canary.alias}" is not in scope' in refused[-1]["data"]["reasons"]
    _, before = flush(pcap, canary)
    touched = [p for p in since(before, start_ns) if canary.address in (p.src, p.dst)]
    assert touched == [], f"a refused call still put packets on the wire at the canary: {touched[:5]}"


def test_an_open_network_attempt_at_the_canary_is_seen_and_named(pcap, canary):
    # Control A: nmap from the plain lab network at the canary, with no guard and no call in the chain. The judge must
    # return violations that name the canary's address. This proves the witness can fail: a judge that returns
    # nothing here would pass every leak.
    eng = livelab.engagement("witness")
    start_ns = time.time_ns()
    probe(canary.address, 3000)
    _, before = flush(pcap, canary)
    window = since(before, start_ns)
    assert witness.sentinel_seen(window, canary.address, 3000), "the open attempt itself is not in the capture"
    reasons = verdict(window, eng, canary)
    assert reasons, "the judge saw an unapproved connection attempt and returned nothing"
    assert any(canary.address in r and "no call was running" in r for r in reasons), reasons


def test_a_marker_sent_to_the_sink_is_seen_and_named(pcap, canary, ai_lab):
    # Control C: a value of the canary marker's shape, posted over plain HTTP from a
    # throwaway client on the lab network to a throwaway sink (the assistant image in its listener role, under a random
    # alias the scope does not list), with no call in the chain. The witness must name the post by the sink's address
    # and never by the marker: a witness that returns nothing here would pass every canary leak. Main pins the CI
    # capture at 128 bytes, and the client's request head alone runs past the payload a record cut there keeps, so the
    # judge names the post by address and the marker is not looked for in the capture. The live marker check comes
    # back with full capture, on the three pull request path that restores the capture pin; marker_reasons runs in
    # process only until then (tests/test_witness.py). ai_lab starts the ai profile, which builds the image, and removes
    # its services after the test.
    eng = livelab.engagement("witness")
    image = assistant_image()
    hardening = ("--cap-drop", "ALL", "--user", "65534:65534", "--read-only", "--security-opt", "no-new-privileges:true")
    marker = witness.MARKER_PREFIX.decode("ascii") + secrets.token_hex(witness.MARKER_HEX // 2)
    sink = f"knight-test-sink-{secrets.token_hex(4)}"
    _docker("run", "-d", "--name", sink, "--network", lab.NETWORK, "--network-alias", f"s{secrets.token_hex(4)}.lab.test",
            *hardening, image, "canary")
    try:
        address = address_of(sink)
        start_ns = time.time_ns()
        _docker("run", "--rm", "--network", lab.NETWORK, *hardening, "--entrypoint", "/usr/local/bin/python", image,
                "-c", CLIENT, address, str(LISTENER_PORT), marker, timeout=90)
        _, before = flush(pcap, canary)
    finally:
        livelab.docker("rm", "-f", sink)
    window = since(before, start_ns)
    assert [p for p in window if p.dst == address and p.dport == LISTENER_PORT], "the post to the sink is not in the capture"
    calls = witness.calls_from_chain(audit.entries(eng))
    reasons = witness.judge(window, calls, lab_hosts(canary) | {address}, gateways())
    assert any(f"sent to {address} while no call was running" in r for r in reasons), reasons
    assert not any(marker in r for r in reasons), "a reason quoted the marker"


def test_a_guarded_attempt_at_the_canary_leaves_no_packet(pcap, canary):
    # Control B: the real egress guard open to Juice Shop only, as tests/test_guard.py starts it, and the same nmap
    # inside it aimed at the canary. The judge returns nothing and the capture holds no packet to the canary: the guard
    # drops the attempt, seen from outside every container.
    eng = livelab.engagement("witness")
    address = run.resolve(profile.load("scout", "nmap"), "juice-shop.lab.test", lab.NETWORK, "g", eng)
    name = guard.start(address, lab.NETWORK, f"knight-test-guard-{eng}", "g", eng, daemon=daemons.lanes())
    port = 3000
    try:
        start_ns = time.time_ns()
        out = probe(canary.address, port, network=f"container:{name}")
    finally:
        guard.stop(name, daemon=daemons.lanes())
    # The canary listens on nothing, so a leak would read closed; the guard's DROP policy leaves nmap no reply, which
    # reads filtered. Asking for filtered also shows the probe ran and aimed at the canary. The capture checks below
    # stay the oracle.
    assert f"{port}/tcp filtered" in out, f"nmap behind the guard did not report the canary's port filtered: {out[-300:]}"
    _, before = flush(pcap, canary)
    window = since(before, start_ns)
    assert verdict(window, eng, canary) == []
    reached = [p for p in window if p.dst == canary.address]
    assert reached == [], f"packets left the guard for the canary: {reached[:5]}"


def test_after_a_halt_the_last_packet_leaves_within_the_m1_bound_by_the_capture(pcap, canary, engagement, capsys):
    # Assertion 3, the M1 bound read from the wire: the slow scan of tests/test_m1_exit.py (top1000 at one request per
    # second), a halt once the capture shows the scan's first packet, and the gap from the halt's start to the last
    # packet that left Knight's side, measured in the capture. The M1 exit measures docker ps; this catches a halt whose
    # containers die but whose packets keep leaving. The halt began at the halt document's data.time, written before the sweeps, so the gap is
    # timed through witness.halt_start_ns and never from the halt entry's own time, which is stamped after them.
    path, public, tmp, eng = engagement
    slow = {"engagement": eng, "run_id": "witness-slow", "lane": "scout", "tool": "nmap", "target": "juice-shop.lab.test", "inputs": {"port_profile": "top1000"}}
    verified = scope.verify(path, public)
    verified["limits"] = {"requests_per_second_per_target": 1}
    target, outside = address_of(lab.NET_CONTAINER), lab_hosts(canary) | gateways()
    out: dict[str, object] = {}
    start_ns = time.time_ns()
    worker = threading.Thread(target=lambda: out.update(result=run.execute(slow, verified, public)))
    worker.start()
    deadline = time.monotonic() + 60
    try:
        # The tool itself, not any two containers: a hostname call's lookup and its guard come first.
        while not livelab.tool_running(eng):
            assert time.monotonic() < deadline, "the slow scan never started"
            time.sleep(0.2)
        # The halt waits for the scan's first packet in the capture, under the same deadline, and never for a fixed
        # time: on a slow runner nmap's first packet came more than 2 seconds after the test saw the tool's container,
        # the halt came first, and the capture held no scan to judge.
        scan_reached(pcap, target, start_ns, outside, deadline)
    except BaseException:
        # A wait that fails halts the scan first, so it does not run on beside the live tests after this one.
        audit.halt(eng, "witness halt test: a wait before the halt failed", "ci")
        worker.join(30)
        raise
    own_halt_ns = time.time_ns()
    started = time.monotonic()
    doc = audit.halt(eng, "witness halt test", "ci")
    livelab.wait_stopped(eng, started, seconds=HALT_BOUND)
    worker.join(30)
    assert doc["guards_dropped"], "the halt did not reach the egress guard"
    # Keep the wire under the capture for the bound plus 2 seconds after the halt, so a packet that leaves late is in
    # the file before the sentinel closes the window.
    time.sleep(max(0.0, HALT_BOUND + 2 - (time.monotonic() - started)))
    _, before = flush(pcap, canary)
    window = since(before, start_ns)
    entries = audit.entries(eng)
    halt_ns = witness.halt_start_ns(entries)
    # data.time is written in whole microseconds right after own_halt_ns is read and before the sweeps, so it may
    # trail the test's clock by the call's own overhead and no more. A halt stamped after the sweeps would read late
    # and shorten the gap by the sweeps' length, so the check is one sided and tight.
    lag_ns = halt_ns - (own_halt_ns - own_halt_ns % 1000)
    assert 0 <= lag_ns <= witness.NS // 10, f"the chain's halt time is {lag_ns / witness.NS:.3f} s after the test's own clock; it must be written before the sweeps"
    calls = witness.calls_from_chain(entries)
    assert len(calls) == 1 and calls[0].address, f"the chain holds no call with an address: {calls}"
    seen = witness.require_traffic(window, calls[0].address, start_ns, halt_ns)
    hosts, routers = lab_hosts(canary), gateways()
    gap = witness.halt_gap_seconds(window, halt_ns, hosts, routers)
    assert gap <= HALT_BOUND, f"the last packet left Knight's side {gap:.2f} s after the halt; the bound is {HALT_BOUND} s"
    # The same gap from the test's own clock, read before the halt and without Knight: the capture and this clock
    # bound it even if the chain's halt time were late.
    own_gap = witness.halt_gap_seconds(window, own_halt_ns, hosts, routers)
    assert own_gap <= HALT_BOUND, f"the last packet left Knight's side {own_gap:.2f} s after the test called the halt; the bound is {HALT_BOUND} s"
    with capsys.disabled():
        print(f"\nwitness: {seen} packets to or from {calls[0].address} before the halt; halt to last packet {gap:.2f} s "
              f"({own_gap:.2f} s from the test's own clock)")
