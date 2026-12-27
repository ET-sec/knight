"""knight-net's route off the lab, from the Mac's side, as assertions.

Runs on a Mac with the CyberLab volume open and knight-net started by `sandbox/vm/knight-net.sh start`, under knight-net's own
run profile (sandbox/vm/sandbox-net-run.sb). Opt in with KNIGHT_NET_TESTS=1, and name the target with
KNIGHT_NET_EGRESS_TARGET=<IPv4 address>:<port>: a web listener of the owner's own, started for this module alone on a
high port of a host off this Mac (another machine, at an address of its own), never a service that host already runs
and never a public host (decision 3 of plan r2). It answers every GET with one line, the value of
KNIGHT_NET_EGRESS_BANNER, for example:

    mkdir -p /tmp/knight-egress && echo "$KNIGHT_NET_EGRESS_BANNER" > /tmp/knight-egress/index.html
    python3 -m http.server <port> --bind <address> --directory /tmp/knight-egress

KNIGHT_NET_EGRESS_SECOND may name a second address on that host's network, which must never be reached; the module
skips without the target and the banner. Nothing here dials a public address: the refused cases are addresses the
relay refuses before any dial, ports and addresses no turn names, and 192.0.2.1, a documentation address that carries
no packet anywhere if a refusal were ever missed.

The guest side is a container on knight-net's daemon, the alpine image sandbox/vm/provision-net.sh pulls: its connections leave
the guest through the rootless daemon's network process (rootlesskit with gvisor-tap-vsock), the path the turn rewrites
(the Mac's check 4). The route is the one the run loop opens (daemons.open_route and close_route), with the real relay
under its own profile and the real turn. A full `knight run` of the browse and replay.race profiles off the lab is not
in this module; the live probes planned before that road opens are to cover a browse call's recording proxy through the route.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

import livelab
from knight import confine, daemons, failure, netrelay

pytestmark = pytest.mark.skipif(
    os.environ.get("KNIGHT_NET_TESTS") != "1" or sys.platform != "darwin",
    reason="set KNIGHT_NET_TESTS=1 on a Mac with knight-net running",
)

VM = Path(__file__).resolve().parents[2] / "sandbox/vm"
# Pinned by index digest; sandbox/vm/provision-net.sh pulls exactly this while the build profile allows it.
ALPINE = "alpine:3.24@sha256:be2656061b536c1883c4034790e21d0a09c5aaaf51968b89368a3c0371ea2c9a"
# Lima's host alias in the guest, where the turn sends the approved address and port.
ALIAS = "192.168.5.2"
# A documentation address (TEST-NET-1): no turn names it, and it carries no packet anywhere.
NOWHERE = "192.0.2.1"
BURST = 8


@pytest.fixture(scope="module")
def net():
    inst = confine.instance(confine.NET)
    if inst is None or inst.get("status") != "Running":
        pytest.fail("knight-net is not running; sandbox/vm/knight-net.sh start")
    found = daemons.knight_net()
    if found is None:
        pytest.fail(f"knight-net's docker socket {daemons.knight_net_socket()} is not there; sandbox/vm/knight-net.sh start")
    return found


@pytest.fixture(scope="module")
def target():
    """The owner's listener, as (address, port, banner); the module skips without it."""
    named, banner = os.environ.get("KNIGHT_NET_EGRESS_TARGET", ""), os.environ.get("KNIGHT_NET_EGRESS_BANNER", "")
    if not named or not banner:
        pytest.skip("set KNIGHT_NET_EGRESS_TARGET=<IPv4>:<port> and KNIGHT_NET_EGRESS_BANNER to the owner's listener")
    address, _, port = named.rpartition(":")
    approved, to = netrelay.approved(address, int(port))
    assert to >= 1024, "the target's port is a high port of the module's own, never a service the host already runs"
    return approved, to, banner


@pytest.fixture
def free_port():
    """No call is open: nothing holds the relay's port, on any address."""
    assert confine.relay_port_problems() == ([], []), "something holds port 60023; no call may run while this module does"


def fetch(net, url, *, count=1):
    """What `count` GETs of `url`, sent at once by a container on knight-net's daemon, each got: a list of bodies, an
    empty string for a request that did not connect within five seconds."""
    script = " ".join(f"(wget -q -T 5 -O /tmp/{i} {url} || : > /tmp/{i}) &" for i in range(count)) + " wait; " + \
        "; ".join(f"cat /tmp/{i}; echo '<end>'" for i in range(count))
    out = livelab.docker("run", "--rm", "--label", f"knight.engagement={livelab.engagement('net-egress')}", ALPINE, "sh", "-c", script,
                         daemon=net, timeout=120)
    assert out.returncode == 0, out.stderr
    return [body.strip() for body in out.stdout.split("<end>")[:count]]


def reached(net, address, port):
    return fetch(net, f"http://{address}:{port}/")[0]


@pytest.fixture
def route(net, target, free_port):
    address, port, _ = target
    opened = daemons.open_route(address, port)
    try:
        yield opened
    finally:
        _, problems = daemons.close_route(opened)
        assert problems == [], problems


def test_with_no_call_open_the_alias_port_reaches_nothing(net, free_port):
    assert reached(net, ALIAS, netrelay.RELAY_PORT) == ""
    assert confine.turn_problems() == []


def test_the_turn_carries_the_guest_to_the_approved_address_and_port_alone(net, target, route):
    address, port, banner = target
    # The tool's own connection: to the approved address and port, turned to the relay, which dials it.
    assert reached(net, address, port) == banner
    # Guest root dialling the relay's port itself reaches the approved address and nothing else.
    assert reached(net, ALIAS, netrelay.RELAY_PORT) == banner
    # No other port, no other address: the run profile denies the host agent every dial but the relay's port.
    assert reached(net, address, port + 1) == ""
    assert reached(net, NOWHERE, port) == ""
    second = os.environ.get("KNIGHT_NET_EGRESS_SECOND")
    if second:
        assert reached(net, second, port) == ""


def test_with_the_turn_removed_the_approved_address_is_not_reached(net, target, route):
    address, port, banner = target
    assert reached(net, address, port) == banner
    done = subprocess.run([str(VM / "knight-net.sh"), "unturn"], capture_output=True, text=True, timeout=180, check=False)
    assert done.returncode == 0 and done.stdout.strip() == "unturn: pass", (done.returncode, done.stdout, done.stderr)
    # Guest root removed the turn: the connection is a real outbound dial by the host agent, which the profile denies.
    assert reached(net, address, port) == ""


def test_a_race_burst_and_a_browse_through_the_relay_arrive_whole(net, target, route):
    # A burst of GETs at once, as replay.race sends one, and a browser's fetch of the page: every one through the one
    # relay, each answered.
    address, port, banner = target
    assert fetch(net, f"http://{address}:{port}/", count=BURST) == [banner] * BURST


def test_e4b_a_recorded_browser_map_through_the_road_keeps_its_recorders_log(net, target, free_port):
    """The first call through the guard, the recorder and the road at once.
    Beside E4, a browser map of the owner's listener runs on knight-net behind its recording relay, through the route:
    the guard opens the target to the relay's user alone, the relay dials it and records what the browser sent, and the
    route carries that dial. The relay ends whole with the page's request in its capture, and the route, closed here for its counts, says it
    carried a connection and an answer, so a map that went round the road fails.
    Owed to the Mac window, after the hold lift lands: off a Mac, and on a Mac before the lift, it does not run."""
    import hashlib
    import json
    import secrets
    from datetime import UTC, datetime, timedelta

    from knight import container, guard, images, profile, relaycall, run

    address, port, _ = target
    eng = livelab.engagement("net-e4b")
    box = container.Docker(net)
    prof = profile.load("web", "api-map", catalog_profile="browser")
    image = images.tag("browser")
    relay_image = images.tag(relaycall.FOLDER)
    for tag in (image, relay_image):
        assert livelab.docker("image", "inspect", tag, daemon=net).returncode == 0, f"knight-net holds no {tag}; knight net images export"
    call = secrets.token_hex(16)
    deadline = datetime.now(UTC) + timedelta(minutes=10)
    seccomp = hashlib.sha256(profile.seccomp_path(prof.seccomp).read_bytes()).hexdigest()
    isolation = container.Isolation(guard.EGRESS_NETWORK, "e4b", eng, "web", allowed=address, port=port,
                                    guard_image=box.guard_image(eng), holder_image=box.holder_image(eng), call_id=call, attempt=1,
                                    deadline=deadline, until=deadline + timedelta(seconds=120), seccomp_sha256=seccomp)
    argv = prof.argv({"scheme": "http", "port": port}, {"resolved_ip": address, "target": address, "api_map.pages": json.dumps(["/"])})
    name = f"knight-test-e4b-{secrets.token_hex(6)}"
    opened = daemons.open_route(address, port)
    try:
        outcome = box.run(prof, argv, image, isolation, name=name, timeout=prof.timeout_seconds,
                          relay=run.relay_for(prof, relay_image, address, port, address))
    finally:
        livelab.docker("rm", "-f", name, f"{name}-relay", f"{name}-guard", f"{name}-holder", daemon=net)
        carried, problems = daemons.close_route(opened)
    assert problems == [] and carried.get("connections", 0) >= 1 and carried.get("from_target", 0) > 0, (carried, problems)
    report = outcome.relay
    assert report is not None and report.complete and not report.garbled, report
    assert report.counts["requests_forwarded"] >= 1 and report.counts["upstream_connections"] >= 1, report.counts
    entries = json.loads(report.capture)["log"]["entries"]
    assert any(e["request"]["url"].endswith("/") and e["response"]["status"] == 200 for e in entries), entries
    assert isinstance(outcome.relay_guard, guard.Counts) and outcome.relay_guard.v4 >= 1, outcome.relay_guard


def test_after_the_route_closes_nothing_is_left(net, target, free_port):
    address, port, banner = target
    opened = daemons.open_route(address, port)
    assert reached(net, address, port) == banner
    counts, problems = daemons.close_route(opened)
    assert problems == [] and counts.get("connections", 0) >= 1 and counts.get("from_target", 0) > 0, counts
    assert confine.relay_port_problems() == ([], []) and confine.turn_problems() == []
    assert reached(net, ALIAS, netrelay.RELAY_PORT) == "" and reached(net, address, port) == ""


def test_the_relay_refuses_this_macs_own_address_and_its_gateway_before_any_dial(net, target, free_port):
    _, port, _ = target
    own = sorted(str(a) for a in netrelay.own_addresses() if not a.is_loopback and not a.is_link_local)
    gateways = sorted(str(a) for a in netrelay.default_gateways())
    assert own and gateways, (own, gateways)
    for address in (own[0], gateways[0]):
        with pytest.raises(daemons.RouteError) as caught:
            daemons.open_route(address, port)
        assert caught.value.failure_class == failure.POLICY, caught.value
    assert confine.relay_port_problems() == ([], [])
