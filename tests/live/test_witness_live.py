"""The capture witness: what crossed the lab's wire, read from a packet capture (pcap) the continuous integration
(CI) lab job records on the runner host, is checked against the audit chain (tests/witness.py holds the reader and
the judge).

The capture runs outside every container and outside Knight's code; it is not out of reach of the CI user, who has
sudo on a hosted runner. The workflow's capture steps start tcpdump before the live tests and name the file in
KNIGHT_WITNESS_PCAP; the stop step after them fails the job when the kernel dropped a packet. Opt in with
KNIGHT_LAB_TESTS=1. On a laptop without a capture the module skips; in the lab job a missing capture raises at
collection and fails the job, because a witness that skips there passes nothing.

The tests' own containers, a canary under a random alias and a probe that connects to it, run on the lab network from
the images Knight builds and carry no knight.engagement label, so a halt leaves them alone. Every docker command
goes through livelab.docker, never docker logs, so the log driver setting of Knight's own containers cannot touch
them.
"""

from __future__ import annotations

import ipaddress
import json
import os
import secrets
import shutil
import sys
import time
from dataclasses import dataclass
from pathlib import Path

import pytest
import yaml

import livelab
import witness
from knight import daemons, guard, images, lab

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
    probe(canary.address, port)
    deadline = time.monotonic() + FLUSH_SECONDS
    while True:
        capture = witness.read_capture(pcap.read_bytes(), live=True)
        assert capture.malformed == [], f"the capture holds records the reader cannot read: {capture.malformed[:5]}"
        sentinel = [p.ns for p in capture.packets if p.dst == canary.address and p.dport == port]
        if sentinel:
            return capture, [p for p in capture.packets if p.ns < sentinel[0]]
        assert time.monotonic() < deadline, f"the capture never showed the sentinel to {canary.address}:{port} within {FLUSH_SECONDS} s"
        time.sleep(0.2)


# --- fixtures --------------------------------------------------------------------------------------------------------


@pytest.fixture
def pcap() -> Path:
    """The capture the CI steps write, named by KNIGHT_WITNESS_PCAP; read here, never at import, so the policy job
    (no KNIGHT_LAB_TESTS) never asks for it."""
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
