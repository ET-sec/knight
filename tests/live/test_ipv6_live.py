"""3.7a PR2 exit, live: a family 6 call reaches the lab's IPv6 half behind a guard open to one address.

Runs in CI's lab job with KNIGHT_LAB_TESTS=1, on the networks Knight's own code
made: knight-egress from guard.ensure_egress_network and the lab from
`knight lab up` with lab/compose.ipv6.yaml (lab.up). Nothing here creates a
network by hand. A runner's Docker may give no IPv6; `lab.up` then brings the
lab up IPv4 only. The module reads the families both networks carry first and
writes them to the log. With IPv6 on the lab network the reach tests run and the
last test skips; without it the reach tests skip, naming why, and the last test
shows a family 6 call refused as untested while an IPv4 call still runs. CI's lab
job sets KNIGHT_EXPECT_LAB_IPV6=1, and there a lab without IPv6 fails the reach
tests instead of skipping them. The fallback itself is unit tested in
tests/test_run.py (the no path parametrized test) and tests/test_lab.py.

The capture witness filters on the run's IPv4 range, so the IPv6 packets these
tests send are judged by the scans themselves, never by the witness.
"""

from __future__ import annotations

import json
import os
import re
import shutil
from pathlib import Path
from typing import Any

import pytest

import livelab
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
import realknight
import sealed
from knight import anchor, audit, container, daemons, guard, images, lab, profile, run

pytestmark = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running and the lab up",
)

# lab/compose.ipv6.yaml: Juice Shop's fixed address in the lab's ULA /64, the one address the scope lists (the /120 it
# sits in also held the gateway, the decoy at ::66 and the sink at ::99), and the network's gateway, which the file
# names and Docker gives the bridge; the families fixture checks the daemon reports it there.
JUICE_V6 = "fd7c:25d:384a:1::10"
LAB_OWNED = "fd7c:25d:384a:1::10/128"
LAB_GATEWAY_V6 = "fd7c:25d:384a:1::1"
LAB_DECOY_V6 = "fd7c:25d:384a:1::66"
# Set in CI's lab job, where the lab network must carry IPv6.
EXPECT_LAB_IPV6 = "KNIGHT_EXPECT_LAB_IPV6"
NMAP = {"run_id": "ipv6", "lane": "scout", "tool": "nmap", "inputs": {"port_profile": "top100"}}
OPEN = re.compile(r"^(\d+)/tcp\s+open\b", re.M)
# The guard's neighbour discovery lines (sandbox/guard/guard.sh), deleted in the guard's own namespace by a root container with
# NET_ADMIN, then the neighbour cache emptied, so the next connection has to solicit its neighbour again.
CUT_ND = (
    "set -eu\n"
    "for kind in neighbour-solicitation neighbour-advertisement; do\n"
    "  for chain in OUTPUT INPUT; do\n"
    "    ip6tables -D \"$chain\" -p ipv6-icmp --icmpv6-type \"$kind\" -m hl --hl-eq 255 -j ACCEPT\n"
    "  done\n"
    "done\n"
    "ip -6 neigh flush dev eth0\n"
)


@pytest.fixture(scope="module")
def families(request, tmp_path_factory) -> dict[str, Any]:
    """The families knight-egress and knight-lab carry on the lanes daemon, as Knight's code made them, written to the log.

    A module fixture is set up before tests/conftest.py's private home, anchor seams and tripwire, so it sets its own
    for its run: daemons.lanes reads the home's knight.toml, and the operator's must not decide the daemon here.
    """
    base = tmp_path_factory.getbasetemp()
    with realknight.untouched(realknight.REAL_ROOTS), pytest.MonkeyPatch.context() as m:
        m.setenv("KNIGHT_HOME", str(tmp_path_factory.mktemp("families-home")))
        m.setattr(anchor, "anchor_path", lambda: base / "no-anchor" / "anchor.toml")
        m.setattr(anchor, "STOP_AT", base)
        why = lab.up()
        box = container.backend(daemons.lanes())
        config = livelab.docker("network", "inspect", lab.NETWORK, "--format", "{{json .IPAM.Config}}")
        assert config.returncode == 0, config.stderr
        found = {
            "daemon": daemons.lanes().name,
            guard.EGRESS_NETWORK: sorted(str(n) for n in box.egress_subnets()),
            lab.NETWORK: sorted(str(n) for n in box.lab_subnets()),
            "lab_ipam_config": json.loads(config.stdout),
            "lab_gateways": {str(n): None if g is None else str(g) for n, g in box.lab_gateways()},
            "lab_ipv4_only_because": why,
        }
    reporter = request.config.pluginmanager.get_plugin("terminalreporter")
    if reporter is not None:
        reporter.write_line(f"ipv6 live: networks as Knight made them: {json.dumps(found)}")
    return found


def carries_v6(found: dict[str, Any], network: str) -> bool:
    return any(":" in n for n in found[network])


def lab_ipv6_or_skip(found: dict[str, Any]) -> dict[str, Any]:
    """`found` when the lab network carries IPv6. Without it a reach test skips, naming why, or fails where the lab job
    sets KNIGHT_EXPECT_LAB_IPV6=1: the lab's IPv6 half is a fixed unique local /64 on an internal bridge, so CI's Docker
    gives it without any host IPv6, and a lab job that lost it must not pass green."""
    if carries_v6(found, lab.NETWORK):
        return found
    why = (f"the lab network carries IPv4 only here ({found['lab_ipv4_only_because'] or 'no IPv6 subnet'}), "
           "so the reach tests cannot run")
    if os.environ.get(EXPECT_LAB_IPV6) == "1":
        pytest.fail(f"{why}, and {EXPECT_LAB_IPV6}=1 says this lab must carry IPv6")
    pytest.skip(f"{why}; test_on_a_daemon_without_ipv6_a_family_6_call_is_refused_as_untested_and_ipv4_still_runs ran instead")


@pytest.fixture
def lab6(families) -> dict[str, Any]:
    """The families, for a reach test that needs IPv6 on the lab network (see lab_ipv6_or_skip)."""
    return lab_ipv6_or_skip(families)


def signed6(tmp_path: Path, eng: str, owned: str = LAB_OWNED) -> tuple[Path, dict[str, Any]]:
    """The lab scope for `eng` with Juice Shop's name and one IPv6 range, by default Juice Shop's address alone as a
    /128, with its owner's statement, and address_families [4, 6], signed by a throwaway key: (public key, verified
    scope)."""
    _, public, verified = livelab.signed(
        tmp_path, eng,
        targets=["juice-shop.lab.test", owned],
        authorization={"mode": "self_owned", "owner_statement": "I own and operate every target in this lab.",
                       "owned": [{"range": owned, "statement": "an IPv6 address fixed in lab/compose.ipv6.yaml"}]},
        address_families=[4, 6],
        limits={"requests_per_second_per_target": 20},
    )
    return public, verified


def scan(guard_name: str, address: str, ports: str) -> str:
    """nmap's connect scan from inside a guard's namespace, as a tool there sends it: -6 for an IPv6 address."""
    six = ["-6"] if ":" in address else []
    return livelab.docker(
        "run", "--rm", "--network", f"container:{guard_name}", "--cap-drop", "ALL", "--user", "65534:65534", "--read-only",
        "--entrypoint", "nmap", images.ensure("nmap", daemon=daemons.lanes()), *six, "-n", "-Pn", "-sT", "-p", ports,
        "--max-retries", "0", "--host-timeout", "8s", address,
    ).stdout


def opened(text: str) -> list[str]:
    return OPEN.findall(text)


def started(eng: str) -> list[dict[str, Any]]:
    return [e["data"] for e in audit.read(eng) if e["kind"] == "call_started"]


def reported_v6_gateway(found: dict[str, Any]) -> str:
    """The IPv6 gateway the daemon reports for the lab network, from its address configuration as inspect prints it."""
    (gateway,) = [entry.get("Gateway") for entry in found["lab_ipam_config"] if ":" in entry.get("Subnet", "")]
    return gateway


def test_the_lab_ipv6_gateway_is_the_one_its_compose_file_names(lab6):
    # With no gateway named, Docker gave the lab's IPv6 bridge the first free address of the network's
    # ip_range, ::100, while this module probed ::1. lab/compose.ipv6.yaml names ::1 now, and the daemon must report it,
    # as Knight's own read of the lab's gateways must.
    assert reported_v6_gateway(lab6) == LAB_GATEWAY_V6, lab6["lab_ipam_config"]
    assert lab6["lab_gateways"]["fd7c:25d:384a:1::/64"] == LAB_GATEWAY_V6


def test_a_family_6_call_to_the_lab_ipv6_gateway_is_refused_before_the_claim(lab6, tmp_path):
    # The gateway is the Docker host's side of the lab bridge. A scope that lists it opens nothing there: the call is
    # refused before the claim, as the target's doing, and no container starts.
    gateway = reported_v6_gateway(lab6)
    eng = livelab.engagement("ipv6-gateway")
    public, verified = signed6(tmp_path, eng, f"{gateway}/128")
    result = run.execute({**NMAP, "engagement": eng, "target": gateway, "address_family": 6}, verified, public)
    assert result.status == "refused" and result.failure_class == "target_caused", result.reasons
    assert result.reasons == [f"{gateway!r} is the gateway of fd7c:25d:384a:1::/64, a subnet of the lab network, which is the Docker host's side of the bridge; Knight does not connect to it"]
    assert started(eng) == []


def test_a_family_6_nmap_call_reaches_the_lab_ipv6_address_and_records_it(lab6, tmp_path):
    # The exit: a family 6 call, signed for Juice Shop's IPv6 address, runs nmap with -6 at Juice Shop's unique local address
    # behind a guard open to that address alone, finds port 3000 open, and the record and the chain say so.
    eng = livelab.engagement("ipv6")
    public, verified = signed6(tmp_path, eng)
    result = run.execute({**NMAP, "engagement": eng, "target": JUICE_V6, "address_family": 6}, verified, public)
    assert result.status == "done", result.reasons
    assert result.argv[:2] == ["nmap", "-6"] and result.argv[-1] == JUICE_V6
    xml = sealed.evidence_bytes(eng, result.evidence_sha256).decode()
    assert f'addr="{JUICE_V6}" addrtype="ipv6"' in xml and 'portid="3000"' in xml
    assert any(a["port"] == 3000 and a["state"] == "open" for a in result.assets)
    record = json.loads(sealed.text(result.record))
    assert record["call"]["address_family"] == 6 and record["call"]["resolved_address"] == JUICE_V6
    assert record["egress"]["network"] == lab.NETWORK and record["egress"]["allowed"] == JUICE_V6
    assert "family_untested" not in record
    assert [s["address"] for s in started(eng)] == [JUICE_V6]


def test_naabu_finds_the_lab_ula_port(lab6, tmp_path):
    # naabu 2.8.0 reads both families by default, so its family 6 arguments are none; this is the pin that it reaches an
    # IPv6 address as written and reports Juice Shop's port there.
    eng = livelab.engagement("ipv6-naabu")
    public, verified = signed6(tmp_path, eng)
    result = run.execute({**NMAP, "tool": "naabu", "engagement": eng, "target": JUICE_V6, "address_family": 6}, verified, public)
    assert result.status == "done", result.reasons
    assert any(a["address"] == JUICE_V6 and a["port"] == 3000 and a["state"] == "open" for a in result.assets), result.assets


def test_a_family_6_lab_name_resolves_its_ula_and_connects(lab6, tmp_path):
    # A family 6 lab name is listed with nmap's -6 behind the resolve guard, answers with its address in the lab's IPv6
    # subnet, and the scan connects there.
    eng = livelab.engagement("ipv6-name")
    public, verified = signed6(tmp_path, eng)
    result = run.execute({**NMAP, "engagement": eng, "target": "juice-shop.lab.test", "address_family": 6}, verified, public)
    assert result.status == "done", result.reasons
    assert result.call["resolved_address"] == JUICE_V6 and result.argv[:2] == ["nmap", "-6"]
    assert any(a["port"] == 3000 and a["state"] == "open" for a in result.assets)
    assert [s["address"] for s in started(eng)] == [JUICE_V6]


def test_real_guard_reaches_one_lab_ipv6_address_and_nothing_else(lab6):
    # A guard open to Juice Shop's IPv6 address: its port reads open there, while the network's IPv6 gateway, Juice
    # Shop's own IPv4 address and Docker's resolver stay out of reach, and a root process in the namespace without
    # NET_ADMIN cannot open ip6tables.
    eng = livelab.engagement("ipv6-guard")
    v4 = run.resolve(profile.load("scout", "nmap"), "juice-shop.lab.test", lab.NETWORK, "g", eng)
    name = guard.start(JUICE_V6, lab.NETWORK, f"knight-test-guard6-{eng}", "g", eng, daemon=daemons.lanes())
    try:
        assert "3000" in opened(scan(name, JUICE_V6, "3000"))
        assert opened(scan(name, LAB_GATEWAY_V6, "53,80,3000")) == []
        assert opened(scan(name, v4, "3000")) == []
        lookup = livelab.docker(
            "run", "--rm", "--network", f"container:{name}", "--cap-drop", "ALL", "--user", "65534:65534", "--read-only",
            "--entrypoint", "nslookup", guard.image_tag(), "juice-shop.lab.test", timeout=90,
        )
        assert lookup.returncode != 0, lookup.stdout
        tamper = livelab.docker(
            "run", "--rm", "--network", f"container:{name}", "--cap-drop", "ALL", "--user", "0",
            "--entrypoint", "ip6tables", guard.image_tag(), "-P", "OUTPUT", "ACCEPT",
        )
        assert tamper.returncode != 0
        assert "3000" in opened(scan(name, JUICE_V6, "3000"))
    finally:
        guard.stop(name, daemon=daemons.lanes())


def test_a_guard_open_to_another_lab_ipv6_address_does_not_reach_juice_shop(lab6):
    # The other side of the one address rule: a second guard, open to the decoy's IPv6 address in the same /64, cannot
    # reach Juice Shop's IPv6 address, so the allowance is that address and not the subnet it sits in. The guard's DROP
    # policy leaves nmap no reply, which reads filtered; asking for filtered also shows the scan ran and aimed at the
    # port, so a scan that never ran cannot pass as one the guard stopped.
    eng = livelab.engagement("ipv6-other")
    name = guard.start(LAB_DECOY_V6, lab.NETWORK, f"knight-test-other6-{eng}", "g", eng, daemon=daemons.lanes())
    try:
        out = scan(name, JUICE_V6, "3000")
        assert opened(out) == []
        assert re.search(r"^3000/tcp\s+filtered\b", out, re.M), f"nmap behind the guard did not report Juice Shop's port filtered: {out[-300:]}"
    finally:
        guard.stop(name, daemon=daemons.lanes())


def test_without_the_neighbor_discovery_lines_an_ipv6_call_cannot_connect(lab6):
    # The guard's DROP policy covers ICMPv6 too, so neighbour discovery passes only through its own lines: with them
    # deleted and the neighbour cache emptied, the approved address cannot be reached at all. The lines are what open
    # the link, and nothing else does.
    eng = livelab.engagement("ipv6-nd")
    name = guard.start(JUICE_V6, lab.NETWORK, f"knight-test-nd-{eng}", "g", eng, daemon=daemons.lanes())
    try:
        assert "3000" in opened(scan(name, JUICE_V6, "3000"))
        cut = livelab.docker(
            "run", "--rm", "--network", f"container:{name}", "--cap-drop", "ALL", "--cap-add", "NET_ADMIN", "--user", "0",
            "--entrypoint", "/bin/sh", guard.image_tag(), "-c", CUT_ND,
        )
        assert cut.returncode == 0, cut.stderr
        assert opened(scan(name, JUICE_V6, "3000")) == []
    finally:
        guard.stop(name, daemon=daemons.lanes())


def test_a_halt_drops_ipv6_too(lab6):
    # A halt tells every guard of the engagement to drop all traffic; an IPv6 guard drops its one address as an IPv4
    # guard does.
    eng = livelab.engagement("ipv6-halt")
    name = guard.start(JUICE_V6, lab.NETWORK, f"knight-test-halt6-{eng}", "g", eng, daemon=daemons.lanes())
    try:
        assert "3000" in opened(scan(name, JUICE_V6, "3000"))
        assert len(guard.drop_all(eng, daemon=daemons.lanes())) == 1
        assert opened(scan(name, JUICE_V6, "3000")) == []
    finally:
        guard.stop(name, daemon=daemons.lanes())


def test_on_a_daemon_without_ipv6_a_family_6_call_is_refused_as_untested_and_ipv4_still_runs(families, tmp_path):
    # The fallback branch: with the lab network IPv4 only, a family 6 call on a lab name is refused before any lookup as
    # untested, which no run credential counts, and the same call in family 4 still runs.
    if carries_v6(families, lab.NETWORK):
        # The same words on every run, since scripts/system-skips.toml lists a reason in full; `families` wrote the ranges to the log.
        pytest.skip("the lab network carries IPv6 here, so the reach tests ran instead")
    eng = livelab.engagement("ipv6-fallback")
    public, verified = signed6(tmp_path, eng)
    six = run.execute({**NMAP, "engagement": eng, "target": "juice-shop.lab.test", "address_family": 6}, verified, public)
    assert six.status == "refused" and six.failure_class == "policy"
    assert six.reasons == [f"no IPv6 path from this machine: {lab.NETWORK} on the Docker daemon {families['daemon']} carries IPv4 only"]
    assert json.loads(sealed.text(six.record))["family_untested"] is True and started(eng) == []
    four = run.execute({**NMAP, "engagement": eng, "target": "juice-shop.lab.test"}, verified, public)
    assert four.status == "done", four.reasons
    assert any(a["port"] == 3000 and a["state"] == "open" for a in four.assets)
