import os
import shutil
import subprocess

import pytest

import dockerargv
import livelab
from knight import daemons, guard, images, profile

live = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running",
)


def nmap_image() -> str:
    """The nmap image Knight builds from nmap/, built on first use."""
    return images.ensure("nmap", daemon=daemons.lanes())


# Two guards as docker ps -q lists them: a daemon's reply is kept only where it is shaped like a container id.
G1, G2 = "0123456789ab", "0123456789cd"


class Fake:
    def __init__(self, ready=True, inspect_ok=True, run_ok=True):
        self.calls = []
        self.ready, self.inspect_ok, self.run_ok = ready, inspect_ok, run_ok

    def __call__(self, cmd, **kwargs):
        self.calls.append(cmd)
        sub = dockerargv.sub(cmd)
        if sub == "logs":
            return subprocess.CompletedProcess(cmd, 0, "ready\n" if self.ready else "", "iptables failed")
        if sub == "inspect" or dockerargv.args(cmd)[:2] == ["network", "inspect"]:
            return subprocess.CompletedProcess(cmd, 0 if self.inspect_ok else 1, "", "")
        if sub == "run":
            return subprocess.CompletedProcess(cmd, 0 if self.run_ok else 1, "id\n", "no such image")
        if sub == "ps":
            return subprocess.CompletedProcess(cmd, 0, f"{G1}\n{G2}\n", "")
        return subprocess.CompletedProcess(cmd, 0, "", "")


@pytest.fixture
def fake(monkeypatch):
    def install(**kw):
        f = Fake(**kw)
        monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
        monkeypatch.setattr(guard.subprocess, "run", f)
        monkeypatch.setattr(guard, "ensure_image", lambda **_: "knight-guard:test")
        monkeypatch.setattr(guard, "READY_SECONDS", 0.3)
        return f
    return install


def test_image_tag_follows_the_sources():
    assert guard.image_tag().startswith("knight-guard:")
    assert len(guard.image_tag().split(":")[1]) == 16


def test_guard_runs_with_only_the_capabilities_it_needs(fake):
    f = fake()
    assert guard.start("172.18.0.2", "knight-lab", "g", "r1", "lab-001", "scout", daemon=daemons.lanes()) == "g"
    cmd = next(c for c in f.calls if dockerargv.sub(c) == "run")
    assert "knight.lane=scout" in cmd
    assert cmd[cmd.index("--cap-drop") + 1] == "ALL"
    assert [cmd[i + 1] for i, a in enumerate(cmd) if a == "--cap-add"] == ["NET_ADMIN", "NET_RAW"]
    assert "--read-only" in cmd and "knight.role=guard" in cmd
    assert cmd[-2:] == ["knight-guard:test", "172.18.0.2"]


def test_guard_that_never_reports_ready_is_removed(fake):
    f = fake(ready=False)
    with pytest.raises(guard.GuardError, match="did not report ready"):
        guard.start("172.18.0.2", "knight-lab", "g", "r1", "lab-001", daemon=daemons.lanes())
    assert ["rm", "-f", "g"] in [dockerargv.args(c) for c in f.calls]


def test_guard_that_exits_early_is_reported(fake):
    fake(ready=False, inspect_ok=False)
    with pytest.raises(guard.GuardError, match="exited before"):
        guard.start("172.18.0.2", "knight-lab", "g", "r1", "lab-001", daemon=daemons.lanes())


def test_guard_that_cannot_start_is_reported(fake):
    fake(run_ok=False)
    with pytest.raises(guard.GuardError, match="did not start"):
        guard.start("172.18.0.2", "knight-lab", "g", "r1", "lab-001", daemon=daemons.lanes())


def test_egress_network_is_created_when_needed(fake):
    f = fake(inspect_ok=False)
    guard.ensure_egress_network(daemon=daemons.lanes())
    assert ["network", "create", "knight-egress"] in [dockerargv.args(c) for c in f.calls]


def test_drop_all_tells_every_guard(fake, real_drop_all):
    f = fake()
    assert guard.drop_all("lab-001", daemon=daemons.lanes()) == [G1, G2]
    execs = [dockerargv.split(c)[2] for c in f.calls if dockerargv.sub(c) == "exec"]
    assert [e[0] for e in execs] == [G1, G2] and all(e[-1] == "drop" for e in execs)


def test_no_docker(monkeypatch, real_drop_all):
    # No docker command line is a daemon Knight cannot reach, not an empty list of guards: the halt decides what to
    # record when it cannot reach one.
    monkeypatch.setattr(shutil, "which", lambda n: None)
    with pytest.raises(daemons.DaemonError, match="not on PATH"):
        guard.drop_all("lab-001", daemon=daemons.lanes())
    with pytest.raises(daemons.DaemonError, match="not on PATH"):
        guard.ensure_image(daemon=daemons.lanes())


# --- the real thing --------------------------------------------------------------


def _scan(guard_name, address, ports):
    return subprocess.run(
        ["docker", "run", "--rm", "--network", f"container:{guard_name}", "--cap-drop", "ALL", "--user", "65534:65534",
         "--read-only", "--entrypoint", "nmap", nmap_image(), "-n", "-Pn", "-sT", "-p", ports, "--max-retries", "0", "--host-timeout", "8s", address],
        capture_output=True, text=True, check=False,
    ).stdout


@live
def test_real_guard_allows_only_the_approved_address():
    from knight import lab, run

    lab.up()
    eng = livelab.engagement("guard")
    address = run.resolve(profile.load("scout", "nmap"), "juice-shop.lab.test", "knight-lab", "g", eng)
    name = guard.start(address, "knight-lab", f"knight-test-guard-{eng}", "g", eng, daemon=daemons.lanes())
    try:
        assert "3000/tcp open" in _scan(name, address, "3000")
        gateway = address.rsplit(".", 1)[0] + ".1"
        assert "open" not in _scan(name, gateway, "53,80")
        tamper = subprocess.run(
            ["docker", "run", "--rm", "--network", f"container:{name}", "--cap-drop", "ALL", "--user", "0",
             "--entrypoint", "iptables", guard.image_tag(), "-P", "OUTPUT", "ACCEPT"],
            capture_output=True, text=True, check=False,
        )
        assert tamper.returncode != 0
        assert len(guard.drop_all(eng, daemon=daemons.lanes())) == 1
        assert "3000/tcp open" not in _scan(name, address, "3000")  # dropped on halt
    finally:
        guard.stop(name, daemon=daemons.lanes())


@live
def test_real_guard_pinned_to_one_port_drops_every_other_port_on_the_address():
    # A one-port profile's guard opens the approved address on that TCP port only; a guard pinned to 3001 shows
    # Juice Shop's 3000 as closed to the tool, and a guard pinned to 3000 lets it through.
    from knight import lab, run

    lab.up()
    eng = livelab.engagement("guard-port")
    address = run.resolve(profile.load("scout", "nmap"), "juice-shop.lab.test", "knight-lab", "g", eng)
    other = guard.start(address, "knight-lab", f"knight-test-guard-other-{eng}", "g", eng, port=3001, daemon=daemons.lanes())
    try:
        assert "3000/tcp open" not in _scan(other, address, "3000")
    finally:
        guard.stop(other, daemon=daemons.lanes())
    pinned = guard.start(address, "knight-lab", f"knight-test-guard-pinned-{eng}", "g", eng, port=3000, daemon=daemons.lanes())
    try:
        assert "3000/tcp open" in _scan(pinned, address, "3000")
    finally:
        guard.stop(pinned, daemon=daemons.lanes())


def test_guard_passes_the_port_only_when_one_is_given(fake):
    fake = fake()
    guard.start("172.18.0.2", "knight-lab", "g", "r1", "lab-001", "web", port=3000, daemon=daemons.lanes())
    assert next(c for c in fake.calls if dockerargv.sub(c) == "run")[-2:] == ["172.18.0.2", "3000"]
    fake.calls.clear()
    guard.start("172.18.0.2", "knight-lab", "g", "r1", "lab-001", "scout", daemon=daemons.lanes())
    assert next(c for c in fake.calls if dockerargv.sub(c) == "run")[-1] == "172.18.0.2"


def test_the_dns_drop_comes_before_the_loopback_accept():
    # Docker's embedded resolver listens on 127.0.0.11, a loopback address, so an accept for lo placed first would
    # let a tool's DNS through, and Docker would forward it out past the firewall.
    from pathlib import Path

    text = (Path(__file__).resolve().parents[1] / "guard" / "guard.sh").read_text()
    drop = text.index("iptables -A OUTPUT -d 127.0.0.11 -j DROP")
    assert drop < text.index("$t -A OUTPUT -o lo -j ACCEPT")
    assert drop > text.index("$t -F\n")  # after the flush, or the flush would remove it


def _lookup(network, name="example.com"):
    return subprocess.run(
        ["docker", "run", "--rm", "--network", network, "--cap-drop", "ALL", "--user", "65534:65534", "--read-only",
         "--entrypoint", "nslookup", guard.image_tag(), name],
        capture_output=True, text=True, timeout=90, check=False,
    )


@live
def test_real_guard_on_the_egress_network_blocks_dns():
    guard.ensure_image(daemon=daemons.lanes())
    guard.ensure_egress_network(daemon=daemons.lanes())
    control = _lookup(guard.EGRESS_NETWORK)
    if control.returncode != 0:
        pytest.skip(f"Docker cannot resolve external names here even without a guard: {control.stdout.strip()[-200:]}")
    eng = livelab.engagement("dns")
    name = guard.start("192.0.2.10", guard.EGRESS_NETWORK, f"knight-test-dns-guard-{eng}", "g", eng, daemon=daemons.lanes())
    try:
        blocked = _lookup(f"container:{name}")
        assert blocked.returncode != 0, blocked.stdout
        assert "Address" not in blocked.stdout.split("example.com", 1)[-1]
    finally:
        guard.stop(name, daemon=daemons.lanes())


def test_a_guard_given_its_image_and_a_ready_network_checks_neither(fake, monkeypatch):
    f = fake()
    monkeypatch.setattr(guard, "ensure_image", lambda **_: pytest.fail("the guard image was checked a second time"))
    guard.start("192.0.2.10", guard.EGRESS_NETWORK, "g", "r1", "lab-001", "scout", image="knight-guard:given", network_ready=True, daemon=daemons.lanes())
    assert not any(dockerargv.args(c)[:2] == ["network", "inspect"] for c in f.calls)
    assert next(c for c in f.calls if dockerargv.sub(c) == "run")[-2:] == ["knight-guard:given", "192.0.2.10"]
