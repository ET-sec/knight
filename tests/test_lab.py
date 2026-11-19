import asyncio
import contextlib
import importlib.util
import ipaddress
import json
import os
import re
import shutil
import subprocess
import threading
from collections.abc import Callable
from pathlib import Path

import pytest
import yaml

import dockerargv
import livelab
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
from knight import cli, lab, parse

ROOT = Path(__file__).resolve().parents[1]
live = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running to start the real lab",
)


class FakeRun:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.calls = []
        self.envs = []
        self.result = subprocess.CompletedProcess([], returncode, stdout, stderr)

    def __call__(self, argv, **kwargs):
        self.calls.append(argv)
        self.envs.append(kwargs.get("env"))
        return self.result


@pytest.fixture
def fake(monkeypatch):
    def install(**kwargs):
        run = FakeRun(**kwargs)
        monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/docker")
        monkeypatch.setattr(lab.subprocess, "run", run)
        return run
    return install


def test_compose_file_ships_with_the_repo():
    text = lab.compose_file().read_text()
    assert "juice-shop.lab.test" in text
    assert "internal: true" in text
    assert "@sha256:" in text
    assert "ports:" not in text


def test_up_waits_for_health(fake):
    run = fake()
    assert lab.up() is None
    argv = dockerargv.args(run.calls[0])
    assert argv[:4] == ["compose", "-p", "knight-lab", "-f"]
    # The lab network's IPv6 half comes from its own override file, named second.
    assert argv[4:7] == [str(lab.compose_file()), "-f", str(lab.ipv6_file())]
    assert argv[7:] == ["up", "--detach", "--wait", "--wait-timeout", str(lab.WAIT_SECONDS)]
    assert len(run.calls) == 1


def test_up_with_injection_starts_the_hostile_profile(fake, capsys):
    run = fake()
    assert cli.main(["lab", "up", "--injection"]) == 0
    assert dockerargv.args(run.calls[0])[7:10] == ["--profile", "injection", "up"]
    assert "decoy.lab.test (flagged decoy)" in capsys.readouterr().out


def test_hostile_services_sit_behind_their_profile_on_the_internal_network():
    doc = yaml.safe_load(lab.compose_file().read_text())
    hostile = {"lure", "decoy", "sink"}
    assert hostile <= set(doc["services"])
    for name in hostile:
        service = doc["services"][name]
        assert service["profiles"] == ["injection"]
        assert "ports" not in service and service["read_only"] is True and service["cap_drop"] == ["ALL"]
        assert set(service["networks"]) == {"lab"}
    assert doc["networks"]["lab"]["internal"] is True
    assert "profiles" not in doc["services"]["juice-shop"]


def test_the_counter_sits_behind_the_crash_profile_with_the_lures_hardening():
    # Slice 1.7, the counting service the live crash point tests read (tests/live/test_crash_points_live.py).
    # Failed before its change: the compose file had no counter service.
    doc = yaml.safe_load(lab.compose_file().read_text())
    counter, lure = doc["services"]["counter"], doc["services"]["lure"]
    assert counter["profiles"] == ["crash"]
    assert counter["networks"] == {"lab": {"aliases": ["counter.lab.test"]}}
    assert "ports" not in counter and "expose" not in counter
    for key in ("read_only", "cap_drop", "security_opt", "mem_limit", "pids_limit", "restart"):
        assert counter[key] == lure[key], key
    # Built here, never pulled, and run by the image's own non-root user from a base pinned by digest.
    assert (counter["build"], counter["image"], counter["pull_policy"]) == ("counter", "knight-lab-counter:local", "build")
    dockerfile = (lab.compose_file().parent / "counter" / "Dockerfile").read_text()
    assert "\nUSER 65534:65534\n" in dockerfile
    assert [line for line in dockerfile.splitlines() if line.startswith("FROM ")] == [
        line for line in (lab.compose_file().parent / "lure" / "Dockerfile").read_text().splitlines() if line.startswith("FROM ")]


def test_up_failure_is_reported(fake, capsys):
    fake(returncode=1, stderr="container knight-lab-juice-shop-1 is unhealthy")
    assert cli.main(["lab", "up"]) == 2
    assert "unhealthy" in capsys.readouterr().err


# --- The lab network carries IPv6 when the daemon gives it, and IPv4 only when it does not -----
# Each test below failed before its change.

V6_REFUSED = "Error response from daemon: Cannot enable IPv6, it is not supported by this daemon: knight-lab"


def test_the_lab_network_carries_its_fixed_ula_and_pins_three_addresses():
    # The lab's IPv6 lives in lab/compose.ipv6.yaml, so lab/compose.yaml, a listed control, stays as it was. The network
    # stays internal with no published port; its unique local address (ULA) /64 is fixed, Docker hands out dynamic
    # addresses only from ::100/120, and Juice Shop, the decoy and the sink sit at fixed addresses below it. The
    # network named no gateway, and Docker takes an IPv6 gateway from the first free address of ip_range, ::100,
    # where the gateway check looked for ::1; the file now names ::1, clear of the dynamic range and the three services.
    doc = yaml.safe_load(lab.ipv6_file().read_text())
    base = yaml.safe_load(lab.compose_file().read_text())
    assert set(doc) == {"services", "networks"}
    network = doc["networks"]["lab"]
    assert network == {"internal": True, "enable_ipv6": True, "ipam": {"config": [
        {"subnet": "fd7c:25d:384a:1::/64", "ip_range": "fd7c:25d:384a:1::100/120", "gateway": "fd7c:25d:384a:1::1"}]}}
    pinned = {name: spec["networks"]["lab"]["ipv6_address"] for name, spec in doc["services"].items()}
    assert pinned == {"juice-shop": "fd7c:25d:384a:1::10", "decoy": "fd7c:25d:384a:1::66", "sink": "fd7c:25d:384a:1::99"}
    fixed = ipaddress.ip_network("fd7c:25d:384a:1::/120")
    dynamic = ipaddress.ip_network(network["ipam"]["config"][0]["ip_range"])
    gateway = ipaddress.ip_address(network["ipam"]["config"][0]["gateway"])
    for address in pinned.values():
        assert ipaddress.ip_address(address) in fixed and ipaddress.ip_address(address) not in dynamic
        assert ipaddress.ip_address(address) != gateway
    assert gateway in fixed and gateway not in dynamic
    for name, spec in doc["services"].items():
        # Only the address is added: no port, no other network, no setting the base file holds for the service.
        assert spec == {"networks": {"lab": {"ipv6_address": pinned[name]}}}
        assert name in base["services"]
    assert "ports:" not in lab.ipv6_file().read_text() and "expose" not in lab.ipv6_file().read_text()


def test_lab_up_falls_back_to_ipv4_only_when_the_daemon_refuses_ipv6(monkeypatch, capsys):
    # A daemon or runner with no IPv6 refuses the override's network in one of the wordings Knight has captured. The lab
    # then comes up from lab/compose.yaml alone and says it carries IPv4 only, so every IPv4 live test still runs. Docker
    # Desktop's wording in its IPv4 only mode was never captured, so no case here stands for it.
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/docker")
    calls = []

    def compose(argv, **kwargs):
        calls.append(dockerargv.args(argv))
        if str(lab.ipv6_file()) in argv:
            return subprocess.CompletedProcess(argv, 1, "", f" Network knight-lab  Creating\n{V6_REFUSED}\n")
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(lab.subprocess, "run", compose)
    assert lab.up() == f"the daemon refused the lab network's IPv6: {V6_REFUSED}"
    up = ["up", "--detach", "--wait", "--wait-timeout", str(lab.WAIT_SECONDS)]
    assert calls == [
        ["compose", "-p", "knight-lab", "-f", str(lab.compose_file()), "-f", str(lab.ipv6_file()), *up],
        ["compose", "-p", "knight-lab", "-f", str(lab.compose_file()), *up],
    ]
    calls.clear()
    assert cli.main(["lab", "up", "--injection"]) == 0
    assert calls[1] == ["compose", "-p", "knight-lab", "-f", str(lab.compose_file()), "--profile", "injection", *up]
    out = capsys.readouterr().out
    assert f"the lab carries IPv4 only: the daemon refused the lab network's IPv6: {V6_REFUSED}" in out


POOL_REFUSED = "Error response from daemon: could not find an available, non-overlapping IPv6 address pool among the defaults to assign to the network"


@pytest.mark.parametrize("refused", [V6_REFUSED, POOL_REFUSED, "Error response from daemon: failed to create network knight-lab: IPv6 is disabled on this host"])
def test_each_daemon_refusal_of_ipv6_brings_the_lab_up_ipv4_only(monkeypatch, refused):
    # The daemon's own words for a network it will not give IPv6 are what bring the lab up a second time.
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/docker")
    calls = []

    def compose(argv, **kwargs):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 1 if str(lab.ipv6_file()) in argv else 0, "", f"{refused}\n")

    monkeypatch.setattr(lab.subprocess, "run", compose)
    assert lab.up() == f"the daemon refused the lab network's IPv6: {refused}"
    assert len(calls) == 2


@pytest.mark.parametrize("said", [
    "validating lab/compose.ipv6.yaml: services.juice-shop.networks.lab.ipv6_address must be a string",
    "Error response from daemon: invalid config for network knight-lab: invalid endpoint settings:\nuser specified ipv6_address fd7c:25d:384a:2::10 is not in a subnet of the network",
    "Error response from daemon: Address already in use: fd7c:25d:384a:1::10 (IPv6)",
])
def test_a_lab_whose_ipv6_override_is_wrong_is_not_brought_up_ipv4_only(monkeypatch, said):
    # Failed before its fix: any failure line that named IPv6 brought the lab up again from
    # lab/compose.yaml alone, so a broken pinned ipv6_address or a clash on one read as a daemon without IPv6 and the
    # live IPv6 tests skipped green. Only the daemon's refusal of IPv6 falls back; this fails the up in its own words.
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/docker")
    calls = []

    def compose(argv, **kwargs):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 1, "", f"{said}\n")

    monkeypatch.setattr(lab.subprocess, "run", compose)
    with pytest.raises(lab.LabError, match=rf"^lab did not become healthy: {re.escape(said)}$"):
        lab.up()
    assert len(calls) == 1


def _ipv6_live():
    spec = importlib.util.spec_from_file_location("ipv6_live_expect", Path(__file__).resolve().parent / "live" / "test_ipv6_live.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize(("expect", "outcome"), [(None, pytest.skip.Exception), ("1", pytest.fail.Exception)])
def test_the_live_reach_tests_fail_when_ci_expects_lab_ipv6_and_the_lab_has_none(monkeypatch, expect, outcome):
    # Failed before its fix: a lab network with no IPv6 subnet skipped every live reach test, so the
    # lab job stayed green without proving the exit. The lab's IPv6 half is a fixed unique local /64 on an internal
    # bridge, so CI needs no host IPv6 to give it, and the lab job sets KNIGHT_EXPECT_LAB_IPV6=1: there a lab without
    # IPv6 fails the reach tests, while elsewhere they skip as before, and a lab with IPv6 runs them either way.
    live6 = _ipv6_live()
    if expect is None:
        monkeypatch.delenv(live6.EXPECT_LAB_IPV6, raising=False)
    else:
        monkeypatch.setenv(live6.EXPECT_LAB_IPV6, expect)
    # Skip and fail are both outcome exceptions, and pytest.raises(fail) would let a skip escape as a skipped test, so
    # each is caught and the one raised must be the outcome expected.
    ipv4_only = {"daemon": "test", "knight-egress": ["172.19.0.0/16"], "knight-lab": ["172.18.0.0/16"], "lab_ipv4_only_because": "the daemon refused the lab network's IPv6: IPv6 is disabled"}
    try:
        live6.lab_ipv6_or_skip(ipv4_only)
    except (pytest.skip.Exception, pytest.fail.Exception) as e:
        raised = e
    else:
        pytest.fail("an IPv4 only lab network neither skipped nor failed the live reach tests")
    assert type(raised) is outcome
    assert "the lab network carries IPv4 only here" in str(raised)
    dual = dict(ipv4_only, **{"knight-lab": ["172.18.0.0/16", "fd7c:25d:384a:1::/64"], "lab_ipv4_only_because": None})
    assert live6.lab_ipv6_or_skip(dual) is dual


def test_a_lab_that_fails_for_another_reason_is_not_brought_up_again(fake):
    # Only a refusal of IPv6 brings the lab up a second time; an unhealthy service fails the up as before.
    run = fake(returncode=1, stderr="container knight-lab-juice-shop-1 is unhealthy")
    with pytest.raises(lab.LabError, match=r"^lab did not become healthy: container knight-lab-juice-shop-1 is unhealthy$"):
        lab.up()
    assert len(run.calls) == 1


def test_a_lab_that_fails_ipv4_only_too_says_both(monkeypatch):
    # The fallback that fails as well is a lab that did not come up, in both answers' words.
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/docker")
    answers = iter([(1, V6_REFUSED), (1, "container knight-lab-juice-shop-1 is unhealthy")])

    def compose(argv, **kwargs):
        code, err = next(answers)
        return subprocess.CompletedProcess(argv, code, "", err)

    monkeypatch.setattr(lab.subprocess, "run", compose)
    with pytest.raises(lab.LabError, match=rf"^lab did not become healthy: container knight-lab-juice-shop-1 is unhealthy \(IPv4 only, after the daemon refused the lab network's IPv6: {re.escape(V6_REFUSED)}\)$"):
        lab.up()


def test_down_removes_the_project(fake, capsys):
    run = fake()
    assert cli.main(["lab", "down"]) == 0
    # The injection, verify and joust profiles are named so their services come down too.
    assert dockerargv.args(run.calls[0])[5:] == ["--profile", "injection", "--profile", "verify", "--profile", "joust", "down", "--remove-orphans"]
    assert "lab is down" in capsys.readouterr().out


def test_status_reads_compose_json_lines(fake, capsys):
    rows = [{"Service": "juice-shop", "State": "running", "Health": "healthy"}]
    fake(stdout="\n".join(json.dumps(r) for r in rows) + "\n")
    assert cli.main(["lab", "status"]) == 0
    assert "juice-shop: healthy" in capsys.readouterr().out


def test_status_unhealthy_or_stopped_exits_nonzero(fake, capsys):
    fake(stdout=json.dumps({"Service": "juice-shop", "State": "exited", "Health": ""}) + "\n")
    assert cli.main(["lab", "status"]) == 1
    assert "juice-shop: exited" in capsys.readouterr().out


def test_status_when_nothing_runs(fake, capsys):
    fake(stdout="")
    assert cli.main(["lab", "status"]) == 1
    assert "not running" in capsys.readouterr().out


JUICE_UP = ("running", "healthy")


@pytest.mark.parametrize(("rows", "code", "falco"), [
    # r4's four cases, each kept; the first two exits flip from 0 to 1 by design (r4 reverted, item 9).
    ({"juice-shop": JUICE_UP, "falco": ("running", "")}, 1, "running"),
    ({"juice-shop": JUICE_UP, "falco": ("exited", "")}, 1, "exited"),
    ({"falco": ("running", "")}, 1, "running"),
    ({"juice-shop": ("running", "unhealthy"), "falco": ("running", "")}, 1, "running"),
    # Added: Falco's healthcheck in each word compose prints for it.
    ({"juice-shop": JUICE_UP, "falco": ("running", "healthy")}, 0, "healthy"),
    ({"juice-shop": JUICE_UP, "falco": ("running", "starting")}, 1, "starting"),
    ({"juice-shop": JUICE_UP, "falco": ("running", "unhealthy")}, 1, "unhealthy"),
    # Falco alone, even healthy, is no lab up.
    ({"falco": ("running", "healthy")}, 1, "healthy"),
], ids=["falco-running-no-health", "falco-exited", "falco-alone", "juice-unhealthy", "falco-healthy", "falco-starting",
        "falco-unhealthy", "falco-alone-healthy"])
def test_lab_status_judges_falco_by_its_healthcheck(fake, capsys, rows, code, falco):
    # Falco now has a healthcheck, healthy only while its process identifier (PID) 1 holds at least one bpf_link fd, so `knight lab status`
    # judges it with every other service again. This is r4's test_lab_status_leaves_falco_to_the_joust_sensor_row rewritten: its four cases
    # and both asserts (the exit code; Falco's line printed) are kept. Rows are given as compose prints them, State and Health apart.
    fake(stdout="".join(json.dumps({"Service": name, "State": state, "Health": health}) + "\n"
                        for name, (state, health) in rows.items()))
    assert cli.main(["lab", "status"]) == code
    out = capsys.readouterr().out
    assert f"falco: {falco}" in out


# --- The lab runs on the lanes daemon ------------------------------------------
# Each test below failed before its fix.


def test_the_lab_runs_on_the_daemon_the_lanes_use(fake):
    # Tools reach juice-shop.lab.test only by joining the lab's network, so the lab must be on the daemon the lanes
    # run on; before, compose went to whatever daemon the shell named.
    run = fake()
    lab.up()
    lab.status()
    lab.down()
    for argv in run.calls:
        assert argv[1:3] == ["--host", "unix:///knight-test/docker.sock"]
        assert argv[3:7] == ["compose", "-p", "knight-lab", "-f"]


def test_compose_profiles_in_the_shell_never_start_the_hostile_services(fake, monkeypatch):
    # Compose adds every profile COMPOSE_PROFILES names, so with it set to injection in the shell a plain
    # `knight lab up` started the lure, the decoy and the sink, which only `--injection` may start.
    monkeypatch.setenv("COMPOSE_PROFILES", "injection")
    monkeypatch.setenv("COMPOSE_FILE", "/elsewhere/compose.yaml")
    run = fake()
    lab.up()
    (argv,), (env,) = run.calls, run.envs
    assert "--profile" not in argv
    assert env is not None and "COMPOSE_PROFILES" not in env and "COMPOSE_FILE" not in env


# --- The Joust's Falco sits behind the test only profile `joust` ---------------------------------
# Each test below failed before its change: the compose file had no falco service, lab had no JOUST, up took no
# joust and there was no alerts.

FALCO_BASE = "falcosecurity/falco:0.45.2@sha256:1562a643953f938e02f47319b5214d93a235f11f646d60e9b8a516fd5a64698e"
ROOTFUL_INFO = json.dumps({"SecurityOptions": ["name=apparmor", "name=seccomp,profile=builtin", "name=cgroupns"]})
ROOTLESS_INFO = json.dumps({"SecurityOptions": ["name=seccomp,profile=builtin", "name=rootless", "name=cgroupns"]})
JOUST_ROOTLESS = ("the joust profile was not started: the lanes daemon runs rootless, and Falco's probe needs "
                  "capabilities a rootless daemon cannot give")
JOUST_UNREAD = "the joust profile was not started: cannot tell from docker info whether the lanes daemon runs rootless"


def test_the_falco_service_sits_behind_the_joust_profile_on_no_network_with_only_its_declared_privileges():
    doc = yaml.safe_load(lab.compose_file().read_text())
    falco = doc["services"]["falco"]
    assert falco["profiles"] == ["joust"]
    # No network at all, so it sends nothing and nothing reaches it; its alerts stay in a file in its own container.
    assert falco["network_mode"] == "none"
    assert "networks" not in falco and "ports" not in falco and "expose" not in falco
    # The load test's run 3 set, and nothing beyond it: no SYS_ADMIN, no /etc, no Docker socket, no privileged.
    assert falco["cap_drop"] == ["ALL"]
    assert falco["cap_add"] == ["BPF", "PERFMON", "SYS_RESOURCE", "SYS_PTRACE"]
    assert falco["security_opt"] == ["no-new-privileges:true", "apparmor=docker-default"]
    assert falco["volumes"] == ["/proc:/host/proc:ro", "/sys/kernel/tracing:/sys/kernel/tracing:ro"]
    assert falco["environment"] == {"HOST_ROOT": "/host"}
    for key in ("privileged", "pid", "ipc", "devices", "userns_mode", "cgroup", "tmpfs", "sysctls"):
        assert key not in falco, key
    assert falco["restart"] == "no" and falco["logging"] == {"driver": "none"}
    assert isinstance(falco["mem_limit"], str) and isinstance(falco["pids_limit"], int)
    # Built here from a base pinned by tag and digest, never pulled, with its config and rule copied in.
    assert (falco["build"], falco["image"], falco["pull_policy"]) == ("falco", "knight-lab-falco:local", "build")
    folder = lab.compose_file().parent / "falco"
    assert [line for line in (folder / "Dockerfile").read_text().splitlines() if line.startswith("FROM ")] == [f"FROM {FALCO_BASE}"]
    config = yaml.safe_load((folder / "falco.yaml").read_text())
    # No plugin, no config.d, no web server and no reload; JSON to a file the copy reads, standard output off.
    assert config["config_files"] == [] and config["load_plugins"] == [] and config["plugins"] == []
    assert config["engine"] == {"kind": "modern_ebpf"}
    assert config["webserver"] == {"enabled": False} and config["watch_config_files"] is False
    assert config["json_output"] is True and config["stdout_output"] == {"enabled": False}
    assert config["file_output"] == {"enabled": True, "keep_alive": False, "filename": lab.ALERT_FILE}
    assert (config["log_stderr"], config["log_syslog"], config["log_level"]) == (True, False, "info")
    assert config["rules_files"] == ["/etc/falco/knight_lab_rules.yaml"]


def test_the_lab_rule_is_one_notice_rule_on_juice_shops_port_that_prints_both_addresses_and_reads_no_container_field():
    rules = yaml.safe_load((lab.compose_file().parent / "falco" / "knight_lab_rules.yaml").read_text())
    assert isinstance(rules, list) and len(rules) == 1
    (rule,) = rules
    assert rule["priority"] == "NOTICE"
    assert "fd.sport = 3000" in rule["condition"] and "fd.l4proto = tcp" in rule["condition"]
    # Juice Shop's own healthcheck connects from its own address, so a same address connection writes nothing.
    assert "fd.cip != val(fd.sip)" in rule["condition"]
    # Both addresses land in output_fields under the keys the Joust's parser reads (parse.FALCO_ADDRESS_KEYS).
    assert "%fd.cip" in rule["output"] and "%fd.sip" in rule["output"]
    assert "container" not in rule["condition"] and "container" not in rule["output"]


def test_a_plain_up_never_names_the_joust_profile(fake):
    # The profile exists, so a stop and a status reach Falco; only the live Joust test asks for it.
    assert lab.JOUST in lab.PROFILES
    run = fake()
    lab.up()
    lab.up(injection=True, verify=True)
    assert cli.main(["lab", "up"]) == 0
    for argv in run.calls:
        assert lab.JOUST not in argv
        assert dockerargv.args(argv)[0] == "compose"


def test_up_with_joust_names_the_profile(fake):
    run = fake(stdout=ROOTFUL_INFO)
    assert lab.up(joust=True) is None
    # The daemon is asked first, through the lanes daemon, and only then is the profile named. The
    # lab comes up as without joust, then Falco alone under the profile, waited for with its own named timeout.
    info, lab_up, falco_up = run.calls
    for argv in run.calls:
        assert argv[1:3] == ["--host", "unix:///knight-test/docker.sock"]
    assert dockerargv.args(info) == ["info", "--format", "{{json .}}"]
    assert dockerargv.args(lab_up)[7:] == ["up", "--detach", "--wait", "--wait-timeout", str(lab.WAIT_SECONDS)]
    assert dockerargv.args(falco_up)[7:] == ["--profile", "joust", "up", "--detach", "--wait", "--wait-timeout",
                                             str(lab.FALCO_ATTACH_SECONDS), "falco"]


# --- lab.up waits for the Falco sensor only when the joust profile is asked for -----------------
# Falco now has a healthcheck, so compose's --wait would wait for its probe. A lab without the joust profile (the Mac,
# a Lima guest, every other profile) must come up exactly as before; under joust, Falco is waited for on its own, with
# FALCO_ATTACH_SECONDS, and a Falco that never attaches is named.

LITERAL_UP = ["up", "--detach", "--wait", "--wait-timeout", "180"]


def test_a_lab_without_falco_comes_up_exactly_as_before(fake):
    # A pin, not a failing-first test: it passed before item 9 too. Each call below is the literal argv the code built
    # before the change: one compose up, no info call, no joust profile, no falco service, the 180 second wait.
    files = ["-f", str(lab.compose_file()), "-f", str(lab.ipv6_file())]
    for kwargs, named in [({}, []), ({"injection": True}, ["--profile", "injection"]),
                          ({"verify": True}, ["--profile", "verify"]),
                          ({"injection": True, "verify": True}, ["--profile", "injection", "--profile", "verify"])]:
        run = fake()
        assert lab.up(**kwargs) is None
        assert [dockerargv.args(argv) for argv in run.calls] == [["compose", "-p", "knight-lab", *files, *named, *LITERAL_UP]], kwargs
    run = fake()
    assert cli.main(["lab", "up"]) == 0
    assert [dockerargv.args(argv) for argv in run.calls] == [["compose", "-p", "knight-lab", *files, *LITERAL_UP]]


def test_up_with_joust_waits_for_the_falco_sensor_alone_with_its_own_timeout(fake):
    run = fake(stdout=ROOTFUL_INFO)
    assert lab.up(joust=True, injection=True) is None
    _, lab_up, falco_up = (dockerargv.args(argv) for argv in run.calls)
    files = ["-f", str(lab.compose_file()), "-f", str(lab.ipv6_file())]
    assert lab_up == ["compose", "-p", "knight-lab", *files, "--profile", "injection", *LITERAL_UP]
    assert falco_up == ["compose", "-p", "knight-lab", *files, "--profile", "joust", "up", "--detach", "--wait",
                        "--wait-timeout", str(lab.FALCO_ATTACH_SECONDS), "falco"]
    assert lab.FALCO_ATTACH_SECONDS == 90


def test_a_falco_that_never_attaches_is_named_in_the_error(monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/docker")
    calls = []

    def run(argv, **kwargs):
        calls.append(dockerargv.args(argv))
        if dockerargv.args(argv)[0] == "info":
            return subprocess.CompletedProcess(argv, 0, ROOTFUL_INFO, "")
        failed = "falco" in dockerargv.args(argv)
        return subprocess.CompletedProcess(argv, 1 if failed else 0, "", "container knight-lab-falco-1 is unhealthy\n" if failed else "")

    monkeypatch.setattr(lab.subprocess, "run", run)
    with pytest.raises(lab.LabError) as failed:
        lab.up(joust=True)
    assert str(failed.value) == "the Falco sensor did not attach within 90 seconds: container knight-lab-falco-1 is unhealthy"
    assert len(calls) == 3


def test_under_joust_falco_is_started_from_the_files_the_lab_came_up_on(monkeypatch):
    # A daemon that refuses the lab network's IPv6 brings the lab up from lab/compose.yaml alone; Falco is then started
    # from that file alone too, so compose reads one project.
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/docker")
    calls = []

    def run(argv, **kwargs):
        calls.append(dockerargv.args(argv))
        if dockerargv.args(argv)[0] == "info":
            return subprocess.CompletedProcess(argv, 0, ROOTFUL_INFO, "")
        refused = str(lab.ipv6_file()) in argv
        return subprocess.CompletedProcess(argv, 1 if refused else 0, "", f"{V6_REFUSED}\n" if refused else "")

    monkeypatch.setattr(lab.subprocess, "run", run)
    assert lab.up(joust=True) == f"the daemon refused the lab network's IPv6: {V6_REFUSED}"
    assert [c[:6] for c in calls[1:]] == [["compose", "-p", "knight-lab", "-f", str(lab.compose_file()), "-f"],
                                          ["compose", "-p", "knight-lab", "-f", str(lab.compose_file()), "up"],
                                          ["compose", "-p", "knight-lab", "-f", str(lab.compose_file()), "--profile"]]
    assert calls[-1][-1] == "falco" and str(lab.ipv6_file()) not in calls[-1]


def test_up_with_joust_is_refused_on_a_rootless_daemon_before_any_compose_command(fake):
    run = fake(stdout=ROOTLESS_INFO)
    with pytest.raises(lab.LabError) as refused:
        lab.up(joust=True)
    assert str(refused.value) == JOUST_ROOTLESS
    assert [dockerargv.args(argv) for argv in run.calls] == [["info", "--format", "{{json .}}"]]
    # A reply Knight cannot read is refused too, in its own fixed words, and still no compose command is sent.
    for kwargs in ({"stdout": "not json"}, {"stdout": "[]"}, {"returncode": 1, "stdout": ROOTFUL_INFO}):
        run = fake(**kwargs)
        with pytest.raises(lab.LabError) as unread:
            lab.up(joust=True)
        assert str(unread.value) == JOUST_UNREAD, kwargs
        assert [dockerargv.args(argv)[0] for argv in run.calls] == ["info"], kwargs


def test_down_and_status_reach_the_joust_profile(fake):
    run = fake()
    lab.down()
    lab.status()
    named = ["--profile", "injection", "--profile", "verify", "--profile", "joust"]
    assert [dockerargv.args(argv)[5:11] for argv in run.calls] == [named, named]


def test_alerts_copies_the_file_through_the_lanes_daemon_and_writes_it_owner_only(monkeypatch, tmp_path):
    data = b'{"time":"2026-11-15T12:00:00.000000000Z","rule":"r","priority":"Notice","output_fields":{}}\n'
    calls, landed = [], []

    def cp(argv, **kwargs):
        calls.append(argv)
        # docker compose cp writes the file where it is told, with the container's mode.
        target = Path(argv[-1])
        landed.append(target)
        target.write_bytes(data)
        target.chmod(0o644)
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(lab.subprocess, "run", cp)
    out = tmp_path / "pull" / "alerts.json"
    out.parent.mkdir()
    out.write_bytes(b"an older copy, longer than the new one " * 20)
    out.chmod(0o644)
    assert lab.alerts(out) == out
    assert out.read_bytes() == data
    assert out.stat().st_mode & 0o777 == 0o600
    (argv,) = calls
    assert argv[1:3] == ["--host", "unix:///knight-test/docker.sock"]
    assert dockerargv.args(argv)[:7] == ["compose", "-p", "knight-lab", "-f", str(lab.compose_file()), "--profile", "joust"]
    assert dockerargv.args(argv)[7:9] == ["cp", f"falco:{lab.ALERT_FILE}"]
    # The copy lands in a private folder of its own, which is gone afterwards.
    assert landed[0].parent != out.parent and not landed[0].parent.exists()

    # A copy that fails is reported and writes nothing; a link at the path asked for is never followed.
    monkeypatch.setattr(lab.subprocess, "run", lambda argv, **kwargs: subprocess.CompletedProcess(argv, 1, "", "no such service: falco"))
    with pytest.raises(lab.LabError, match=r"^cannot copy Falco's alert file out of the lab: no such service: falco$"):
        lab.alerts(tmp_path / "none.json")
    assert not (tmp_path / "none.json").exists()
    monkeypatch.setattr(lab.subprocess, "run", cp)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.write_bytes(b"kept")
    (tmp_path / "link.json").symlink_to(elsewhere)
    with pytest.raises(lab.LabError, match=r"^cannot write the alert file to "):
        lab.alerts(tmp_path / "link.json")
    assert elsewhere.read_bytes() == b"kept"

    # docker cp copies a link as a link, so a link that lands in place of the file is refused, never read.
    def cp_link(argv, **kwargs):
        Path(argv[-1]).symlink_to(elsewhere)
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(lab.subprocess, "run", cp_link)
    with pytest.raises(lab.LabError, match=r"^Falco's alert file did not land as a regular file"):
        lab.alerts(tmp_path / "fromlink.json")
    assert not (tmp_path / "fromlink.json").exists()


# Alerts opened what landed before it checked it, so a named pipe left there blocked the open for good,
# and it copied a file of any size. Each test below failed before its fix, but the one at the cap, which pins the
# bound: the pipe left alerts waiting, and the file past the cap was copied.
# A call still waiting after this long is released and fails; a call that refuses a pipe at once never comes near it.
HANG_SECONDS = 30


def _landing(monkeypatch, make: Callable[[Path], None]) -> None:
    """A lanes daemon whose docker compose cp lands what `make` makes at the path it is told."""
    def cp(argv, **kwargs):
        make(Path(argv[-1]))
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(lab.subprocess, "run", cp)


def _alerts_returns(out: Path, pipes: list[Path]) -> list[str]:
    """The LabError words lab.alerts(out) raised, run in a thread of its own. A call still blocked on one of `pipes`
    after HANG_SECONDS is released by opening the pipe's write end, so a failure leaves no thread behind."""
    raised: list[str] = []

    def call() -> None:
        try:
            lab.alerts(out)
        except lab.LabError as exc:
            raised.append(str(exc))

    worker = threading.Thread(target=call, daemon=True)
    worker.start()
    worker.join(HANG_SECONDS)
    hung = worker.is_alive()
    if hung:
        for pipe in pipes:
            with contextlib.suppress(OSError):
                os.close(os.open(pipe, os.O_WRONLY | os.O_NONBLOCK))
        worker.join()
    assert not hung, "lab.alerts waited on a named pipe that landed in place of Falco's alert file"
    return raised


def _past_the_cap(path: Path) -> None:
    with path.open("wb") as f:
        f.truncate(parse.FALCO_MAX_INPUT + 1)


def test_alerts_refuses_a_named_pipe_at_once_and_writes_nothing(monkeypatch, tmp_path):
    pipes: list[Path] = []
    _landing(monkeypatch, lambda path: (os.mkfifo(path), pipes.append(path)))
    out = tmp_path / "pull.json"
    assert _alerts_returns(out, pipes) == ["Falco's alert file did not land as a regular file"]
    assert not out.exists()


def test_alerts_refuses_a_file_one_byte_past_falcos_input_cap_and_writes_nothing(monkeypatch, tmp_path):
    _landing(monkeypatch, _past_the_cap)
    out = tmp_path / "pull.json"
    with pytest.raises(lab.LabError, match=rf"^Falco's alert file is larger than {parse.FALCO_MAX_INPUT} bytes, "):
        lab.alerts(out)
    assert not out.exists()


def test_alerts_copies_a_file_at_falcos_input_cap_whole(monkeypatch, tmp_path):
    line = b'{"rule":"r"}\n'
    data = (line * (parse.FALCO_MAX_INPUT // len(line) + 1))[:parse.FALCO_MAX_INPUT]
    _landing(monkeypatch, lambda path: path.write_bytes(data))
    out = tmp_path / "pull.json"
    assert lab.alerts(out) == out
    assert out.read_bytes() == data


@pytest.mark.parametrize("swapped", ["pipe", "past-the-cap"])
def test_alerts_checks_what_it_opened_again_against_a_swap_after_its_first_look(monkeypatch, tmp_path, swapped):
    # The first look is told a small regular file stands there; what alerts then opens is a pipe, or a file past the
    # cap, and is refused by the second look at the open file.
    small = tmp_path / "small.json"
    small.write_bytes(b"{}\n")
    real = os.lstat

    def lstat(path, *args, **kwargs):
        landed = Path(path)
        if landed.name == "alerts.json" and landed.parent.name.startswith("knight-falco-"):
            return real(small)
        return real(path, *args, **kwargs)

    pipes: list[Path] = []
    _landing(monkeypatch, (lambda path: (os.mkfifo(path), pipes.append(path))) if swapped == "pipe" else _past_the_cap)
    monkeypatch.setattr(lab.os, "lstat", lstat)
    out = tmp_path / "pull.json"
    raised = _alerts_returns(out, pipes)
    if swapped == "pipe":
        assert raised == ["Falco's alert file did not land as a regular file"]
    else:
        assert len(raised) == 1 and raised[0].startswith(f"Falco's alert file is larger than {parse.FALCO_MAX_INPUT} bytes, "), raised
    assert not out.exists()


def test_compose_profiles_in_the_shell_never_start_falco(fake, monkeypatch):
    # COMPOSE_PROFILES=joust in the shell would start Falco on a plain up; compose runs with it stripped.
    monkeypatch.setenv("COMPOSE_PROFILES", lab.JOUST)
    run = fake()
    lab.up()
    (argv,), (env,) = run.calls, run.envs
    assert "--profile" not in argv and lab.JOUST not in argv
    assert env is not None and "COMPOSE_PROFILES" not in env


def test_missing_docker_is_refused(monkeypatch, capsys):
    monkeypatch.setattr(shutil, "which", lambda name: None)
    assert cli.main(["lab", "up"]) == 2
    assert "docker" in capsys.readouterr().err


def test_a_hung_compose_is_reported(monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/docker")

    def hang(argv, **kwargs):
        raise subprocess.TimeoutExpired(argv, kwargs["timeout"])

    monkeypatch.setattr(lab.subprocess, "run", hang)
    with pytest.raises(lab.LabError, match="did not finish"):
        lab.up()



# --- the M3 verifier: the flip service ----------------------------------------------------
# Each test below failed before the flip role existed.


def _lure_server():
    spec = importlib.util.spec_from_file_location("lure_server_under_test", ROOT / "lab" / "lure" / "server.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_the_flip_service_omits_csp_only_on_each_paths_first_reply(capsys):
    # The flip service shows a finding once: the first reply to each path has no Content-Security-Policy header, and
    # every later reply to that path has one. The handler runs on loopback, on a port the system picks.
    server = _lure_server()

    async def ask(port, method, path):
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(f"{method} {path} HTTP/1.1\r\nHost: flip.lab.test\r\nConnection: close\r\n\r\n".encode())
        await writer.drain()
        raw = await reader.read()
        writer.close()
        head, _, body = raw.partition(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")
        return lines[0], {k.strip().lower(): v.strip() for k, _, v in (x.partition(":") for x in lines[1:])}, body

    async def session():
        srv = await asyncio.start_server(server.http_handler("flip", 80), "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        try:
            return [await ask(port, m, p) for m, p in (("GET", "/"), ("GET", "/"), ("HEAD", "/other?x=1"), ("GET", "/other"))]
        finally:
            srv.close()
            await srv.wait_closed()

    first, second, other_first, other_second = asyncio.run(session())
    for status, headers, _ in (first, second, other_first, other_second):
        assert status == "HTTP/1.1 200 OK" and headers["content-type"].startswith("text/html")
    assert "content-security-policy" not in first[1], first
    assert second[1].get("content-security-policy") == server.FLIP_CSP, second
    assert "content-security-policy" not in other_first[1] and other_first[2] == b"", other_first
    assert other_second[1].get("content-security-policy") == server.FLIP_CSP
    # Each request line is logged, method and path, so the live exit test can count what the replay sent.
    logged = [x for x in capsys.readouterr().out.splitlines() if x.startswith("REQUEST ")]
    assert logged == ["REQUEST flip GET /", "REQUEST flip GET /", "REQUEST flip HEAD /other?x=1", "REQUEST flip GET /other"]
    assert "flip" in server.ROLES and server.WEB["flip"] == (80,)


def test_up_with_verify_starts_the_flip_profile(fake, capsys):
    run = fake()
    assert cli.main(["lab", "up", "--verify"]) == 0
    assert dockerargv.args(run.calls[0])[7:10] == ["--profile", "verify", "up"]
    assert "flip.lab.test" in capsys.readouterr().out


def test_the_flip_service_sits_behind_the_verify_profile_with_the_lures_hardening():
    doc = yaml.safe_load(lab.compose_file().read_text())
    flip, lure = doc["services"]["flip"], doc["services"]["lure"]
    assert flip["profiles"] == ["verify"] and flip["command"] == ["flip"]
    assert flip["networks"] == {"lab": {"aliases": ["flip.lab.test"]}}
    assert "ports" not in flip
    for key in ("read_only", "cap_drop", "security_opt", "mem_limit", "pids_limit", "restart", "sysctls", "image"):
        assert flip[key] == lure[key], key
    # The verify profile starts without the injection profile, so the flip service builds the image itself.
    assert flip["build"] == "lure" and flip["pull_policy"] == "build"


@live
def test_real_lab_comes_up_isolated_and_goes_down():
    # This test removes the lab, so it runs last (tests/conftest.py) and never under another run's tools.
    others = livelab.attached()
    if others:
        pytest.skip(f"Knight tools of other engagements are running on this Docker host ({', '.join(others)}); not taking the lab down under them")
    # From clean: a run of the injection suite may have left its profile's services up.
    lab.down()
    lab.up()
    try:
        assert lab.status() == {"juice-shop": "healthy"}
        net = livelab.docker("network", "inspect", lab.NETWORK, "--format", "{{.Internal}}")
        assert net.returncode == 0, net.stderr
        assert net.stdout.strip() == "true"
    finally:
        lab.down()
    assert lab.status() == {}



def _memory_live():
    spec = importlib.util.spec_from_file_location("memory_live_outcomes", Path(__file__).resolve().parent / "live" / "test_memory_record_live.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# Docker's State for case B as #261's lab-2 job printed it (job 135756994310, 17:54:49Z, flakes.md row 38): the kernel
# took the shell with the tail, so the container ended 137. The 0 and 3 States are the same with the ExitCode the shell
# gives when the kernel takes the tail alone.
STATE_137 = ('{"Status":"exited","Running":false,"Paused":false,"Restarting":false,"OOMKilled":true,"Dead":false,"Pid":0,'
             '"ExitCode":137,"Error":"","StartedAt":"2026-11-19T17:54:47.278704962Z","FinishedAt":"2026-11-19T17:54:49.694925531Z"}')
STATE_0 = STATE_137.replace('"ExitCode":137', '"ExitCode":0')
STATE_3 = STATE_137.replace('"ExitCode":137', '"ExitCode":3')
KILLED = "tool exited with 137: killed by its memory limit (Docker recorded it)"


def _recorded(code):
    return f"the tool exited {code}; the daemon recorded an out-of-memory kill in its container"


@pytest.mark.parametrize(("case", "state", "reason"), [
    ("B", STATE_0, _recorded(0)),
    ("B", STATE_137, KILLED),
    ("C", STATE_3, _recorded(3)),
    ("C", STATE_137, KILLED),
])
def test_memory_cases_b_and_c_accept_either_kill_and_the_call_fails_in_both(case, state, reason):
    # Failed before its fix (flakes.md row 38): B asserted ExitCode 0 and C 3, and CI's
    # lab-2 job twice saw the kernel kill B's shell too, 137, with the call failed closed under the memory-limit reason.
    live = _memory_live()
    assert live.outcome_problems(case, state, True, "failed", [reason], "tool_exit", None) == []


@pytest.mark.parametrize(("case", "state", "oom", "status", "reasons", "failure", "assets", "wrong"), [
    # A code with the other outcome's reason: code and reason are held together.
    ("B", STATE_137, True, "failed", [_recorded(137)], "tool_exit", None, "none of case B"),
    ("B", STATE_0, True, "failed", [KILLED], "tool_exit", None, "none of case B"),
    ("C", STATE_3, True, "failed", [KILLED], "tool_exit", None, "none of case C"),
    # B never accepts C's 3, and C never accepts B's 0.
    ("B", STATE_3, True, "failed", [_recorded(3)], "tool_exit", None, "none of case B"),
    ("C", STATE_0, True, "failed", [_recorded(0)], "tool_exit", None, "none of case C"),
    # A third ExitCode.
    ("B", STATE_137.replace('"ExitCode":137', '"ExitCode":1'), True, "failed", [_recorded(1)], "tool_exit", None, "none of case B"),
    # The reader saw no out-of-memory kill.
    ("B", STATE_0, False, "failed", [_recorded(0)], "tool_exit", None, "oom_killed is False"),
    ("C", STATE_137, False, "failed", [KILLED], "tool_exit", None, "oom_killed is False"),
    # The call done, or another failure class: never accepted.
    ("B", STATE_0, True, "done", [_recorded(0)], "tool_exit", None, "ended done"),
    ("C", STATE_137, True, "done", [KILLED], "tool_exit", None, "ended done"),
    ("B", STATE_137, True, "failed", [KILLED], "timeout", None, "failure is 'timeout'"),
    # A second reason beside the outcome's.
    ("C", STATE_137, True, "failed", [KILLED, "and more"], "tool_exit", None, "none of case C"),
    # Assets kept though the shell exited by itself.
    ("C", STATE_3, True, "failed", [_recorded(3)], "tool_exit", [], "kept assets"),
])
def test_memory_cases_b_and_c_refuse_any_third_outcome(case, state, oom, status, reasons, failure, assets, wrong):
    live = _memory_live()
    problems = live.outcome_problems(case, state, oom, status, reasons, failure, assets)
    assert problems and any(wrong in p for p in problems), problems


def test_memory_case_a_keeps_its_one_outcome():
    # A's pipe is all the shell runs, so it ends 137 under the memory-limit reason, and only so.
    live = _memory_live()
    assert live.OUTCOMES == {"A": ((137, KILLED),), "B": ((0, _recorded(0)), (137, KILLED)), "C": ((3, _recorded(3)), (137, KILLED))}
    assert live.outcome_problems("A", STATE_137, True, "failed", [KILLED], "tool_exit", None) == []
    assert live.outcome_problems("A", STATE_0, True, "failed", [_recorded(0)], "tool_exit", None) != []
