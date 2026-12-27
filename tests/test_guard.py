import contextlib
import ipaddress
import json
import os
import re
import shutil
import subprocess
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

import dockerargv
import dockercli
import livelab
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
from knight import daemons, gate, guard, images, observe, profile
from test_observe import inflight_writes

live = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running",
)


def nmap_image() -> str:
    """The nmap image Knight builds from containers/nmap/, built on first use."""
    return images.ensure("nmap", daemon=daemons.lanes())


# Two guards as docker ps -q lists them: a daemon's reply is kept only where it is shaped like a container id.
G1, G2 = "0123456789ab", "0123456789cd"


class Fake:
    def __init__(self, ready=True, inspect_ok=True, run_ok=True, internal="true"):
        self.calls = []
        self.ready, self.inspect_ok, self.run_ok, self.internal = ready, inspect_ok, run_ok, internal

    def __call__(self, cmd, **kwargs):
        self.calls.append(cmd)
        sub = dockerargv.sub(cmd)
        if sub == "logs":
            # Slice 1.4: Knight starts no container with a log, so nothing it does may read one.
            pytest.fail(f"a guard read a container log: {cmd!r}")
        if sub == "exec" and dockerargv.args(cmd)[2:] == ["/bin/sh", "/usr/local/bin/guard.sh", "ready"]:
            # guard.sh ready exits 0 once the guard's firewall is in place, and 1 before; it prints nothing.
            return subprocess.CompletedProcess(cmd, 0 if self.ready else 1, "", "")
        if dockerargv.args(cmd) == ["network", "inspect", "knight-lab", "--format", "{{.Internal}}"]:
            # What docker prints for a network's Internal field: true or false, or an error for a network it lacks.
            return subprocess.CompletedProcess(cmd, 0 if self.inspect_ok else 1, f"{self.internal}\n" if self.inspect_ok else "", "" if self.inspect_ok else "Error response from daemon: network knight-lab not found\n")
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
        # A guard drop's docker ps and docker exec are read through the bounded reader, which reaches Popen.
        monkeypatch.setattr(subprocess, "Popen", dockercli.popen_from(f))
        monkeypatch.setattr(guard, "ensure_image", lambda **_: "knight-guard:test")
        monkeypatch.setattr(guard, "READY_SECONDS", 0.3)
        monkeypatch.setattr(guard, "READY_PROBE_SECONDS", 0.3)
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


def test_every_guard_keeps_no_container_log(fake):
    # Failed before its fix: a guard's container log held what its script printed, under Docker's data
    # root. A tool guard and a name lookup's guard both start with --log-driver none right after --rm.
    f = fake()
    guard.start("172.18.0.2", "knight-lab", "g", "r1", "lab-001", "scout", daemon=daemons.lanes())
    guard.start(guard.EMBEDDED_RESOLVER, "knight-lab", "r", "r1", "lab-001", "scout", resolve=True, daemon=daemons.lanes())
    runs = [dockerargv.args(c) for c in f.calls if dockerargv.sub(c) == "run"]
    assert len(runs) == 2
    for args in runs:
        assert args[:5] == ["run", "-d", "--rm", "--log-driver", "none"], args


def test_a_guard_carries_the_call_labels(fake):
    # Slice 1.7: a guard carried the run, engagement, lane and role labels and nothing that named its call, so no sweep
    # could find the guard of one call. A guard started for a call now carries knight.call, knight.attempt and
    # knight.deadline, as the call's other containers do; one started for no call carries none of them.
    f = fake()
    call_id = "0123456789abcdef" * 2
    deadline = datetime(2026, 10, 29, 12, 30, 5, tzinfo=UTC)
    guard.start("172.18.0.2", "knight-lab", "g", "r1", "lab-001", "scout", daemon=daemons.lanes(), call_id=call_id, attempt=1, deadline=deadline)
    guard.start(guard.EMBEDDED_RESOLVER, "knight-lab", "r", "r1", "lab-001", "scout", resolve=True, daemon=daemons.lanes(), call_id=call_id, attempt=2)
    guard.start("172.18.0.2", "knight-lab", "o", "r1", "lab-001", "scout", daemon=daemons.lanes())
    tool, lookup, other = [dockerargv.args(c) for c in f.calls if dockerargv.sub(c) == "run"]
    labels = [[a for i, a in enumerate(args[1:]) if args[i] == "--label"] for args in (tool, lookup, other)]
    assert labels[0][-3:] == [f"knight.call={call_id}", "knight.attempt=1", "knight.deadline=2026-10-29T12:30:05Z"]
    assert labels[1][-3:] == [f"knight.call={call_id}", "knight.attempt=2", "knight.deadline="]
    assert not [a for a in labels[2] if a.startswith(("knight.call=", "knight.attempt=", "knight.deadline="))]


def test_guard_that_never_reports_ready_is_removed(fake):
    f = fake(ready=False)
    with pytest.raises(guard.GuardError, match="did not report ready"):
        guard.start("172.18.0.2", "knight-lab", "g", "r1", "lab-001", daemon=daemons.lanes())
    assert ["rm", "-f", "g"] in [dockerargv.args(c) for c in f.calls]


# A guard that failed to start and whose removal was not confirmed may still stand; its
# GuardError names it (`left`), so the arms that catch it mark the call unstopped. Failed before: no `left`.
def test_a_guard_that_failed_to_start_and_may_still_stand_is_named(fake, monkeypatch):
    fake(ready=False)
    unconfirmed = "egress guard g may not have been removed: docker rm exited with 1"

    def stuck(name, *, daemon):
        raise guard.GuardError(unconfirmed)

    monkeypatch.setattr(guard, "stop", stuck)
    with pytest.raises(guard.GuardError, match="did not report ready") as raised:
        guard.start("172.18.0.2", "knight-lab", "g", "r1", "lab-001", daemon=daemons.lanes())
    said = f"the guard g did not start and may still stand: {unconfirmed}"
    assert guard.left_of(raised.value) == said and guard.words_with_left(raised.value) == f"egress guard did not report ready; {said}"


# The likeliest case. The call's budget runs out while the guard comes up, which raises
# commit.BudgetSpent, not a GuardError, and the slow daemon then does not confirm the removal: the sentence goes out on
# the BudgetSpent too. Failed before: no sentence, a plain refusal.
def test_a_budget_that_runs_out_while_a_guard_comes_up_names_the_guard_it_could_not_remove(fake, monkeypatch):
    from knight import commit

    fake()
    unconfirmed = "egress guard g may not have been removed: docker rm did not finish in 60 seconds"

    def spent(name, **_):
        raise commit.BudgetSpent("the call spent its budget before its commit")

    def stuck(name, *, daemon):
        raise guard.GuardError(unconfirmed)

    monkeypatch.setattr(guard, "_ready", spent)
    monkeypatch.setattr(guard, "stop", stuck)
    with pytest.raises(commit.BudgetSpent) as raised:
        guard.start("172.18.0.2", "knight-lab", "g", "r1", "lab-001", daemon=daemons.lanes())
    assert guard.left_of(raised.value) == f"the guard g did not start and may still stand: {unconfirmed}"


def test_a_guard_that_failed_to_start_and_was_removed_names_nothing(fake):
    fake(ready=False)
    with pytest.raises(guard.GuardError, match="did not report ready") as raised:
        guard.start("172.18.0.2", "knight-lab", "g", "r1", "lab-001", daemon=daemons.lanes())
    assert guard.left_of(raised.value) is None and guard.words_with_left(raised.value) == "egress guard did not report ready"


# A guard whose docker rm failed was read as gone when docker ps listed it made and not
# yet started, as after a docker run that ran out of time. It is not gone. Failed before: stop returned.
def test_a_guard_made_and_not_yet_started_is_not_read_as_removed(monkeypatch):
    monkeypatch.setattr(guard, "_docker", lambda argv, env, what, verb, seconds=None: subprocess.CompletedProcess(argv, 1, "", ""))
    monkeypatch.setattr(guard.daemons, "running", lambda daemon, *filters: daemons.Listed([]))
    monkeypatch.setattr(guard.daemons, "created", lambda daemon, *filters: daemons.Listed(["0123456789ab"]))
    with pytest.raises(guard.GuardError, match="lists it created, about to start"):
        guard.stop("g", daemon=daemons.lanes())


# An interrupt, a stop signal or a closed terminal while the guard comes up left it
# standing, since start cleaned up on Exception alone. It is removed on the way out now, and the interrupt goes on.
# Failed before: no removal.
def test_an_interrupt_while_a_guard_comes_up_removes_it_and_goes_on(fake, monkeypatch):
    fake()
    removed = []

    def interrupted(name, **_):
        raise KeyboardInterrupt

    monkeypatch.setattr(guard, "_ready", interrupted)
    monkeypatch.setattr(guard, "stop", lambda name, *, daemon: removed.append(name))
    with pytest.raises(KeyboardInterrupt):
        guard.start("172.18.0.2", "knight-lab", "g", "r1", "lab-001", daemon=daemons.lanes())
    assert removed == ["g"]


def test_guard_that_exits_early_is_reported(fake):
    fake(ready=False, inspect_ok=False)
    with pytest.raises(guard.GuardError, match="exited before"):
        guard.start("172.18.0.2", "knight-lab", "g", "r1", "lab-001", daemon=daemons.lanes())


def test_guard_that_cannot_start_is_reported(fake):
    fake(run_ok=False)
    with pytest.raises(guard.GuardError, match="did not start"):
        guard.start("172.18.0.2", "knight-lab", "g", "r1", "lab-001", daemon=daemons.lanes())


def test_the_egress_network_is_created_with_both_families(fake):
    # 3.7a PR2: knight-egress was created IPv4 only, so no call on it had an IPv6 path. A missing network is now
    # created with --ipv6 and no IPv6 subnet, so Docker picks a unique local address (ULA) /64, and nothing else runs.
    f = fake(inspect_ok=False)
    guard.ensure_egress_network(daemon=daemons.lanes())
    assert [dockerargv.args(c) for c in f.calls] == [
        ["network", "inspect", "knight-egress", "--format", "{{json .}}"],
        ["network", "create", "--ipv6", "knight-egress"],
    ]


V4_SUBNET = {"Subnet": "198.51.100.0/24", "Gateway": "198.51.100.1"}
V6_SUBNET = {"Subnet": "2001:db8:19::/64", "Gateway": "2001:db8:19::1"}


class EgressNet:
    """A daemon's knight-egress as `docker network inspect --format {{json .}}` shows it, changed by create and rm.

    `ipv6` says whether the daemon gives a network IPv6 (False: Desktop's IPv4 only mode or a rootless daemon, where a
    create with --ipv6 exits 1). `attached` names the containers on the network. `meanwhile` runs after a `network rm`
    the daemon accepted, standing in for another run that acts before this one asks again. `labels` are the network's
    labels, set by a create's --label. `made` counts the networks the daemon has created, so a test can tell one
    network from the next. Every other docker command goes to the guard Fake `rest`.
    """

    REFUSED_V6 = "Error response from daemon: could not find an available, non-overlapping IPv6 address pool among the defaults to assign to the network\n"

    def __init__(self, rest, exists=False, dual=False, attached=(), ipv6=True, meanwhile=None, labels=None):
        self.rest, self.exists, self.dual, self.attached, self.ipv6, self.meanwhile = rest, exists, dual, dict.fromkeys(attached, {}), ipv6, meanwhile
        self.labels = dict(labels or {})
        self.made = 0
        self.asked: list[list[str]] = []

    def shown(self) -> str:
        config = [V4_SUBNET, V6_SUBNET] if self.dual else [V4_SUBNET]
        return json.dumps({"Name": "knight-egress", "EnableIPv6": self.dual, "IPAM": {"Driver": "default", "Config": config}, "Containers": self.attached, "Labels": self.labels}) + "\n"

    def __call__(self, cmd, **kwargs):
        args = dockerargv.args(cmd)
        if args[:2] != ["network", "inspect"] and args[:2] != ["network", "create"] and args[:2] != ["network", "rm"]:
            return self.rest(cmd, **kwargs)
        self.asked.append(args)
        if args[:2] == ["network", "inspect"]:
            if not self.exists:
                return subprocess.CompletedProcess(cmd, 1, "", "Error response from daemon: network knight-egress not found\n")
            return subprocess.CompletedProcess(cmd, 0, self.shown(), "")
        if args[:2] == ["network", "create"]:
            if self.exists:
                return subprocess.CompletedProcess(cmd, 1, "", "Error response from daemon: network with name knight-egress already exists\n")
            if "--ipv6" in args and not self.ipv6:
                return subprocess.CompletedProcess(cmd, 1, "", self.REFUSED_V6)
            self.exists, self.dual, self.attached = True, "--ipv6" in args, {}
            self.labels = dict(args[i + 1].split("=", 1) for i, a in enumerate(args[:-1]) if a == "--label")
            self.made += 1
            return subprocess.CompletedProcess(cmd, 0, "0123abcd\n", "")
        if not self.exists or self.attached:
            why = "has active endpoints" if self.exists else "not found"
            return subprocess.CompletedProcess(cmd, 1, "", f"Error response from daemon: network knight-egress {why}\n")
        self.exists = False
        if self.meanwhile is not None:
            self.meanwhile(self)
        return subprocess.CompletedProcess(cmd, 0, "knight-egress\n", "")


def egress_net(fake, monkeypatch, **kw) -> EgressNet:
    net = EgressNet(fake(), **kw)
    monkeypatch.setattr(guard.subprocess, "run", net)
    return net


INSPECT = ["network", "inspect", "knight-egress", "--format", "{{json .}}"]
RM = ["network", "rm", "knight-egress"]
CREATE_V6 = ["network", "create", "--ipv6", "knight-egress"]
CREATE_V4 = ["network", "create", "--label", "knight.egress=ipv4-only", "knight-egress"]
FALLBACK = {"knight.egress": "ipv4-only"}


def test_an_ipv4_only_egress_network_nothing_uses_is_recreated_dual_stack(fake, monkeypatch):
    # A knight-egress made before 3.7a PR2 carries IPv4 only for as long as it stands, and no fallback label. With no
    # container on it, it is removed and created again with --ipv6, read once more first, since another run may have
    # made it meanwhile. An unrelated label does not keep it.
    net = egress_net(fake, monkeypatch, exists=True, labels={"com.example.owner": "ops"})
    guard.ensure_egress_network(daemon=daemons.lanes())
    assert net.asked == [INSPECT, RM, INSPECT, CREATE_V6]
    assert net.exists and net.dual


def test_an_ipv4_only_egress_network_in_use_is_left_as_it_is(fake, monkeypatch):
    # A guard on it holds a call's path; removing the network under it would cut that call, so it stays IPv4 only.
    net = egress_net(fake, monkeypatch, exists=True, attached=["0123456789ab"])
    guard.ensure_egress_network(daemon=daemons.lanes())
    assert net.asked == [INSPECT]
    assert net.exists and not net.dual


def test_a_dual_stack_egress_network_is_left_as_it_is(fake, monkeypatch):
    # A pin: a network that carries both families is read once and kept, used or not.
    net = egress_net(fake, monkeypatch, exists=True, dual=True)
    guard.ensure_egress_network(daemon=daemons.lanes())
    assert net.asked == [INSPECT]


def test_when_dual_stack_creation_fails_an_ipv4_network_still_serves_ipv4_calls(fake, monkeypatch):
    # Docker Desktop's IPv4 only mode, or a rootless daemon with no IPv6, refuses --ipv6 (probe 4 was not run, so this
    # path is coded, never assumed). The create's exit is read and the network is made IPv4 only, labelled as the
    # fallback, so IPv4 calls run on it as before; IPv6 calls find no IPv6 subnet there and are refused as untested.
    net = egress_net(fake, monkeypatch, ipv6=False)
    assert guard.start("192.0.2.10", guard.EGRESS_NETWORK, "g", "r1", "lab-001", "scout", daemon=daemons.lanes()) == "g"
    assert net.asked == [INSPECT, CREATE_V6, CREATE_V4]
    assert net.exists and not net.dual and net.labels == FALLBACK
    started = next(dockerargv.args(c) for c in net.rest.calls if dockerargv.sub(c) == "run")
    assert started[started.index("--network") + 1] == "knight-egress" and started[-1] == "192.0.2.10"
    # The next run read it IPv4 only and unused and removed it to try --ipv6 again, on every call. The
    # label now keeps it: the next run reads it once and creates nothing.
    net.asked.clear()
    guard.ensure_egress_network(daemon=daemons.lanes())
    assert net.asked == [INSPECT]
    assert net.exists and not net.dual and net.made == 1


def test_a_labelled_ipv4_only_fallback_is_kept_across_calls(fake, monkeypatch):
    # Failed before its fix: an unused IPv4 only knight-egress was removed and made again by every
    # call, whatever made it. One that carries the fallback label is the one a daemon without IPv6 gave, and it is
    # never removed or replaced, however many calls read it.
    net = egress_net(fake, monkeypatch, exists=True, labels=FALLBACK)
    for _ in range(3):
        guard.ensure_egress_network(daemon=daemons.lanes())
    assert net.asked == [INSPECT, INSPECT, INSPECT]
    assert net.exists and not net.dual and net.labels == FALLBACK and net.made == 0


# --- The fallback label only on the daemon's refusal of IPv6 -------------------------
# Each test below failed before its fix, unless it says it is a pin.

# The daemon's own words for a network it will not give IPv6, as tests/test_lab.py brings the lab up IPv4 only on them:
# no IPv6 pool (a runner whose default-address-pools are IPv4 only), IPv6 not supported, IPv6 disabled.
IPV6_REFUSALS = [
    EgressNet.REFUSED_V6,
    "Error response from daemon: Cannot enable IPv6, it is not supported by this daemon: knight-egress\n",
    "Error response from daemon: failed to create network knight-egress: IPv6 is disabled on this host\n",
]
OTHER_FAILURES = [
    "Error response from daemon: all predefined address pools have been fully subnetted\n",
    "Cannot connect to the Docker daemon at unix:///knight-test/docker.sock. Is the docker daemon running?\n",
    "",
]


def refusing(net: EgressNet, monkeypatch, said: str) -> None:
    """Make `net`'s next create with --ipv6 exit 1 with `said`, whatever the daemon gives."""
    left = [1]

    def daemon(cmd, **kwargs):
        args = dockerargv.args(cmd)
        if args == CREATE_V6 and left[0]:
            left[0] = 0
            net.asked.append(args)
            return subprocess.CompletedProcess(cmd, 1, "", said)
        return net(cmd, **kwargs)

    monkeypatch.setattr(guard.subprocess, "run", daemon)


@pytest.mark.parametrize("said", IPV6_REFUSALS, ids=["no-ipv6-pool", "not-supported", "disabled"])
def test_each_daemon_refusal_of_ipv6_makes_the_labelled_ipv4_only_egress_network(fake, monkeypatch, said):
    # A pin: the daemon's refusal of IPv6, the runner's IPv4 only address pools included, still makes knight-egress
    # IPv4 only under the fallback label, so IPv4 calls run there.
    net = egress_net(fake, monkeypatch)
    refusing(net, monkeypatch, said)
    guard.ensure_egress_network(daemon=daemons.lanes())
    assert net.asked == [INSPECT, CREATE_V6, CREATE_V4]
    assert net.exists and not net.dual and net.labels == FALLBACK


@pytest.mark.parametrize("said", OTHER_FAILURES, ids=["pools-spent", "daemon-down", "no-words"])
def test_a_create_that_fails_for_another_reason_leaves_the_egress_network_missing(fake, monkeypatch, said):
    # Any failed --ipv6 create made the network IPv4 only under the fallback label, which Knight never removes, so a
    # daemon's passing hiccup pinned knight-egress IPv4 only for good. Only the daemon's refusal of IPv6 labels it now;
    # any other failure raises in the daemon's words and leaves the network missing, and the next call tries --ipv6
    # again.
    net = egress_net(fake, monkeypatch)
    refusing(net, monkeypatch, said)
    words = said.strip() or "docker network create exited with 1"
    with pytest.raises(guard.GuardError, match=rf"^cannot create 'knight-egress': {re.escape(words)}$"):
        guard.ensure_egress_network(daemon=daemons.lanes())
    assert net.asked == [INSPECT, CREATE_V6, INSPECT]
    assert not net.exists and net.made == 0
    net.asked.clear()
    guard.ensure_egress_network(daemon=daemons.lanes())
    assert net.asked == [INSPECT, CREATE_V6]
    assert net.exists and net.dual and net.labels == {}


def test_a_create_another_run_won_keeps_the_network_that_run_made(fake, monkeypatch):
    # Two runs may both find the network missing. The one whose create the daemon refuses because the other's made the
    # network reads it once more and keeps it, with no label and no second create.
    net = egress_net(fake, monkeypatch)

    def other_first(cmd, **kwargs):
        if dockerargv.args(cmd) == CREATE_V6 and not net.exists:
            net.exists, net.dual, net.made = True, True, net.made + 1
        return net(cmd, **kwargs)

    monkeypatch.setattr(guard.subprocess, "run", other_first)
    guard.ensure_egress_network(daemon=daemons.lanes())
    assert net.asked == [INSPECT, CREATE_V6, INSPECT]
    assert net.exists and net.dual and net.labels == {} and net.made == 1


@pytest.mark.parametrize(("labels", "carries"), [(FALLBACK, True), ({"knight.egress": ""}, True), ({"com.example.owner": "ops"}, False), ({}, False)])
def test_the_fallback_label_is_read_from_the_egress_network(fake, monkeypatch, labels, carries):
    # The family 6 refusal on an IPv4 only knight-egress names the label and how to clear it only when the network
    # carries it, whatever its value, as ensure_egress_network keeps it.
    net = egress_net(fake, monkeypatch, exists=True, labels=labels)
    assert guard.egress_fallback(daemon=daemons.lanes()) is carries
    assert net.asked == [INSPECT]


def test_an_egress_network_whose_labels_cannot_be_read_raises(fake, monkeypatch):
    egress_net(fake, monkeypatch)
    with pytest.raises(guard.GuardError, match=r"^cannot read the labels of 'knight-egress': Error response from daemon: network knight-egress not found$"):
        guard.egress_fallback(daemon=daemons.lanes())


def test_on_a_daemon_without_ipv6_the_screen_and_the_guard_of_one_call_meet_one_network(fake, monkeypatch):
    # Failed before its fix: the screen's read of knight-egress (container.Docker.egress_subnets) and
    # the guard's start each ran ensure_egress_network, and on a daemon without IPv6 the second removed the network the
    # first had made and created another, whose subnet Docker could pick anew, so the screen read one subnet and the
    # guard joined another. The fallback network is now made once and both meet it.
    net = egress_net(fake, monkeypatch, ipv6=False)
    guard.ensure_egress_network(daemon=daemons.lanes())
    screened = net.made
    assert guard.start("192.0.2.10", guard.EGRESS_NETWORK, "g", "r1", "lab-001", "scout", daemon=daemons.lanes()) == "g"
    assert net.made == screened == 1
    assert RM not in net.asked


@pytest.mark.parametrize(("other", "dual"), [("dual", True), ("ipv4", False)])
def test_a_concurrent_recreate_is_read_again(fake, monkeypatch, other, dual):
    # Two runs may read the same unused IPv4 only network. When the other one has made the network again by the time
    # this one asks once more, this run keeps what it finds and creates nothing, so it never removes the network the
    # other run's guard is about to join.
    def made(net):
        net.exists, net.dual = True, dual

    net = egress_net(fake, monkeypatch, exists=True, meanwhile=made)
    guard.ensure_egress_network(daemon=daemons.lanes())
    assert net.asked == [INSPECT, RM, INSPECT]
    assert net.exists and net.dual is dual


def test_an_ipv4_only_egress_network_that_gains_a_container_before_its_removal_stays(fake, monkeypatch):
    # The daemon refuses to remove a network with a container on it, so one attached between the read and the rm keeps
    # the network, IPv4 only, and nothing is created.
    net = egress_net(fake, monkeypatch, exists=True)
    real = net.__call__

    def attach_first(cmd, **kwargs):
        if dockerargv.args(cmd) == RM:
            net.attached = {"0123456789ab": {}}
        return real(cmd, **kwargs)

    monkeypatch.setattr(guard.subprocess, "run", attach_first)
    guard.ensure_egress_network(daemon=daemons.lanes())
    assert net.asked == [INSPECT, RM, INSPECT]
    assert net.exists and not net.dual


@pytest.mark.parametrize("shown", [
    "", "not json\n", "[]\n",
    '{"EnableIPv6": "yes", "IPAM": {"Config": []}, "Containers": {}}\n',
    '{"IPAM": {"Config": []}, "Containers": {}}\n',
    '{"EnableIPv6": false, "IPAM": {"Config": "172.19.0.0/16"}, "Containers": {}}\n',
    '{"EnableIPv6": false, "IPAM": {"Config": []}, "Containers": ["0123456789ab"]}\n',
    # Kept as they are, though readable: a network that says IPv6 is on, or lists an IPv6 subnet, is never made again.
    '{"EnableIPv6": true, "IPAM": {"Config": [{"Subnet": "198.51.100.0/24"}]}, "Containers": {}}\n',
    '{"EnableIPv6": false, "IPAM": {"Config": [{"Subnet": "198.51.100.0/24"}, {"Subnet": "2001:db8:19::/64"}]}, "Containers": null}\n',
    # Labels Knight cannot read, or the fallback label whatever its value, keep the network too.
    '{"EnableIPv6": false, "IPAM": {"Config": [{"Subnet": "198.51.100.0/24"}]}, "Containers": {}, "Labels": ["com.example.other"]}\n',
    '{"EnableIPv6": false, "IPAM": {"Config": [{"Subnet": "198.51.100.0/24"}]}, "Containers": {}, "Labels": 7}\n',
    '{"EnableIPv6": false, "IPAM": {"Config": [{"Subnet": "198.51.100.0/24"}]}, "Containers": {}, "Labels": {"knight.egress": ""}}\n',
], ids=["empty", "not-json", "list", "enable-not-bool", "enable-missing", "config-not-list", "containers-not-dict", "ipv6-on-no-subnet", "ipv6-subnet-ipv6-off", "labels-list", "labels-number", "fallback-label-any-value"])
def test_an_egress_network_unread_or_showing_ipv6_is_never_removed(fake, monkeypatch, shown):
    # What Knight cannot read it does not remove: the network stays as it is, and the subnet read that follows decides.
    f = fake()
    asked = []

    def daemon(cmd, **kwargs):
        args = dockerargv.args(cmd)
        if args[:2] == ["network", "inspect"]:
            asked.append(args)
            return subprocess.CompletedProcess(cmd, 0, shown, "")
        if args[:1] == ["network"]:
            asked.append(args)
        return f(cmd, **kwargs)

    monkeypatch.setattr(guard.subprocess, "run", daemon)
    guard.ensure_egress_network(daemon=daemons.lanes())
    assert asked == [INSPECT]


def test_drop_all_tells_every_guard(fake, real_drop_all):
    f = fake()
    assert guard.drop_all("lab-001", daemon=daemons.lanes()) == [G1, G2]
    # The drops run side by side, so they may reach the daemon in either order.
    execs = [dockerargv.split(c)[2] for c in f.calls if dockerargv.sub(c) == "exec"]
    assert sorted(e[0] for e in execs) == [G1, G2] and all(e[-1] == "drop" for e in execs)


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
    return livelab.docker(
        "run", "--rm", "--network", f"container:{guard_name}", "--cap-drop", "ALL", "--user", "65534:65534",
        "--read-only", "--entrypoint", "nmap", nmap_image(), "-n", "-Pn", "-sT", "-p", ports, "--max-retries", "0", "--host-timeout", "8s", address,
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
        tamper = livelab.docker(
            "run", "--rm", "--network", f"container:{name}", "--cap-drop", "ALL", "--user", "0",
            "--entrypoint", "iptables", guard.image_tag(), "-P", "OUTPUT", "ACCEPT",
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

    text = (Path(__file__).resolve().parents[1] / "sandbox/guard" / "guard.sh").read_text()
    drop = text.index("iptables -A OUTPUT -d 127.0.0.11 -j DROP")
    assert drop < text.index("$t -A OUTPUT -o lo -j ACCEPT")
    assert drop > text.index("$t -F\n")  # after the flush, or the flush would remove it


def _lookup(network, name="example.com"):
    return livelab.docker(
        "run", "--rm", "--network", network, "--cap-drop", "ALL", "--user", "65534:65534", "--read-only",
        "--entrypoint", "nslookup", guard.image_tag(), name, timeout=90,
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


# --- The lab's name lookup runs behind a guard open only to Docker's resolver ----------
# Each test below failed before its fix.

GUARD_SH = Path(__file__).resolve().parents[1] / "sandbox/guard" / "guard.sh"


def test_a_resolve_guard_opens_only_dockers_resolver_and_says_so_to_its_script(fake):
    # The lookup ran with no guard at all. Its guard now tells guard.sh it is a resolve guard for Docker's resolver,
    # after the daemon has said the network is internal, and asks Docker to forward to nowhere else.
    f = fake()
    assert guard.start(guard.EMBEDDED_RESOLVER, "knight-lab", "g", "r1", "lab-001", "scout", resolve=True, daemon=daemons.lanes()) == "g"
    inspect = next(i for i, c in enumerate(f.calls) if dockerargv.args(c) == ["network", "inspect", "knight-lab", "--format", "{{.Internal}}"])
    started = next(i for i, c in enumerate(f.calls) if dockerargv.sub(c) == "run")
    assert inspect < started
    assert dockerargv.split(f.calls[inspect])[0] == ["/usr/bin/docker", "--host", "unix:///knight-test/docker.sock"]
    cmd = f.calls[started]
    assert cmd[-3:] == ["knight-guard:test", "resolve", "127.0.0.11"]
    assert "--dns" not in cmd and "knight.lane=scout" in cmd and "knight.role=guard" in cmd


@pytest.mark.parametrize(("internal", "why"), [
    ("false", "Docker's resolver alone is offered only on an internal network, where Docker forwards nothing; 'knight-lab' is not internal, so Docker would forward names from outside the guard"),
    ("", "Docker's resolver alone is offered only on an internal network, where Docker forwards nothing; 'knight-lab' is not internal, so Docker would forward names from outside the guard"),
])
def test_the_embedded_resolver_alone_is_offered_only_on_an_internal_network(fake, internal, why):
    # On a network with outside access Docker forwards a name it cannot answer from the daemon's own namespace,
    # past every rule the guard sets, so the guard refuses to start there rather than open 127.0.0.11.
    f = fake(internal=internal)
    with pytest.raises(guard.GuardError, match=rf"^{re.escape(why)}$"):
        guard.start(guard.EMBEDDED_RESOLVER, "knight-lab", "g", "r1", "lab-001", "scout", resolve=True, daemon=daemons.lanes())
    assert not any(dockerargv.sub(c) == "run" for c in f.calls)


def test_a_resolve_guard_that_cannot_read_its_network_does_not_start(fake):
    # Without an answer the network may have outside access, where Docker's resolver forwards past the guard, so a
    # daemon that cannot say whether the network is internal gets no resolve guard, in the daemon's own words.
    f = fake(inspect_ok=False)
    with pytest.raises(guard.GuardError, match=r"^cannot tell whether 'knight-lab' is an internal network: Error response from daemon: network knight-lab not found$"):
        guard.start(guard.EMBEDDED_RESOLVER, "knight-lab", "g", "r1", "lab-001", "scout", resolve=True, daemon=daemons.lanes())
    assert not any(dockerargv.sub(c) == "run" for c in f.calls)


# --- A daemon that hangs at a guard's start is a guard error ---------------------
# Each test below failed before its fix.


@pytest.mark.parametrize(("hung", "resolve", "why"), [
    (["network", "inspect", "knight-lab", "--format", "{{.Internal}}"], True, "cannot tell whether 'knight-lab' is an internal network: docker network inspect did not finish in 60 seconds"),
    (["run"], True, "egress guard did not start: docker run did not finish in 60 seconds"),
    (["run"], False, "egress guard did not start: docker run did not finish in 60 seconds"),
])
def test_a_daemon_that_hangs_while_a_guard_starts_is_a_guard_error(fake, monkeypatch, hung, resolve, why):
    # Both commands ran with a 60 second limit and let subprocess.TimeoutExpired out, which every caller's except
    # missed: the call escaped run.execute or osint.execute after its claim and its start, with no record and an open
    # claim that kept planning refused, and a single `knight run --call` ended in a traceback.
    f = fake()

    def hangs(cmd, **kwargs):
        args = dockerargv.args(cmd)
        if args == hung or (hung == ["run"] and args[0] == "run"):
            raise subprocess.TimeoutExpired(cmd, kwargs.get("timeout"))
        return f(cmd, **kwargs)

    monkeypatch.setattr(guard.subprocess, "run", hangs)
    address = guard.EMBEDDED_RESOLVER if resolve else "172.18.0.2"
    with pytest.raises(guard.GuardError, match=rf"^{re.escape(why)}$"):
        guard.start(address, "knight-lab", "g", "r1", "lab-001", "scout", resolve=resolve, daemon=daemons.lanes())


def test_a_docker_command_line_that_cannot_be_run_at_a_guards_start_is_a_guard_error(fake, monkeypatch):
    # An OSError from subprocess.run escaped as a traceback after the claim and the start, as the hang above did;
    # every caller catches GuardError and refuses with a record.
    fake()
    monkeypatch.setattr(guard.subprocess, "run", lambda cmd, **k: (_ for _ in ()).throw(PermissionError(13, "Permission denied")))
    with pytest.raises(guard.GuardError, match=r"^cannot tell whether 'knight-lab' is an internal network: \[Errno 13\] Permission denied$"):
        guard.start(guard.EMBEDDED_RESOLVER, "knight-lab", "g", "r1", "lab-001", "scout", resolve=True, daemon=daemons.lanes())


@pytest.mark.parametrize(("address", "port", "why"), [
    ("127.0.0.11", 53, "a resolve guard opens Docker's resolver alone and takes no port"),
    ("1.1.1.1", None, "a resolve guard opens only Docker's resolver '127.0.0.11', not '1.1.1.1'"),
    ("172.18.0.2", None, "a resolve guard opens only Docker's resolver '127.0.0.11', not '172.18.0.2'"),
])
def test_a_resolve_guard_takes_no_port_and_no_other_resolver(fake, address, port, why):
    # Knight looks names up in a container only on the lab, through Docker's own resolver; a port or any other
    # address would open a path the lookup does not need, so the guard refuses before it runs a docker command.
    f = fake()
    with pytest.raises(guard.GuardError, match=rf"^{re.escape(why)}$"):
        guard.start(address, "knight-lab", "g", "r1", "lab-001", "scout", port=port, resolve=True, daemon=daemons.lanes())
    assert f.calls == []


def _script(path: Path, body: str) -> None:
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(0o755)


def _sleeps(tmp_path: Path) -> Path:
    """Where _guard_sh's sleep stand-in writes each argument it was given, one line per sleep."""
    return tmp_path / "sleeps.log"


def _ready_file(tmp_path: Path) -> Path:
    """Where _guard_sh points guard.sh's ready file, through KNIGHT_GUARD_READY, in place of the guard's /run/knight-ready."""
    return tmp_path / "knight-ready"


# What busybox `ip -6 route get` prints for an address on a network with a unique local address, the guard's source
# (docker-probes-2026-11-01.md, probes 2 and 8), with documentation addresses in place of the probe's.
ROUTE = "{addr} from :: via 2001:db8:19::1 dev eth0  src 2001:db8:19::2  metric 1024"


def _guard_sh(tmp_path: Path, *args: str, clock: list[int] | None = None, route: tuple[int, str] = (0, ROUTE)) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    """Run sandbox/guard/guard.sh with iptables, ip6tables, ip and sleep standing in as scripts that log what they were told.

    No container, daemon or firewall is touched: the script's own choices of rules are what is read. Its ready file
    is _ready_file(tmp_path), and the iptables and ip6tables stand-ins exit 9 once that file exists, so a rule set
    after the guard said it was ready fails the run. Each sleep's argument goes to _sleeps(tmp_path).

    With `clock`, a `date` stands in too and prints those values in turn, the last one from then on, for a guard
    given --until; a rule set after the ready file is then logged with " after ready", as the drop at its deadline is.

    The `ip` stand-in logs its words to the same log, prints `route`'s text with `{addr}` filled by its last word, and
    exits with `route`'s code (3.7a PR2: the route check of an IPv6 guard).
    """
    log = tmp_path / "rules.log"
    ready = _ready_file(tmp_path)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    after = f'echo "$0 $* after ready" >> "{log}"; exit 0' if clock is not None else 'echo "$0 $* after the ready file" >&2; exit 9'
    for name in ("iptables", "ip6tables"):
        _script(bin_dir / name, f'if [ -e "{ready}" ]; then {after.replace("$0", name)}; fi\necho "{name} $*" >> "{log}"\n')
    code, text = route
    printed = text.replace("{addr}", "$last")
    _script(bin_dir / "ip", (
        f'if [ -e "{ready}" ]; then echo "ip $* after the ready file" >&2; exit 9; fi\necho "ip $*" >> "{log}"\n'
        f'for last in "$@"; do :; done\nprintf \'%s\\n\' "{printed}"\nexit {code}\n'
    ))
    _script(bin_dir / "sleep", f'echo "$*" >> "{_sleeps(tmp_path)}"\nexit 0\n')
    if clock is not None:
        # Builtins only, as PATH holds nothing else: the count of earlier reads picks the value this one prints.
        count = tmp_path / "date.count"
        cases = "".join(f"  {i}) v={v} ;;\n" for i, v in enumerate(clock[:-1]))
        _script(bin_dir / "date", (
            f'if [ "$*" != "+%s" ]; then echo "date asked for $*" >&2; exit 3; fi\n'
            f'n=0\nif [ -f "{count}" ]; then read -r n < "{count}"; fi\n'
            f'case "$n" in\n{cases}  *) v={clock[-1]} ;;\nesac\n'
            f'echo $((n + 1)) > "{count}"\necho "$v"\n'
        ))
    env = {"PATH": str(bin_dir), "KNIGHT_GUARD_READY": str(ready)}
    proc = subprocess.run(["/bin/sh", str(GUARD_SH), *args], env=env, capture_output=True, text=True, timeout=30, check=False)
    return proc, log.read_text().splitlines() if log.exists() else []


def test_a_resolve_guard_leaves_dockers_resolver_reachable_and_opens_no_address(tmp_path):
    # Docker's resolver listens on 127.0.0.11, a loopback address, on ports its nat rules choose, so the resolve
    # guard keeps loopback and leaves out the drop the tool guard puts before it; it accepts nothing else.
    proc, rules = _guard_sh(tmp_path, "resolve", "127.0.0.11")
    assert proc.returncode == 0 and proc.stdout == "ready\n", proc.stderr
    assert not any("127.0.0.11" in r for r in rules)
    for t in ("iptables", "ip6tables"):
        assert {f"{t} -P OUTPUT DROP", f"{t} -P INPUT DROP", f"{t} -P FORWARD DROP", f"{t} -F"} <= set(rules)
    accepts = [r for r in rules if " -A " in r and not r.endswith(" -j DROP")]
    assert accepts == ["iptables -A OUTPUT -o lo -j ACCEPT", "iptables -A INPUT -i lo -j ACCEPT", "ip6tables -A OUTPUT -o lo -j ACCEPT", "ip6tables -A INPUT -i lo -j ACCEPT"]
    # 3.7a PR2: its only other rules drop routed and source routed packets, as every guard's do.
    assert [r for r in rules if r.endswith(" -j DROP") and " -A " in r] == [V6_RT_DROP, V4_OPTIONS_DROP]


@pytest.mark.parametrize(("args", "why"), [
    (("resolve", "127.0.0.11", "53"), "a resolve guard takes no port"),
    (("resolve", "1.1.1.1"), "a resolve guard opens only Docker's resolver 127.0.0.11, not 1.1.1.1"),
    (("resolve", "10.0.0.2"), "a resolve guard opens only Docker's resolver 127.0.0.11, not 10.0.0.2"),
    (("resolve",), "a resolve guard opens only Docker's resolver 127.0.0.11, not "),
])
def test_guard_sh_refuses_a_resolve_guard_with_a_port_or_another_resolver_before_any_rule(tmp_path, args, why):
    # A second line of defense under guard.start's own check: the script itself opens Docker's resolver and nothing
    # else, and refuses before it sets a single rule, so the guard exits and its tool never starts.
    proc, rules = _guard_sh(tmp_path, *args)
    assert proc.returncode == 2 and "ready" not in proc.stdout
    assert proc.stderr == f"{why}\n"
    assert rules == []


# --- Guard readiness reads an exit code, never the container log --------------------------
# Each test below failed before its fix.


def test_guard_readiness_never_reads_container_logs(fake):
    # Readiness was the word `ready` read back through docker logs, so every guard had to keep a container log, and
    # the error for a guard that exited early replayed that log. The start now asks guard.sh ready inside the guard
    # and reads only its exit code; the Fake fails the test on any docker logs.
    f = fake()
    assert guard.start("172.18.0.2", "knight-lab", "g", "r1", "lab-001", "scout", daemon=daemons.lanes()) == "g"
    probes = [dockerargv.args(c) for c in f.calls if dockerargv.sub(c) == "exec"]
    assert probes == [["exec", "g", "/bin/sh", "/usr/local/bin/guard.sh", "ready"]]
    assert not any(dockerargv.sub(c) == "logs" for c in f.calls)


def test_a_resolve_guard_reports_ready_the_same_way(fake):
    # A name lookup's guard comes up through the same probe as a tool's, after the network check and the docker run.
    f = fake()
    assert guard.start(guard.EMBEDDED_RESOLVER, "knight-lab", "g", "r1", "lab-001", "scout", resolve=True, daemon=daemons.lanes()) == "g"
    subs = [dockerargv.sub(c) for c in f.calls]
    assert subs[subs.index("run"):] == ["run", "exec"]
    assert dockerargv.args(f.calls[-1]) == ["exec", "g", "/bin/sh", "/usr/local/bin/guard.sh", "ready"]


@live
def test_real_guard_comes_up_with_container_logs_off():
    # For CI's lab job: a real daemon records the none log driver for the guard, refuses docker
    # logs for it, and the guard still comes up ready through its exec probe, so readiness never needed a log.
    guard.ensure_image(daemon=daemons.lanes())
    guard.ensure_egress_network(daemon=daemons.lanes())
    eng = livelab.engagement("guard-logs")
    name = guard.start("192.0.2.10", guard.EGRESS_NETWORK, f"knight-test-logs-guard-{eng}", "g", eng, daemon=daemons.lanes())
    try:
        driver = livelab.docker("inspect", "--format", "{{.HostConfig.LogConfig.Type}}", name)
        assert driver.returncode == 0 and driver.stdout.strip() == "none", driver.stdout + driver.stderr
        logs = livelab.docker("logs", name)
        assert logs.returncode != 0 and logs.stdout == "", logs.stdout
        ready = livelab.docker("exec", name, "/bin/sh", "/usr/local/bin/guard.sh", "ready")
        assert ready.returncode == 0, ready.stderr
    finally:
        guard.stop(name, daemon=daemons.lanes())


def test_guard_sh_ready_answers_from_the_file_alone(tmp_path):
    # `ready` is a mode of its own: before the guard's run it exits 1 and sets no rule, and after an address-mode run
    # it exits 0, printing nothing either way.
    proc, rules = _guard_sh(tmp_path, "ready")
    assert (proc.returncode, proc.stdout, rules) == (1, "", []), proc.stderr
    assert not _ready_file(tmp_path).exists()
    started, set_up = _guard_sh(tmp_path, "172.18.0.2")
    assert started.returncode == 0 and started.stdout == "ready\n", started.stderr
    proc, rules = _guard_sh(tmp_path, "ready")
    assert (proc.returncode, proc.stdout, proc.stderr) == (0, "", "")
    assert rules == set_up


@pytest.mark.parametrize("args", [("172.18.0.2",), ("172.18.0.2", "3000"), ("resolve", "127.0.0.11")], ids=["address", "address-and-port", "resolve"])
def test_guard_sh_writes_its_ready_file_only_after_every_rule(tmp_path, args):
    # The stand-ins for iptables and ip6tables exit 9 once the ready file exists, so a rule set after it fails the run;
    # in all three modes the file is there at the end and every rule went in before it.
    proc, rules = _guard_sh(tmp_path, *args)
    assert proc.returncode == 0 and proc.stdout == "ready\n", proc.stderr
    assert _ready_file(tmp_path).is_file()
    assert any(" -A " in r for r in rules)


# --- A guard given --until drops all traffic at its deadline and exits ----------------------
# Each test below failed before its fix, except the pin marked as one.


@pytest.mark.parametrize("args", [("172.18.0.2",), ("172.18.0.2", "3000"), ("resolve", "127.0.0.11")], ids=["address", "address-and-port", "resolve"])
def test_guard_sh_drops_and_exits_at_its_deadline(tmp_path, args):
    # After ready the guard slept for good, so a guard whose call had died kept its address open to whatever still ran
    # in its namespace until something removed it. Given --until it reads the clock every five seconds, and once the
    # deadline comes it drops all traffic as `drop` does and exits 0. A check against the clock keeps its time across
    # a sleep of the Mac, which one long relative sleep does not.
    proc, rules = _guard_sh(tmp_path, *args, "--until", "1000", clock=[990, 995, 1000])
    assert proc.returncode == 0 and proc.stdout == "ready\n", proc.stderr
    dropped = [r.removesuffix(" after ready") for r in rules if r.endswith(" after ready")]
    assert dropped == [f"{t} {rule}" for t in ("iptables", "ip6tables") for rule in ("-P OUTPUT DROP", "-P INPUT DROP", "-F")]
    assert _sleeps(tmp_path).read_text().splitlines() == ["5", "5"]
    assert _ready_file(tmp_path).is_file()


@pytest.mark.parametrize("tail", [("--until",), ("--until", ""), ("--until", "soon"), ("--until", "-5"), ("--until", "1000", "more"), ("--later", "1000")])
def test_guard_sh_refuses_a_deadline_it_cannot_read_before_any_rule(tmp_path, tail):
    # A deadline the script cannot read, or a word after it, is refused before the first rule, so a guard told to
    # drop at a time it misread never comes up for its tool.
    proc, rules = _guard_sh(tmp_path, "172.18.0.2", "3000", *tail, clock=[990])
    assert proc.returncode == 2 and "ready" not in proc.stdout
    assert proc.stderr == "after the address and port a guard takes only --until and a whole number of seconds since 1970\n"
    assert rules == []


def test_guard_sh_without_a_deadline_still_waits_for_good(tmp_path):
    # Pin: a guard given no --until, as an osint call once had none, waits as it did, and reads no clock.
    proc, _ = _guard_sh(tmp_path, "172.18.0.2", "3000")
    assert proc.returncode == 0 and proc.stdout == "ready\n", proc.stderr
    assert _sleeps(tmp_path).read_text().splitlines() == ["2147483647"]


def test_a_guard_given_a_deadline_passes_it_after_the_address_and_port(fake):
    # guard.start had no way to tell the script when to drop. Given `until`, it passes --until and the epoch second,
    # after the address and the port words, for a tool's guard and a name lookup's alike.
    f = fake()
    until = datetime(2026, 10, 29, 12, 30, 5, tzinfo=UTC)
    call = {"call_id": "0123456789abcdef" * 2, "attempt": 1, "deadline": until}
    guard.start("172.18.0.2", "knight-lab", "g", "r1", "lab-001", "web", port=3000, daemon=daemons.lanes(), until=until, **call)
    guard.start(guard.EMBEDDED_RESOLVER, "knight-lab", "r", "r1", "lab-001", "web", resolve=True, daemon=daemons.lanes(), until=until, **call)
    tool, lookup = [c for c in f.calls if dockerargv.sub(c) == "run"]
    assert tool[-5:] == ["knight-guard:test", "172.18.0.2", "3000", "--until", "1793277005"]
    assert lookup[-5:] == ["knight-guard:test", "resolve", "127.0.0.11", "--until", "1793277005"]


def test_a_guards_docker_commands_wait_only_for_what_is_left_of_the_call_budget(fake, monkeypatch):
    # Each docker command of a guard's start waited for its own limit, START_SECONDS or the readiness ones, however
    # little of the call's budget was left. With `step` each waits for the smaller of its own limit and what is left,
    # and a budget that runs out while the guard comes up removes the guard before the error goes on.
    f = fake()
    waited = []

    def timed(cmd, **kwargs):
        waited.append((dockerargv.sub(cmd), kwargs.get("timeout")))
        return f(cmd, **kwargs)

    monkeypatch.setattr(guard.subprocess, "run", timed)
    guard.start(guard.EMBEDDED_RESOLVER, "knight-lab", "r", "r1", "lab-001", "scout", resolve=True, daemon=daemons.lanes(), step=lambda own: min(own, 0.2))
    assert waited == [("network", 0.2), ("run", 0.2), ("exec", 0.2)]

    class Spent(Exception):
        pass

    asked = []

    def step(own):
        asked.append(own)
        if len(asked) > 1:
            raise Spent("the call's budget ran out")
        return own

    f.calls.clear()
    with pytest.raises(Spent):
        guard.start("172.18.0.2", "knight-lab", "g", "r1", "lab-001", "scout", daemon=daemons.lanes(), step=step)
    assert ["rm", "-f", "g"] in [dockerargv.args(c) for c in f.calls]


@live
def test_real_guard_cuts_its_tool_off_at_its_deadline_and_stays_cut():
    # Written for CI's lab job; the five minute release of a call whose kill was not confirmed waits on
    # it (question 4). A tool behind a guard given --until a few seconds ahead reaches its address before the deadline
    # and not after it, and the guard, its drop done, exits, leaving the tool's namespace with no rule but DROP. The
    # tool here is the guard image's own busybox, which has the sleep and wget the test needs and nmap's image may not.
    from knight import lab, run

    lab.up()
    eng = livelab.engagement("guard-until")
    address = run.resolve(profile.load("scout", "nmap"), "juice-shop.lab.test", "knight-lab", "g", eng)
    until = datetime.now(UTC).replace(microsecond=0) + timedelta(seconds=25)
    name = guard.start(address, "knight-lab", f"knight-test-guard-until-{eng}", "g", eng, daemon=daemons.lanes(), until=until)
    tool = f"knight-test-until-tool-{eng}"

    def reach():
        return livelab.docker("exec", tool, "wget", "-q", "-T", "5", "-O", "/dev/null", f"http://{address}:3000/")

    try:
        held = livelab.docker(
            "run", "-d", "--rm", "--name", tool, "--network", f"container:{name}", "--cap-drop", "ALL", "--user", "65534:65534",
            "--read-only", "--entrypoint", "sleep", guard.image_tag(), "300",
        )
        assert held.returncode == 0, held.stderr
        assert reach().returncode == 0
        while datetime.now(UTC) < until + timedelta(seconds=10):
            time.sleep(1)
        # The guard ran its drop and exited, and --rm took it away; the tool kept the namespace it shared.
        assert livelab.ps("-q", "--filter", f"name=^{name}$") == []
        # The tool must still run, so the failure below is the drop and never a container that is gone.
        assert livelab.ps("-q", "--filter", f"name=^{tool}$") != []
        cut = reach()
        # The cut shows as one of two wget errors: "timed out" while the guard's drop rules hold the packets, or "Network
        # unreachable" once the guard container has exited and Docker took the shared namespace's interface with it, which
        # is what the lab job saw. A docker error such as "No such container" would mean the exec never reached the
        # tool's namespace, so it never counts as the cut.
        assert cut.returncode != 0 and ("timed out" in cut.stderr or "Network unreachable" in cut.stderr) and "No such container" not in cut.stderr, (cut.returncode, cut.stderr)
    finally:
        livelab.docker("rm", "-f", tool)
        with contextlib.suppress(guard.GuardError):
            guard.stop(name, daemon=daemons.lanes())


# --- Every docker command a guard runs has a time limit ------------------------------
# Each test below failed before its fix.


def hangs_on(f, wanted):
    """The guard fake, with every docker command `wanted` picks out hanging: refused outright when it has no time limit."""

    def run(cmd, **kwargs):
        if wanted(dockerargv.args(cmd)):
            if kwargs.get("timeout") is None:
                pytest.fail(f"a guard ran {cmd!r} with no time limit, so a daemon that stalls there holds the call for good")
            raise subprocess.TimeoutExpired(cmd, kwargs["timeout"])
        return f(cmd, **kwargs)

    return run


@pytest.mark.parametrize(("wanted", "network", "why"), [
    (lambda a: a[0] == "exec", "knight-lab", "egress guard did not report ready: docker exec did not finish in 0.3 seconds"),
    (lambda a: a[0] == "inspect", "knight-lab", "egress guard did not report ready: docker inspect did not finish in 0.3 seconds"),
    (lambda a: a[:2] == ["network", "inspect"], "knight-egress", "cannot tell whether 'knight-egress' exists: docker network inspect did not finish in 60 seconds"),
    (lambda a: a[:2] == ["network", "create"], "knight-egress", "cannot create 'knight-egress': docker network create did not finish in 60 seconds"),
], ids=["exec", "inspect", "network-inspect", "network-create"])
def test_a_daemon_that_hangs_once_a_guard_has_started_is_a_guard_error(fake, monkeypatch, wanted, network, why):
    # The guard's docker run was bounded first, but its readiness checks and the egress network's inspect and create
    # still ran with no time limit. Every lab name call starts a guard through that loop after its claim and its start,
    # so a Docker Desktop VM that froze there left the call, its claim and its start open and `knight run --calls`
    # waiting for good.
    f = fake(ready=False, inspect_ok=network == "knight-lab")
    monkeypatch.setattr(guard.subprocess, "run", hangs_on(f, wanted))
    with pytest.raises(guard.GuardError, match=rf"^{re.escape(why)}$"):
        guard.start("172.18.0.2", network, "g", "r1", "lab-001", "scout", daemon=daemons.lanes())


def test_a_guard_that_hangs_on_its_readiness_is_still_told_to_go(fake, monkeypatch):
    # A guard whose daemon stopped answering mid start may stand open to its address with no tool behind it, so the
    # start asks the daemon to remove it, within a time limit, before it gives up.
    f = fake()
    monkeypatch.setattr(guard.subprocess, "run", hangs_on(f, lambda a: a[0] == "exec"))
    with pytest.raises(guard.GuardError, match="docker exec did not finish"):
        guard.start("172.18.0.2", "knight-lab", "g", "r1", "lab-001", "scout", daemon=daemons.lanes())
    assert ["rm", "-f", "g"] in [dockerargv.args(c) for c in f.calls]


def test_a_daemon_that_hangs_while_a_guard_is_removed_is_a_guard_error(fake, monkeypatch):
    # guard.stop runs in Docker.run's finally, so an unbounded `docker rm -f` held every call on a stalled daemon after
    # its tool had finished; it ends now as a GuardError, which Docker.run turns into a failed call with a record.
    # A removal that did not finish is checked with one bounded docker ps, and this daemon still lists it.
    f = fake()
    monkeypatch.setattr(guard.subprocess, "run", hangs_on(f, lambda a: a[:2] == ["rm", "-f"]))
    with pytest.raises(guard.GuardError, match=r"^egress guard g may not have been removed: docker rm did not finish in 60 seconds, and docker ps still lists it$"):
        guard.stop("g", daemon=daemons.lanes())


# --- A guard whose start timed out, and a guard drop on a listing cut at its cap ------
# Each test below failed before its fix, except where it says it is a pin.


def test_a_guard_whose_docker_run_timed_out_is_still_told_to_go(fake, monkeypatch):
    # Only a guard that never said ready was removed. Killing the docker command line at its time limit does not undo
    # a create and start the daemon may still finish, so a guard whose docker run timed out could stand open to the
    # call's address with nothing in its namespace until some halt or lane stop killed it by label.
    f = fake()
    monkeypatch.setattr(guard.subprocess, "run", hangs_on(f, lambda a: a[0] == "run"))
    with pytest.raises(guard.GuardError, match=r"^egress guard did not start: docker run did not finish in 60 seconds$"):
        guard.start("172.18.0.2", "knight-lab", "g", "r1", "lab-001", "scout", daemon=daemons.lanes())
    assert ["rm", "-f", "g"] in [dockerargv.args(c) for c in f.calls]


def test_a_guard_the_daemon_refused_to_start_is_told_to_go_too(fake):
    # docker run can fail after the daemon created the container, so the removal is asked for whatever made the start
    # fail; a guard that was never created costs one `rm -f` the daemon refuses.
    f = fake(run_ok=False)
    with pytest.raises(guard.GuardError, match="did not start"):
        guard.start("172.18.0.2", "knight-lab", "g", "r1", "lab-001", daemon=daemons.lanes())
    assert ["rm", "-f", "g"] in [dockerargv.args(c) for c in f.calls]


class Cut:
    """A daemon whose docker ps of guards is cut at the cap: `first` and then `again` are its two replies, cut each time."""

    def __init__(self, first: list[str], again: list[str] | None = None, exec_fails: set[str] = frozenset()) -> None:
        self.replies = [first, again if again is not None else first]
        self.exec_fails, self.calls = exec_fails, []

    def __call__(self, cmd, **kwargs):
        self.calls.append(cmd)
        sub = dockerargv.sub(cmd)
        if sub == "ps":
            ids = self.replies[min(len([c for c in self.calls if dockerargv.sub(c) == "ps"]) - 1, 1)]
            # Each reply runs past the cap: the ids, then the start of one more.
            return subprocess.CompletedProcess(cmd, 0, "".join(f"{i}\n" for i in ids) + "0123456789" * 30, "")
        if sub == "exec":
            target = dockerargv.args(cmd)[1]
            return subprocess.CompletedProcess(cmd, 1 if target in self.exec_fails else 0, "", "OCI runtime exec failed: permission denied\n" if target in self.exec_fails else "")
        pytest.fail(f"a guard drop runs docker ps and docker exec, not {cmd!r}")


def cut_daemon(monkeypatch, cut: Cut) -> None:
    monkeypatch.setattr(shutil, "which", lambda n, *a, **k: "/usr/bin/docker")
    monkeypatch.setattr(subprocess, "Popen", dockercli.popen_from(cut))
    monkeypatch.setattr(daemons, "MAX_PS", 2 * 13 + 5)


def test_a_guard_drop_on_a_listing_cut_at_its_cap_tells_what_it_read_and_says_it_is_unconfirmed(monkeypatch, real_drop_all):
    # A pin: untested, so a drop_all that returned the guards it read as all of them stayed green.
    cut = Cut([G1, G2])
    cut_daemon(monkeypatch, cut)
    with pytest.raises(daemons.UnconfirmedError, match=r"listed more guards than the 31 bytes of docker ps Knight reads; it told the 2 it read to drop all traffic$") as raised:
        guard.drop_all("lab-001", daemon=daemons.lanes())
    assert raised.value.done == [G1, G2]


def test_a_failed_guard_drop_while_the_relisting_is_cut_stays_unconfirmed(monkeypatch, real_drop_all):
    # A pin: a guard missing from a relisting cut at the cap may still run past the cut, so its failed drop stands.
    cut = Cut([G1, G2], again=[G2], exec_fails={G1})
    cut_daemon(monkeypatch, cut)
    with pytest.raises(daemons.UnconfirmedError, match=rf"did not drop all traffic on the guards {G1}: OCI runtime exec failed: permission denied") as raised:
        guard.drop_all("lab-001", daemon=daemons.lanes())
    assert raised.value.done == [G2] and raised.value.left == [G1]


# --- A removal the daemon refuses is not a removal ----------------------
# Each test below failed before its fix, except where it says it is a pin.

REFUSED_RM = "Error response from daemon: cannot remove container: permission denied"
DOWN = "Cannot connect to the Docker daemon at unix:///knight-test/docker.sock. Is the docker daemon running?"
# A docker ps reply past the cap with no word shaped like a container id in it.
CUT = "notacontainr\n" * (daemons.MAX_PS // 13 + 10)


class Removal:
    """A daemon that answers a guard's `docker rm -f` with exit `code`, and a docker ps for its name with `listed`, None for one that fails."""

    def __init__(self, code: int, listed: str | None) -> None:
        self.code, self.listed, self.calls = code, listed, []

    def __call__(self, cmd, **kwargs):
        self.calls.append(dockerargv.args(cmd))
        if kwargs.get("timeout") is None and dockerargv.sub(cmd) == "rm":
            pytest.fail(f"a guard ran {cmd!r} with no time limit")
        if dockerargv.sub(cmd) == "rm":
            return subprocess.CompletedProcess(cmd, self.code, "", f"{REFUSED_RM}\n" if self.code else "")
        if dockerargv.sub(cmd) == "ps":
            if self.listed is None:
                return subprocess.CompletedProcess(cmd, 1, "", f"{DOWN}\n")
            return subprocess.CompletedProcess(cmd, 0, self.listed, "")
        pytest.fail(f"a guard's removal runs docker rm and docker ps, not {cmd!r}")


def removal(monkeypatch, code: int, listed: str | None) -> Removal:
    daemon = Removal(code, listed)
    monkeypatch.setattr(shutil, "which", lambda n, *a, **k: "/usr/bin/docker")
    monkeypatch.setattr(guard.subprocess, "run", daemon)
    # The docker ps that checks a failed removal is read through the bounded reader, which reaches Popen.
    monkeypatch.setattr(subprocess, "Popen", dockercli.popen_from(daemon))
    return daemon


@pytest.mark.parametrize(("listed", "why"), [
    (f"{G1}\n", "docker ps still lists it"),
    (CUT, "docker ps still lists it"),
    (None, f"the Docker daemon test at unix:///knight-test/docker.sock did not answer: {DOWN}"),
], ids=["listed", "listing-cut", "ps-fails"])
def test_a_guard_removal_the_daemon_refuses_is_a_guard_error_unless_docker_ps_shows_it_gone(monkeypatch, listed, why):
    # guard.stop threw away the exit code of `docker rm -f`, so a removal the daemon refused returned None, which
    # Docker._remove reads as a guard that is gone: the call was not marked unstopped and its `call` entry closed the
    # start a halt finds its daemon by, while the guard could still stand open to the call's address.
    daemon = removal(monkeypatch, 1, listed)
    with pytest.raises(guard.GuardError, match=rf"^egress guard g may not have been removed: docker rm exited with 1, and {re.escape(why)}$"):
        guard.stop("g", daemon=daemons.lanes())
    assert daemon.calls == [["rm", "-f", "g"], ["ps", "-q", "--filter", "name=^/?g$"]]


def test_a_refused_guard_removal_docker_ps_no_longer_lists_counts_as_removed(monkeypatch):
    # Beside the test above: a guard runs with `--rm`, so one whose process ended may be gone, or going, when the
    # `rm -f` comes, which then fails for that alone; docker ps not listing it confirms it no longer runs.
    daemon = removal(monkeypatch, 1, "")
    assert guard.stop("g", daemon=daemons.lanes()) is None
    # A guard made and not yet started is asked about too, as the relay's kill asks it.
    assert daemon.calls == [["rm", "-f", "g"], ["ps", "-q", "--filter", "name=^/?g$"],
                            ["ps", "-a", "-q", "--filter", "status=created", "--filter", "name=^/?g$"]]


def test_a_guard_removal_that_exits_0_asks_nothing_more(monkeypatch):
    # A pin: only a removal that failed is checked with a docker ps.
    daemon = removal(monkeypatch, 0, None)
    assert guard.stop("g", daemon=daemons.lanes()) is None
    assert daemon.calls == [["rm", "-f", "g"]]


# --- what the tool's guard keeps -----------------------------------------------


def test_a_tool_guard_still_drops_dockers_resolver_before_it_allows_loopback(tmp_path):
    # The tool needs no DNS: its guard drops 127.0.0.11 after the flush and before it allows loopback, then opens the
    # one address. The resolve mode leaves this order untouched.
    proc, rules = _guard_sh(tmp_path, "172.18.0.2")
    assert proc.returncode == 0 and proc.stdout == "ready\n", proc.stderr
    assert rules.index("iptables -F") < rules.index("iptables -A OUTPUT -d 127.0.0.11 -j DROP") < rules.index("iptables -A OUTPUT -o lo -j ACCEPT")
    assert "iptables -A OUTPUT -d 172.18.0.2 -j ACCEPT" in rules


@live
def test_real_resolve_guard_on_the_lab_answers_lab_names_and_nothing_else():
    # Three things only a real daemon can show. A container joined to the resolve guard shares its resolv.conf, so its
    # lookups go to 127.0.0.11; Docker answers a lab alias there; and nothing else gets out, neither an outside name
    # nor a lab service. Run by the owner with the lab up, not in the unit suite.
    from knight import lab, run

    lab.up()
    eng = livelab.engagement("resolve")
    address = run.resolve(profile.load("scout", "nmap"), "juice-shop.lab.test", "knight-lab", "g", eng, lane="scout")
    name = guard.start(guard.EMBEDDED_RESOLVER, "knight-lab", f"knight-test-resolve-guard-{eng}", "g", eng, "scout", resolve=True, daemon=daemons.lanes())
    try:
        conf = livelab.docker(
            "run", "--rm", "--network", f"container:{name}", "--cap-drop", "ALL", "--user", "65534:65534", "--read-only",
            "--entrypoint", "cat", guard.image_tag(), "/etc/resolv.conf", timeout=90,
        )
        assert "nameserver 127.0.0.11" in conf.stdout, conf.stdout
        answered = _lookup(f"container:{name}", "juice-shop.lab.test")
        assert answered.returncode == 0 and address in answered.stdout, answered.stdout
        outside = _lookup(f"container:{name}", "example.com")
        assert outside.returncode != 0, outside.stdout
        assert "open" not in _scan(name, address, "3000")
    finally:
        guard.stop(name, daemon=daemons.lanes())


# --- An IPv6 guard admits Neighbor Discovery only at hop limit 255, checks its route, and every guard drops
# routing headers, IPv4 source routing and redirects ---------------------------------------------------------------
# Each test below failed before its change, except the pin marked as one.

V6 = "2001:db8::7"
# The two drops every guard sets right after its flush, as the stand-ins log them (the shell has taken the quotes).
V6_RT_DROP = "ip6tables -A OUTPUT -m rt -j DROP"
V4_OPTIONS_DROP = "iptables -A OUTPUT -m u32 --u32 0>>24&0x0F=6:15 -j DROP"
NDP = [
    f"ip6tables -A {chain} -p ipv6-icmp --icmpv6-type {kind} -m hl --hl-eq 255 -j ACCEPT"
    for kind in ("neighbour-solicitation", "neighbour-advertisement") for chain in ("OUTPUT", "INPUT")
]
V4_ERRORS = ("destination-unreachable", "time-exceeded", "parameter-problem")
V6_ERRORS = ("destination-unreachable", "time-exceeded", "parameter-problem")
# The one path MTU error of each family, accepted as RELATED from any address.
MTU_RULES = {
    "iptables": "iptables -A INPUT -p icmp --icmp-type fragmentation-needed -m conntrack --ctstate RELATED -j ACCEPT",
    "ip6tables": "ip6tables -A INPUT -p ipv6-icmp --icmpv6-type packet-too-big -m conntrack --ctstate RELATED -j ACCEPT",
}
MODES = [("192.0.2.7",), ("192.0.2.7", "3000"), (V6,), (V6, "3000"), ("resolve", "127.0.0.11")]
MODE_IDS = ["ipv4", "ipv4-port", "ipv6", "ipv6-port", "resolve"]


CHAINS = ("INPUT", "OUTPUT", "FORWARD")


def _command(r: str) -> tuple[str, str | None] | None:
    """The command and chain of a logged iptables or ip6tables line, or None for another stand-in's line. guard.sh
    sets a policy (-P), appends (-A), flushes (-F) and checks its counting rules (-C), each as its own word before a chain of its own; any other
    command, or one written with its chain attached (-AINPUT, --append=INPUT), raises, so no rule escapes a test by
    how it was spelled."""
    words = r.split()
    if words[0] not in ("iptables", "ip6tables"):
        return None
    if words[1:] == ["-F"]:
        return "-F", None
    if len(words) > 2 and words[1] in ("-A", "-P", "-F", "-C") and words[2] in CHAINS:
        return words[1], words[2]
    raise AssertionError(f"the reader does not know the command {' '.join(words[1:3])} in {r}")


def _accepts(rules: list[str]) -> list[str]:
    # Every logged iptables or ip6tables line is read by its command word first, so an accept in any spelling either
    # counts here or raises.
    return [r for r in rules if (_command(r) or ("", None))[0] == "-A" and r.endswith(" -j ACCEPT")]


@pytest.mark.parametrize("address", ["::ffff:192.0.2.7", "64:ff9b::192.0.2.7", "2001:db8::192.0.2.7", "::192.0.2.7"])
@pytest.mark.parametrize("port", [None, "3000"])
def test_the_guard_refuses_a_dotted_ipv6_spelling(tmp_path, address, port):
    # An IPv4 address written inside an IPv6 one would open, in ip6tables, a spelling the gate judged as another
    # family's address. The harness hands the guard every IPv6 address in hexadecimal groups, so the script refuses
    # a dotted one before any rule and never comes up.
    proc, rules = _guard_sh(tmp_path, address, *([port] if port else []))
    assert proc.returncode == 2 and "ready" not in proc.stdout
    assert proc.stderr == f"a guard opens an IPv6 address only in hexadecimal groups, not the IPv4 spelling inside {address}\n"
    assert rules == []
    assert not _ready_file(tmp_path).exists()


@pytest.mark.parametrize("port", [None, "3000"])
def test_the_guard_opens_neighbor_discovery_only_for_an_ipv6_address_and_only_at_hop_limit_255(tmp_path, port):
    # Without Neighbor Discovery Protocol (NDP) an IPv6 guard's tool cannot find the next hop, so nothing connects. The
    # guard admits neighbour solicitation and advertisement in both directions with no address match, since they go to
    # and come from the neighbour and solicited-node multicast, and only at hop limit 255, which a packet from beyond
    # the link cannot carry. An IPv4 guard, which has ARP, gets none of them.
    proc, rules = _guard_sh(tmp_path, V6, *([port] if port else []))
    assert proc.returncode == 0 and proc.stdout == "ready\n", proc.stderr
    # The RELATED packet too big accept names no address either; the tests below read it.
    icmp6 = [r for r in rules if "ipv6-icmp" in r and V6 not in r and r != MTU_RULES["ip6tables"]]
    assert icmp6 == NDP
    # After the route check and the loopback rules, before the address opens.
    first = rules.index(NDP[0])
    assert rules.index(f"ip -6 route get {V6}") < first and rules.index("ip6tables -A INPUT -i lo -j ACCEPT") < first
    assert first < min(i for i, r in enumerate(rules) if V6 in r and r.startswith("ip6tables -A"))
    for args in (("192.0.2.7",), ("192.0.2.7", "3000"), ("resolve", "127.0.0.11")):
        shutil.rmtree(tmp_path / "bin")
        (tmp_path / "rules.log").unlink()
        _ready_file(tmp_path).unlink()
        proc, rules = _guard_sh(tmp_path, *args)
        assert proc.returncode == 0, proc.stderr
        assert not [r for r in rules if "icmpv6" in r or "--hl-eq" in r or r.startswith("ip ")], args


@pytest.mark.parametrize("args", MODES, ids=MODE_IDS)
def test_router_advertisements_and_redirects_stay_dropped(tmp_path, args):
    # No rule names router solicitation, router advertisement or a redirect in either family, so each meets the DROP
    # policy. Every accept that names no address is loopback, NDP at hop limit 255 or the RELATED path MTU error, and
    # every ICMP accept names one of the error types an answer may bring.
    proc, rules = _guard_sh(tmp_path, *args)
    assert proc.returncode == 0, proc.stderr
    for r in rules:
        for word in ("router-solicitation", "router-advertisement", "redirect", "133", "134", "137"):
            assert word not in r.split(), r
    for t in ("iptables", "ip6tables"):
        assert {f"{t} -P OUTPUT DROP", f"{t} -P INPUT DROP", f"{t} -P FORWARD DROP"} <= set(rules)
    address = args[0]
    for r in _accepts(rules):
        if address not in r.split():
            assert r.endswith((" -o lo -j ACCEPT", " -i lo -j ACCEPT")) or r in NDP or r in MTU_RULES.values(), r
        elif " icmp " in f"{r} " or "ipv6-icmp" in r:
            kind = r.split("--icmp-type " if " icmp " in r else "--icmpv6-type ")[1].split()[0]
            assert kind in (V4_ERRORS if " icmp " in r else V6_ERRORS), r


@pytest.mark.parametrize("args", MODES, ids=MODE_IDS)
def test_source_routed_packets_are_dropped_in_both_families(tmp_path, args):
    # A routing header (IPv6) or IP options (IPv4, where loose and strict source routing live) could steer a packet
    # the guard opens for one address through another. Every guard, resolve guards included, drops both right after
    # its flush, before any accept, so a kernel without the rt or u32 match fails the guard there, before it is ready.
    proc, rules = _guard_sh(tmp_path, *args)
    assert proc.returncode == 0, proc.stderr
    flushed = max(rules.index("iptables -F"), rules.index("ip6tables -F"))
    assert rules[flushed + 1:flushed + 3] == [V6_RT_DROP, V4_OPTIONS_DROP]
    assert rules.count(V6_RT_DROP) == 1 and rules.count(V4_OPTIONS_DROP) == 1


@pytest.mark.parametrize(("family", "address", "match"), [("ip6tables", V6, "-m rt"), ("iptables", "192.0.2.7", "-m u32"), ("ip6tables", V6, "-m hl")])
def test_a_guard_whose_kernel_lacks_a_match_fails_closed_before_it_is_ready(tmp_path, family, address, match):
    # set -eu: a stand-in that cannot load the match exits non-zero, the guard stops with every policy at DROP and
    # writes no ready file, so its tool never starts. Nothing falls back to a rule without the match.
    _guard_sh(tmp_path, "resolve", "127.0.0.11")
    _ready_file(tmp_path).unlink()
    log = tmp_path / "rules.log"
    log.unlink()
    _script(tmp_path / "bin" / family, f'echo "{family} $*" >> "{log}"\ncase "$*" in *"{match}"*) echo "cannot load {match}" >&2; exit 2 ;; esac\n')
    env = {"PATH": str(tmp_path / "bin"), "KNIGHT_GUARD_READY": str(_ready_file(tmp_path))}
    proc = subprocess.run(["/bin/sh", str(GUARD_SH), address], env=env, capture_output=True, text=True, timeout=30, check=False)
    rules = log.read_text().splitlines()
    assert proc.returncode != 0 and "ready" not in proc.stdout
    assert not _ready_file(tmp_path).exists()
    assert rules[-1].startswith(f"{family} -A ") and f" {match} " in rules[-1]
    assert not [r for r in _accepts(rules[:-1]) if address in r.split() or r in NDP]
    assert {"iptables -P OUTPUT DROP", "ip6tables -P OUTPUT DROP", "iptables -P INPUT DROP", "ip6tables -P INPUT DROP"} <= set(rules)


@pytest.mark.parametrize("port", [None, "3000"])
def test_an_ipv6_guard_with_no_route_to_the_address_exits_3(tmp_path, port):
    # The harness judges a path from the network's subnets and the host's route; the guard checks the one address with
    # `ip -6 route get`, which sends no packet. With no route it exits 3 before it opens the address, policies at DROP.
    proc, rules = _guard_sh(tmp_path, V6, *([port] if port else []), route=(2, "RTNETLINK answers: Network unreachable"))
    assert proc.returncode == 3 and "ready" not in proc.stdout
    assert proc.stderr == f"no IPv6 route to {V6} on this network\n"
    assert rules[-1] == f"ip -6 route get {V6}"
    assert not [r for r in _accepts(rules) if V6 in r or r in NDP]
    assert not _ready_file(tmp_path).exists()


@pytest.mark.parametrize(("printed", "why"), [
    ("{addr} from :: via fe80::1 dev eth0  src fe80::70a1:58ff:fe9c:5fa3  metric 1024", "its source fe80::70a1:58ff:fe9c:5fa3 is link-local"),
    ("{addr} from :: via fe80::1 dev eth0  src febf::1  metric 1024", "its source febf::1 is link-local"),
    ("{addr} from :: via fe80::1 dev eth0  src FE80::1  metric 1024", "its source FE80::1 is link-local"),
    ("{addr} from :: via fe80::1 dev eth0  metric 1024", "it names no source address"),
    ("{addr} from :: via fe80::1 dev eth0  src", "it names no source address"),
], ids=["link-local", "top-of-link-local", "upper-case", "no-src", "src-at-end"])
def test_an_ipv6_guard_whose_route_names_only_a_link_local_source_exits_3(tmp_path, printed, why):
    # Right after the container joins the network its link-local address may still be tentative (probe 2), and a
    # route that would leave from it reaches nothing past the link. The guard relies only on a route whose source is
    # outside fe80::/10, Docker's ULA, which carries no duplicate address detection wait, and never waits itself.
    proc, rules = _guard_sh(tmp_path, V6, route=(0, printed))
    assert proc.returncode == 3 and "ready" not in proc.stdout
    assert proc.stderr == f"no IPv6 route to {V6} on this network: {why}\n"
    assert not [r for r in _accepts(rules) if V6 in r or r in NDP]
    assert not _ready_file(tmp_path).exists()


def test_a_route_from_a_unique_local_or_site_local_source_opens_the_guard(tmp_path):
    # A pin beside the test above: only fe80::/10 is link-local, so fec0::/10 and a ULA source pass the check.
    for src in ("fd87:c0e6:d47a::2", "fec0::2"):
        for leftover in ("bin", "rules.log", "knight-ready"):
            path = tmp_path / leftover
            if path.is_dir():
                shutil.rmtree(path)
            elif path.exists():
                path.unlink()
        proc, _ = _guard_sh(tmp_path, V6, route=(0, f"{{addr}} from :: via fe80::1 dev eth0  src {src}  metric 1024"))
        assert proc.returncode == 0 and proc.stdout == "ready\n", (src, proc.stderr)


@pytest.mark.parametrize("args", MODES[:4], ids=MODE_IDS[:4])
def test_established_is_the_only_state_the_target_answers_in(tmp_path, args):
    # The target answered in ESTABLISHED or RELATED, and RELATED took any packet conntrack tied to the connection. Now
    # the address answers in ESTABLISHED alone, and RELATED is accepted from it only for the ICMP errors an answer may
    # bring: destination unreachable, time exceeded and parameter problem. The path MTU error (IPv4 fragmentation
    # needed, IPv6 packet too big) is the one RELATED accept with no -s, since a router on the path sends it.
    proc, rules = _guard_sh(tmp_path, *args)
    assert proc.returncode == 0, proc.stderr
    address, port = args[0], args[1] if len(args) > 1 else None
    t, proto, flag, errors = ("ip6tables", "ipv6-icmp", "--icmpv6-type", V6_ERRORS) if ":" in address else ("iptables", "icmp", "--icmp-type", V4_ERRORS)
    assert not [r for r in rules if "ESTABLISHED,RELATED" in r or "RELATED,ESTABLISHED" in r]
    tcp = f" -p tcp --sport {port}" if port else ""
    # The reopen rule beside the counting pair reads `ESTABLISHED` on `OUTPUT` with no target, so
    # it accepts nothing and is left out here.
    assert [r for r in rules if "ESTABLISHED" in r and r not in _counting(rules)] == [f"{t} -A INPUT -s {address}{tcp} -m conntrack --ctstate ESTABLISHED -j ACCEPT"]
    related = [r for r in rules if "RELATED" in r]
    assert related == [f"{t} -A INPUT -s {address} -p {proto} {flag} {kind} -m conntrack --ctstate RELATED -j ACCEPT" for kind in errors] + [MTU_RULES[t]]
    out = f"{t} -A OUTPUT -d {address} -p tcp --dport {port} -j ACCEPT" if port else f"{t} -A OUTPUT -d {address} -j ACCEPT"
    assert [r for r in _accepts(rules) if " OUTPUT " in r and address in r] == [out]


def test_an_ipv4_guard_opens_no_ipv6_rule(tmp_path):
    # A pin: an IPv4 guard's ip6tables keeps its DROP policies and sets only the routing header drop and loopback; it
    # runs no route check, and the IPv4 rules for its address are the ESTABLISHED and ICMP error ones above.
    for args in (("192.0.2.7",), ("192.0.2.7", "3000")):
        for leftover in ("bin", "rules.log", "knight-ready"):
            path = tmp_path / leftover
            if path.is_dir():
                shutil.rmtree(path)
            elif path.exists():
                path.unlink()
        proc, rules = _guard_sh(tmp_path, *args)
        assert proc.returncode == 0 and proc.stdout == "ready\n", proc.stderr
        assert [r for r in rules if r.startswith("ip6tables")] == [
            "ip6tables -P OUTPUT DROP", "ip6tables -P INPUT DROP", "ip6tables -P FORWARD DROP", "ip6tables -F",
            V6_RT_DROP, "ip6tables -A OUTPUT -o lo -j ACCEPT", "ip6tables -A INPUT -i lo -j ACCEPT",
        ]
        assert not [r for r in rules if r.startswith("ip ")]


# --- A RELATED path MTU error from any address reaches the tool ---------------------------------
# A router on the path, not the target, sends IPv4 fragmentation needed (destination unreachable, code 4) and IPv6
# Packet Too Big for a flow the guard tracks. With -s on every RELATED rule that error met the DROP policy, so path MTU
# discovery could not shrink a live flow's packets. Those two errors alone take any source, and only as RELATED, which
# conntrack gives an error only when the header it carries matches a flow the guard tracks. Every other error, and
# ESTABLISHED, still comes from the address alone. The reader below plays a packet through the rules the stand-ins
# logged, first match wins, the INPUT policy (DROP) when none matches.

THIRD = {"iptables": "198.51.100.9", "ip6tables": "2001:db8:ffff::9"}
# (ICMP type, code name or None) for each family's errors; iptables matches a type name on every code of the type.
MTU_ERROR = {"iptables": ("destination-unreachable", "fragmentation-needed"), "ip6tables": ("packet-too-big", None)}
OTHER_ERRORS = {
    "iptables": [("destination-unreachable", "port-unreachable"), ("destination-unreachable", "host-unreachable"), ("time-exceeded", None), ("parameter-problem", None)],
    "ip6tables": [("destination-unreachable", None), ("time-exceeded", None), ("parameter-problem", None)],
}


# Every ICMP type name a guard rule may carry; the reader raises on any other name or a number.
ICMP_NAMES = {*V4_ERRORS, *V6_ERRORS, "fragmentation-needed", "packet-too-big", "neighbour-solicitation", "neighbour-advertisement"}


def _input(rules: list[str], t: str, src: str, state: str, proto: str = "icmp", icmp: tuple[str, str | None] | None = None, sport: int | None = None) -> str:
    """What `t`'s INPUT chain does with one packet arriving on eth0: the target of the first logged rule that matches,
    else the chain's policy. Every iptables or ip6tables line is read by its command and chain (`_command`), a flush
    forgets the INPUT rules before it, and an INPUT line the reader does not know raises: a source that is not one
    host, a protocol or ICMP type it does not name, or a match it does not know. So it never reads a rule as narrower
    or wider than it is, and never skips one."""
    if proto == "icmp" and t == "ip6tables":
        proto = "ipv6-icmp"
    verdict = None
    for r in rules:
        if r.startswith(f"{t} -P INPUT "):
            verdict = r.split()[-1]
    assert verdict == "DROP", rules
    first = None
    for r in rules:
        command = _command(r)
        words = r.split()
        if command is None or words[0] != t:
            continue
        if command[0] == "-F" and command[1] in (None, "INPUT"):
            first = None
            continue
        if command != ("-A", "INPUT"):
            continue
        i, matched, target = 3, True, None
        while i < len(words):
            opt, val = words[i], words[i + 1] if i + 1 < len(words) else None
            if opt == "-i":
                matched &= val == "eth0"
            elif opt == "-s":
                try:
                    one = "/" not in str(val) and ipaddress.ip_address(str(val)) is not None
                except ValueError:
                    one = False
                if not one:
                    raise AssertionError(f"the reader reads a source only as one host, not {val} in {r}")
                matched &= val == src
            elif opt == "-p":
                if val not in ("icmp", "ipv6-icmp", "tcp"):
                    raise AssertionError(f"the reader does not know protocol {val} in {r}")
                matched &= val == proto
            elif opt == "--sport":
                matched &= sport == int(val)
            elif opt in ("--icmp-type", "--icmpv6-type"):
                if val not in ICMP_NAMES:
                    raise AssertionError(f"the reader does not know ICMP type {val} in {r}")
                matched &= icmp is not None and val in icmp
            elif opt == "-m" and val == "conntrack":
                assert words[i + 2] == "--ctstate", r
                matched &= state in words[i + 3].split(",")
                i += 2
            elif opt == "-m" and val == "hl":
                matched = False  # the hop limit 255 rules are NDP's, which no error here is
                i += 2
            elif opt == "-j":
                target = val
            else:
                raise AssertionError(f"the reader does not know {opt} {val} in {r}")
            i += 2
        assert target is not None, r
        if matched and first is None:
            first = target
    return first or verdict


def _family(address: str) -> str:
    return "ip6tables" if ":" in address else "iptables"


@pytest.mark.parametrize("args", MODES[:4], ids=MODE_IDS[:4])
def test_a_related_path_mtu_error_from_a_third_address_reaches_the_tool(tmp_path, args):
    proc, rules = _guard_sh(tmp_path, *args)
    assert proc.returncode == 0, proc.stderr
    t = _family(args[0])
    assert _input(rules, t, THIRD[t], "RELATED", icmp=MTU_ERROR[t]) == "ACCEPT"
    assert _input(rules, t, args[0], "RELATED", icmp=MTU_ERROR[t]) == "ACCEPT"


@pytest.mark.parametrize("state", ["INVALID", "NEW", "ESTABLISHED"])
@pytest.mark.parametrize("args", MODES[:4], ids=MODE_IDS[:4])
def test_a_path_mtu_error_for_no_tracked_flow_is_dropped(tmp_path, args, state):
    # conntrack reads an error whose carried header matches no flow it tracks as INVALID, never RELATED; NEW and
    # ESTABLISHED are read too, so only RELATED opens the rule with no -s.
    proc, rules = _guard_sh(tmp_path, *args)
    assert proc.returncode == 0, proc.stderr
    t = _family(args[0])
    assert _input(rules, t, THIRD[t], state, icmp=MTU_ERROR[t]) == "DROP"


@pytest.mark.parametrize("args", MODES[:4], ids=MODE_IDS[:4])
def test_every_other_error_and_established_from_a_third_address_is_still_dropped(tmp_path, args):
    proc, rules = _guard_sh(tmp_path, *args)
    assert proc.returncode == 0, proc.stderr
    address, port = args[0], int(args[1]) if len(args) > 1 else None
    t = _family(address)
    for icmp in OTHER_ERRORS[t]:
        assert _input(rules, t, THIRD[t], "RELATED", icmp=icmp) == "DROP", icmp
        assert _input(rules, t, address, "RELATED", icmp=icmp) == "ACCEPT", icmp
    assert _input(rules, t, THIRD[t], "ESTABLISHED", proto="tcp", sport=port or 443) == "DROP"
    assert _input(rules, t, address, "ESTABLISHED", proto="tcp", sport=port or 443) == "ACCEPT"
    # Nothing else from the other family's rules opens the path MTU error of this one.
    other = "iptables" if t == "ip6tables" else "ip6tables"
    assert _input(rules, other, THIRD[other], "RELATED", icmp=MTU_ERROR[other]) == "DROP"


def test_a_resolve_guard_accepts_no_path_mtu_error(tmp_path):
    proc, rules = _guard_sh(tmp_path, "resolve", "127.0.0.11")
    assert proc.returncode == 0, proc.stderr
    assert not [r for r in rules if "RELATED" in r]
    for t in ("iptables", "ip6tables"):
        assert _input(rules, t, THIRD[t], "RELATED", icmp=MTU_ERROR[t]) == "DROP"


# --- A guard's start and drop are named in flight -----------------------------------
# Each test below failed before its fix: a call waiting on its guard's docker run, ready probe or removal showed no line.
CALL_ID = "0123456789abcdef" * 2


def _seen_per_docker_command(monkeypatch):
    """Each docker command a guard runs, with what the in-flight files say while it runs."""
    seen = []
    real = guard._docker

    def spy(argv, env, what, command, *rest):
        seen.append((command, [(r["call_id"], r["stage"], r["label"]) for r in observe.read().records]))
        return real(argv, env, what, command, *rest)

    monkeypatch.setattr(guard, "_docker", spy)
    return seen


def test_the_guard_start_and_drop_are_named_in_flight_for_a_bound_thread_and_gone_after(fake, monkeypatch):
    fake()
    seen = _seen_per_docker_command(monkeypatch)
    observe.bind(CALL_ID, "lab-001")
    try:
        assert guard.start("172.18.0.2", "knight-lab", "g", "r1", "lab-001", "scout", daemon=daemons.lanes()) == "g"
        assert observe.read() == observe.Found([], 0)
        guard.stop("g", daemon=daemons.lanes())
        assert observe.read() == observe.Found([], 0)
    finally:
        observe.unbind()
    started, dropped = [(CALL_ID, None, "guard start")], [(CALL_ID, None, "guard drop")]
    assert seen == [("docker run", started), ("docker exec", started), ("docker rm", dropped)]


def test_a_guard_that_never_reports_ready_is_named_starting_then_dropping_and_the_file_is_gone(fake, monkeypatch):
    fake(ready=False)
    seen = _seen_per_docker_command(monkeypatch)
    observe.bind(CALL_ID, "lab-001")
    try:
        with pytest.raises(guard.GuardError, match="did not report ready"):
            guard.start("172.18.0.2", "knight-lab", "g", "r1", "lab-001", daemon=daemons.lanes())
        assert observe.read() == observe.Found([], 0)
    finally:
        observe.unbind()
    *starting, removing = seen
    assert starting[0][0] == "docker run" and {command for command, _ in starting} <= {"docker run", "docker exec", "docker inspect"}
    assert {tuple(found) for _, found in starting} == {((CALL_ID, None, "guard start"),)}
    assert removing == ("docker rm", [(CALL_ID, None, "guard drop")])


def test_an_unbound_guard_start_and_drop_write_no_file(fake, monkeypatch):
    fake()
    writes = inflight_writes(monkeypatch)
    guard.start("172.18.0.2", "knight-lab", "g", "r1", "lab-001", "scout", daemon=daemons.lanes())
    guard.stop("g", daemon=daemons.lanes())
    assert writes == []


# --- A brokered call's guard lets only the broker's user out to the destination ------
# The guard opened the destination address on port 443 to the whole network namespace, which the tool and the broker
# share, so the tool could reach the API host itself. Given --owner, the `OUTPUT` accept to the address takes only
# packets of that user's sockets; without it every rule is as it was. Each test below failed before the change.

OWNER = "65533"
OWNER_MATCH = f"-m owner --uid-owner {OWNER}"

# Every rule a guard wrote before --owner existed, in order, as the stand-ins log them, written out in full from the
# guard of PR1's head (3d0a6ebc): the pin that every guard given no --owner still writes these bytes.
BEFORE = {
    "ipv4": """\
iptables -P OUTPUT DROP
iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -F
ip6tables -P OUTPUT DROP
ip6tables -P INPUT DROP
ip6tables -P FORWARD DROP
ip6tables -F
ip6tables -A OUTPUT -m rt -j DROP
iptables -A OUTPUT -m u32 --u32 0>>24&0x0F=6:15 -j DROP
iptables -A OUTPUT -d 127.0.0.11 -j DROP
iptables -A OUTPUT -o lo -j ACCEPT
iptables -A INPUT -i lo -j ACCEPT
ip6tables -A OUTPUT -o lo -j ACCEPT
ip6tables -A INPUT -i lo -j ACCEPT
iptables -A OUTPUT -d 192.0.2.7 -j ACCEPT
iptables -A INPUT -s 192.0.2.7 -m conntrack --ctstate ESTABLISHED -j ACCEPT
iptables -A INPUT -s 192.0.2.7 -p icmp --icmp-type destination-unreachable -m conntrack --ctstate RELATED -j ACCEPT
iptables -A INPUT -s 192.0.2.7 -p icmp --icmp-type time-exceeded -m conntrack --ctstate RELATED -j ACCEPT
iptables -A INPUT -s 192.0.2.7 -p icmp --icmp-type parameter-problem -m conntrack --ctstate RELATED -j ACCEPT
iptables -A INPUT -p icmp --icmp-type fragmentation-needed -m conntrack --ctstate RELATED -j ACCEPT
""",
    "ipv4-port": """\
iptables -P OUTPUT DROP
iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -F
ip6tables -P OUTPUT DROP
ip6tables -P INPUT DROP
ip6tables -P FORWARD DROP
ip6tables -F
ip6tables -A OUTPUT -m rt -j DROP
iptables -A OUTPUT -m u32 --u32 0>>24&0x0F=6:15 -j DROP
iptables -A OUTPUT -d 127.0.0.11 -j DROP
iptables -A OUTPUT -o lo -j ACCEPT
iptables -A INPUT -i lo -j ACCEPT
ip6tables -A OUTPUT -o lo -j ACCEPT
ip6tables -A INPUT -i lo -j ACCEPT
iptables -A OUTPUT -d 192.0.2.7 -p tcp --dport 443 -j ACCEPT
iptables -A INPUT -s 192.0.2.7 -p tcp --sport 443 -m conntrack --ctstate ESTABLISHED -j ACCEPT
iptables -A INPUT -s 192.0.2.7 -p icmp --icmp-type destination-unreachable -m conntrack --ctstate RELATED -j ACCEPT
iptables -A INPUT -s 192.0.2.7 -p icmp --icmp-type time-exceeded -m conntrack --ctstate RELATED -j ACCEPT
iptables -A INPUT -s 192.0.2.7 -p icmp --icmp-type parameter-problem -m conntrack --ctstate RELATED -j ACCEPT
iptables -A INPUT -p icmp --icmp-type fragmentation-needed -m conntrack --ctstate RELATED -j ACCEPT
""",
    "ipv6": """\
iptables -P OUTPUT DROP
iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -F
ip6tables -P OUTPUT DROP
ip6tables -P INPUT DROP
ip6tables -P FORWARD DROP
ip6tables -F
ip6tables -A OUTPUT -m rt -j DROP
iptables -A OUTPUT -m u32 --u32 0>>24&0x0F=6:15 -j DROP
ip -6 route get 2001:db8::7
iptables -A OUTPUT -d 127.0.0.11 -j DROP
iptables -A OUTPUT -o lo -j ACCEPT
iptables -A INPUT -i lo -j ACCEPT
ip6tables -A OUTPUT -o lo -j ACCEPT
ip6tables -A INPUT -i lo -j ACCEPT
ip6tables -A OUTPUT -p ipv6-icmp --icmpv6-type neighbour-solicitation -m hl --hl-eq 255 -j ACCEPT
ip6tables -A INPUT -p ipv6-icmp --icmpv6-type neighbour-solicitation -m hl --hl-eq 255 -j ACCEPT
ip6tables -A OUTPUT -p ipv6-icmp --icmpv6-type neighbour-advertisement -m hl --hl-eq 255 -j ACCEPT
ip6tables -A INPUT -p ipv6-icmp --icmpv6-type neighbour-advertisement -m hl --hl-eq 255 -j ACCEPT
ip6tables -A OUTPUT -d 2001:db8::7 -j ACCEPT
ip6tables -A INPUT -s 2001:db8::7 -m conntrack --ctstate ESTABLISHED -j ACCEPT
ip6tables -A INPUT -s 2001:db8::7 -p ipv6-icmp --icmpv6-type destination-unreachable -m conntrack --ctstate RELATED -j ACCEPT
ip6tables -A INPUT -s 2001:db8::7 -p ipv6-icmp --icmpv6-type time-exceeded -m conntrack --ctstate RELATED -j ACCEPT
ip6tables -A INPUT -s 2001:db8::7 -p ipv6-icmp --icmpv6-type parameter-problem -m conntrack --ctstate RELATED -j ACCEPT
ip6tables -A INPUT -p ipv6-icmp --icmpv6-type packet-too-big -m conntrack --ctstate RELATED -j ACCEPT
""",
    "ipv6-port": """\
iptables -P OUTPUT DROP
iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -F
ip6tables -P OUTPUT DROP
ip6tables -P INPUT DROP
ip6tables -P FORWARD DROP
ip6tables -F
ip6tables -A OUTPUT -m rt -j DROP
iptables -A OUTPUT -m u32 --u32 0>>24&0x0F=6:15 -j DROP
ip -6 route get 2001:db8::7
iptables -A OUTPUT -d 127.0.0.11 -j DROP
iptables -A OUTPUT -o lo -j ACCEPT
iptables -A INPUT -i lo -j ACCEPT
ip6tables -A OUTPUT -o lo -j ACCEPT
ip6tables -A INPUT -i lo -j ACCEPT
ip6tables -A OUTPUT -p ipv6-icmp --icmpv6-type neighbour-solicitation -m hl --hl-eq 255 -j ACCEPT
ip6tables -A INPUT -p ipv6-icmp --icmpv6-type neighbour-solicitation -m hl --hl-eq 255 -j ACCEPT
ip6tables -A OUTPUT -p ipv6-icmp --icmpv6-type neighbour-advertisement -m hl --hl-eq 255 -j ACCEPT
ip6tables -A INPUT -p ipv6-icmp --icmpv6-type neighbour-advertisement -m hl --hl-eq 255 -j ACCEPT
ip6tables -A OUTPUT -d 2001:db8::7 -p tcp --dport 443 -j ACCEPT
ip6tables -A INPUT -s 2001:db8::7 -p tcp --sport 443 -m conntrack --ctstate ESTABLISHED -j ACCEPT
ip6tables -A INPUT -s 2001:db8::7 -p ipv6-icmp --icmpv6-type destination-unreachable -m conntrack --ctstate RELATED -j ACCEPT
ip6tables -A INPUT -s 2001:db8::7 -p ipv6-icmp --icmpv6-type time-exceeded -m conntrack --ctstate RELATED -j ACCEPT
ip6tables -A INPUT -s 2001:db8::7 -p ipv6-icmp --icmpv6-type parameter-problem -m conntrack --ctstate RELATED -j ACCEPT
ip6tables -A INPUT -p ipv6-icmp --icmpv6-type packet-too-big -m conntrack --ctstate RELATED -j ACCEPT
""",
    "resolve": """\
iptables -P OUTPUT DROP
iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -F
ip6tables -P OUTPUT DROP
ip6tables -P INPUT DROP
ip6tables -P FORWARD DROP
ip6tables -F
ip6tables -A OUTPUT -m rt -j DROP
iptables -A OUTPUT -m u32 --u32 0>>24&0x0F=6:15 -j DROP
iptables -A OUTPUT -o lo -j ACCEPT
iptables -A INPUT -i lo -j ACCEPT
ip6tables -A OUTPUT -o lo -j ACCEPT
ip6tables -A INPUT -i lo -j ACCEPT
""",
}
BEFORE_ARGS = {"ipv4": ("192.0.2.7",), "ipv4-port": ("192.0.2.7", "443"), "ipv6": (V6,), "ipv6-port": (V6, "443"), "resolve": ("resolve", "127.0.0.11")}
# The guards a broker stands behind: one address and port 443, the only port the broker dials, in either family.
BROKERED = {"ipv4": ("192.0.2.7", "443"), "ipv6": (V6, "443")}


def _rules(tmp_path: Path, *args: str, clock: list[int] | None = None) -> list[str]:
    """The rules a guard run with `args` writes before it says ready, in a folder of their own under `tmp_path`."""
    folder = tmp_path / "-".join(a.replace(":", "_") for a in args)
    folder.mkdir()
    proc, rules = _guard_sh(folder, *args, clock=clock)
    assert proc.returncode == 0 and proc.stdout == "ready\n", proc.stderr
    return [r for r in rules if not r.endswith(" after ready")]


@pytest.mark.parametrize("family", list(BROKERED))
@pytest.mark.parametrize("until", [(), ("--until", "1000")], ids=["no-until", "until"])
def test_a_brokered_guard_lets_only_the_brokers_user_out(tmp_path, family, until):
    # The one rule that lets a packet out to the address takes only the broker's user; every other accept on `OUTPUT` is
    # loopback or, for IPv6, Neighbor Discovery at hop limit 255, which names no address. So the tool, which runs as
    # another user in the same namespace, reaches nothing but loopback, and the broker still dials the address on 443.
    address, port = BROKERED[family]
    rules = _rules(tmp_path, address, port, "--owner", OWNER, *until, clock=[1000] if until else None)
    t = "ip6tables" if ":" in address else "iptables"
    out = [r for r in _accepts(rules) if " OUTPUT " in r]
    assert [r for r in out if address in r] == [f"{t} -A OUTPUT -d {address} -p tcp --dport {port} {OWNER_MATCH} -j ACCEPT"]
    assert {r for r in out if address not in r} <= {
        "iptables -A OUTPUT -o lo -j ACCEPT", "ip6tables -A OUTPUT -o lo -j ACCEPT", *[r for r in NDP if " OUTPUT " in r],
    }
    # The owner match is on that rule alone, and on its counting pair (M3b B2a): an `INPUT` rule cannot match a
    # socket's owner, and none is asked to.
    assert [r for r in rules if "--uid-owner" in r and r not in _counting(rules)] == [f"{t} -A OUTPUT -d {address} -p tcp --dport {port} {OWNER_MATCH} -j ACCEPT"]


@pytest.mark.parametrize("mode", list(BEFORE))
def test_a_guard_without_owner_writes_the_same_rules_as_before(tmp_path, mode):
    # Pin: a guard given no --owner, every guard of a call with no broker, writes byte for byte the rules it wrote
    # before --owner existed, with and without a deadline, once the counting rules of M3b B2a are left out.
    args = BEFORE_ARGS[mode]
    for rules in (_rules(tmp_path, *args), _rules(tmp_path, *args, "--until", "1000", clock=[1000])):
        assert "\n".join(r for r in rules if r not in _counting(rules)) + "\n" == BEFORE[mode]
    if not mode.endswith("-port"):
        return
    # And the guard given --owner writes the same rules but for the one `OUTPUT` accept to the address, which gains the
    # owner match before its target, so nothing else a brokered call's guard sets moved.
    address, port = args
    accept = f"-A OUTPUT -d {address} -p tcp --dport {port} -j ACCEPT"
    owned = _rules(tmp_path, address, port, "--owner", OWNER)
    owned = [r for r in owned if r not in _counting(owned)]
    expected = [r.replace(accept, accept.replace(" -j ACCEPT", f" {OWNER_MATCH} -j ACCEPT")) for r in BEFORE[mode].splitlines()]
    assert owned == expected
    assert sum(a != b for a, b in zip(owned, BEFORE[mode].splitlines(), strict=True)) == 1


OWNER_WHY = "--owner takes one whole number from 1 to 4294967294 written without a leading zero: the user the guard lets out to its address"


@pytest.mark.parametrize(("args", "why"), [
    (("192.0.2.7", "443", "--owner"), OWNER_WHY),
    (("192.0.2.7", "443", "--owner", ""), OWNER_WHY),
    (("192.0.2.7", "443", "--owner", "nobody"), OWNER_WHY),
    (("192.0.2.7", "443", "--owner", "-1"), OWNER_WHY),
    (("192.0.2.7", "443", "--owner", "65533:65533"), OWNER_WHY),
    (("192.0.2.7", "443", "--owner", " 65533"), OWNER_WHY),
    # iptables reads a number with a leading zero as octal, so 065533 would let another user out.
    (("192.0.2.7", "443", "--owner", "065533"), OWNER_WHY),
    (("192.0.2.7", "443", "--owner", "4294967295"), OWNER_WHY),
    (("192.0.2.7", "443", "--owner", "99999999999999999999"), OWNER_WHY),
    (("192.0.2.7", "--owner", OWNER), "a guard lets one user alone out only to one port; --owner needs the port"),
    ((V6, "--owner", OWNER), "a guard lets one user alone out only to one port; --owner needs the port"),
    (("resolve", "127.0.0.11", "--owner", OWNER), "a resolve guard takes no owner"),
], ids=["missing", "empty", "name", "negative", "pair", "space", "octal", "too-big", "huge", "ipv4-no-port", "ipv6-no-port", "resolve"])
def test_guard_sh_refuses_an_owner_it_cannot_read_before_any_rule(tmp_path, args, why):
    # A user the script misread would let another user out, so the owner is checked before the first rule, and a guard
    # given one it cannot use exits 2 without saying ready: its call never starts.
    proc, rules = _guard_sh(tmp_path, *args)
    assert proc.returncode == 2 and "ready" not in proc.stdout
    assert proc.stderr == f"{why}\n"
    assert rules == []


def test_guard_sh_refuses_owner_0(tmp_path):
    # Failed before it: user 0 is root, and a tool running as root in the guard's
    # namespace would reach the destination itself, so the guard lets out no user below 1.
    proc, rules = _guard_sh(tmp_path, "192.0.2.7", "443", "--owner", "0")
    assert proc.returncode == 2 and "ready" not in proc.stdout
    assert proc.stderr == f"{OWNER_WHY}\n"
    assert rules == []
    # User 1 is the lowest a guard takes.
    assert "iptables -A OUTPUT -d 192.0.2.7 -p tcp --dport 443 -m owner --uid-owner 1 -j ACCEPT" in _rules(tmp_path, "192.0.2.7", "443", "--owner", "1")


@pytest.mark.parametrize("tail", [("--owner", OWNER, "--owner", "65534"), ("--until", "1000", "--owner", OWNER), ("--owner", OWNER, "--until")])
def test_guard_sh_takes_the_owner_once_and_before_the_deadline(tmp_path, tail):
    # The words after the port are --owner and its number, then --until and its number, in that order, each once.
    proc, rules = _guard_sh(tmp_path, "192.0.2.7", "443", *tail, clock=[990])
    assert proc.returncode == 2 and "ready" not in proc.stdout
    assert proc.stderr == "after the address and port a guard takes only --until and a whole number of seconds since 1970\n"
    assert rules == []


def test_a_guard_given_an_owner_passes_it_between_the_port_and_the_deadline(fake):
    f = fake()
    until = datetime(2026, 10, 29, 12, 30, 5, tzinfo=UTC)
    guard.start("192.0.2.7", "knight-lab", "g", "r1", "lab-001", "osint", port=443, daemon=daemons.lanes(), owner=65533, until=until)
    guard.start("192.0.2.7", "knight-lab", "h", "r1", "lab-001", "osint", port=443, daemon=daemons.lanes(), until=until)
    owned, plain = [c for c in f.calls if dockerargv.sub(c) == "run"]
    assert owned[-7:] == ["knight-guard:test", "192.0.2.7", "443", "--owner", "65533", "--until", "1793277005"]
    assert plain[-5:] == ["knight-guard:test", "192.0.2.7", "443", "--until", "1793277005"]
    assert "--owner" not in plain


@pytest.mark.parametrize(("address", "kw", "why"), [
    ("192.0.2.7", {"port": 443, "owner": True}, "is not a whole number from 1 to 4294967294"),
    ("192.0.2.7", {"port": 443, "owner": -1}, "is not a whole number from 1 to 4294967294"),
    ("192.0.2.7", {"port": 443, "owner": 4294967295}, "is not a whole number from 1 to 4294967294"),
    ("192.0.2.7", {"port": 443, "owner": "65533"}, "is not a whole number from 1 to 4294967294"),
    ("192.0.2.7", {"owner": 65533}, "only to one port"),
    (guard.EMBEDDED_RESOLVER, {"resolve": True, "owner": 65533}, "a resolve guard takes no owner"),
    # Failed before it: root is never the one user a guard lets out.
    ("192.0.2.7", {"port": 443, "owner": 0}, "is not a whole number from 1 to 4294967294"),
], ids=["bool", "negative", "too-big", "text", "no-port", "resolve", "root"])
def test_guard_start_refuses_an_owner_the_script_would_refuse(fake, address, kw, why):
    f = fake()
    with pytest.raises(guard.GuardError, match=why):
        guard.start(address, "knight-lab", "g", "r1", "lab-001", "osint", daemon=daemons.lanes(), **kw)
    assert f.calls == []


# --- guard.start passes a callback into the guard, and only for a call whose profile the catalog
# lists under out-of-band application security testing (OAST) ---
def test_a_guard_given_a_callback_passes_it_between_the_port_and_the_deadline(fake):
    f = fake()
    until = datetime(2026, 10, 29, 12, 30, 5, tzinfo=UTC)
    guard.start("192.0.2.7", "knight-lab", "g", "r1", "lab-001", "web", port=443, daemon=daemons.lanes(),
                callback="198.51.100.9", callback_port=8888, oast=True, until=until)
    guard.start("192.0.2.7", "knight-lab", "h", "r1", "lab-001", "web", port=443, daemon=daemons.lanes(), until=until)
    oast, plain = [c for c in f.calls if dockerargv.sub(c) == "run"]
    assert oast[-9:] == ["knight-guard:test", "192.0.2.7", "443", "--callback", "198.51.100.9", "--callback-port", "8888", "--until", "1793277005"]
    assert plain[-5:] == ["knight-guard:test", "192.0.2.7", "443", "--until", "1793277005"]
    assert "--callback" not in plain


@pytest.mark.parametrize(("kw", "why"), [
    # A callback on a call the catalog does not list under oast, whatever else is right, is refused in fixed words.
    ({"port": 443, "callback": "198.51.100.9", "callback_port": 8888}, "only for a call whose profile the catalog lists under oast"),
    ({"callback": "198.51.100.9", "callback_port": 8888, "oast": True, "resolve": True}, "takes no callback"),
    ({"port": 443, "callback": "198.51.100.9", "oast": True}, "callback port None is not a whole number from 1 to 65535"),
    ({"port": 443, "callback": "198.51.100.9", "callback_port": 70000, "oast": True}, "callback port 70000 is not a whole number from 1 to 65535"),
    ({"port": 443, "callback": "not-an-address", "callback_port": 8888, "oast": True}, "the guard opens one address literal"),
    ({"port": 443, "callback": "2001:db8::99", "callback_port": 8888, "oast": True}, "a guard opens its callback address in the family of its target"),
    ({"port": 443, "callback_port": 8888}, "a callback port is opened only with the callback address it opens"),
], ids=["not-oast", "resolve", "no-port", "port-range", "garbage", "cross-family", "port-without-address"])
def test_guard_start_refuses_a_callback_the_script_would_refuse(fake, kw, why):
    f = fake()
    address = guard.EMBEDDED_RESOLVER if kw.get("resolve") else "192.0.2.7"
    with pytest.raises(guard.GuardError, match=re.escape(why)):
        guard.start(address, "knight-lab", "g", "r1", "lab-001", "web", daemon=daemons.lanes(), **kw)
    assert f.calls == []


def test_only_a_brokered_call_starts_its_guard_with_the_brokers_user(monkeypatch):
    # container.Docker.run hands guard.start the broker's user only for a call handed a broker, and no owner keyword
    # at all for any other call, so every other guard starts with the arguments it had.
    from knight import broker as kbroker
    from knight import container

    starts = []
    monkeypatch.setattr(shutil, "which", lambda n, *a, **k: "/usr/bin/docker")
    monkeypatch.setattr(guard, "start", lambda *a, **k: starts.append(k) or a[2])
    monkeypatch.setattr(guard, "stop", lambda name, **_: None)
    monkeypatch.setattr(container, "_capture", lambda cmd, name, timeout, **_: subprocess.CompletedProcess(cmd, 0, b"<nmaprun/>", b""))

    class Handle:
        def close(self, seconds=kbroker.CLOSE_SECONDS):
            return kbroker.Report(requests=0, refused={}, complete=True, unstopped=False)

    def start(spec, credential, **_):
        credential.zero()
        return Handle()

    monkeypatch.setattr(kbroker, "start", start)
    prof = profile.load("scout", "nmap")
    isolation = container_isolation()
    spec = kbroker.Spec(
        source="censys", key_id="0123456789abcdef", host="api.example.test", address=isolation.allowed, method="GET",
        paths=("/v3/global/asset/host/192.0.2.1",), header="Authorization", scheme="Bearer", accept="application/json",
        max_requests=1, max_reply=1 << 20, until=2_000_000_000,
    )
    box = container.Docker(daemons.lanes())
    box.run(prof, ["nmap", "192.0.2.7"], "knight-nmap:test", isolation, name="knight-owner")
    launch = kbroker.Launch(spec, kbroker.Credential("0123456789abcdef", bytearray(b"KNIGHTGUARDCANARY0123456789")), "knight-broker:test")
    box.run(prof, ["nmap", "192.0.2.7"], "knight-nmap:test", isolation, name="knight-owner", broker=launch)
    plain, brokered = starts
    assert "owner" not in plain
    assert brokered.pop("owner") == 65533 == int(kbroker.UID.split(":")[0])
    assert brokered == plain
    assert re.search(r"(?m)^USER 65533:65533$", (Path(__file__).resolve().parents[1] / "sandbox/broker" / "Dockerfile").read_text())


def container_isolation():
    from knight import container

    return container.Isolation("knight-lab", "r1", "lab-001", "osint", allowed="192.0.2.7", port=443, guard_image="knight-guard:test")


# --- The guard's own address, read from its daemon for the call's commit ---------------
# Each test below failed before its fix: guard.py had no source_address.

# What docker container inspect prints for {{json .NetworkSettings.Networks}}, trimmed to the keys Knight reads.
NETWORKS = {
    "knight-lab": {"IPAddress": "172.18.0.5", "GlobalIPv6Address": "FD00:DB8:0:0::5", "Gateway": "172.18.0.1"},
    "knight-egress": {"IPAddress": "172.19.0.9", "GlobalIPv6Address": ""},
}
# Planted in every daemon answer and error below; never seen in what source_address raises.
SOURCE_CANARY = "KNIGHTSOURCECANARY"


class Inspect:
    """Answers the one docker command source_address runs, and keeps it with the time limit it was given."""

    def __init__(self, code=0, stdout=None, stderr="", raises=None):
        self.code, self.stdout, self.stderr, self.raises = code, json.dumps(NETWORKS) if stdout is None else stdout, stderr, raises
        self.calls = []

    def __call__(self, cmd, **kwargs):
        self.calls.append((cmd, kwargs))
        if self.raises is not None:
            raise self.raises
        return subprocess.CompletedProcess(cmd, self.code, self.stdout, self.stderr)


def inspecting(monkeypatch, **kw) -> Inspect:
    f = Inspect(**kw)
    monkeypatch.setattr(shutil, "which", lambda n, *a, **k: "/usr/bin/docker")
    monkeypatch.setattr(guard.subprocess, "run", f)
    return f


@pytest.mark.parametrize(("network", "toward", "found"), [
    ("knight-lab", "172.18.0.2", "172.18.0.5"),
    ("knight-lab", "fd00:db8::2", "fd00:db8::5"),
    ("knight-egress", "198.51.100.7", "172.19.0.9"),
    # An IPv4 address carried in IPv6 is the IPv4 address the guard opened, so the guard's IPv4 address is its source.
    ("knight-lab", "::ffff:172.18.0.2", "172.18.0.5"),
])
def test_a_guards_source_address_is_read_from_its_daemon_with_one_bounded_inspect(monkeypatch, network, toward, found):
    # The tool runs in its guard's network namespace, so the guard's address on the call's network, in the family of
    # the address it opened, is the source every packet of the call carries. Knight asks the daemon, never the guard,
    # with one docker command bounded by SOURCE_SECONDS, and keeps the address in its one spelling.
    f = inspecting(monkeypatch)
    assert guard.source_address("knight-c1-1-guard", network, toward, daemon=daemons.lanes()) == found
    ((cmd, kwargs),) = f.calls
    assert dockerargv.args(cmd) == ["inspect", "--type", "container", "--format", "{{json .NetworkSettings.Networks}}", "knight-c1-1-guard"]
    assert dockerargv.split(cmd)[0][1:] == ["--host", daemons.lanes().host]
    assert kwargs["timeout"] == guard.SOURCE_SECONDS and 0 < guard.SOURCE_SECONDS <= guard.READY_SECONDS


@pytest.mark.parametrize(("kw", "network", "toward", "why"), [
    ({"code": 1, "stderr": f"Error: No such container: {SOURCE_CANARY}"}, "knight-lab", "172.18.0.2", "docker inspect exited with 1"),
    ({"raises": subprocess.TimeoutExpired(["docker"], 5)}, "knight-lab", "172.18.0.2", "docker inspect did not answer in time or could not run"),
    ({"raises": OSError(f"no such file: {SOURCE_CANARY}")}, "knight-lab", "172.18.0.2", "docker inspect did not answer in time or could not run"),
    ({"stdout": f"not json {SOURCE_CANARY}"}, "knight-lab", "172.18.0.2", "the daemon's answer is not a JSON object of networks"),
    ({"stdout": json.dumps([SOURCE_CANARY])}, "knight-lab", "172.18.0.2", "the daemon's answer is not a JSON object of networks"),
    ({"stdout": "[" * 30000 + "]" * 30000}, "knight-lab", "172.18.0.2", "the daemon's answer is not a JSON object of networks"),
    ({"stdout": "LONG"}, "knight-lab", "172.18.0.2", "the daemon's answer is longer than LONG characters"),
    ({}, "knight-other", "172.18.0.2", "the daemon names no address of that family for the guard on its network"),
    ({}, "knight-egress", "2001:db8::7", "the daemon names no address of that family for the guard on its network"),
    ({"stdout": json.dumps({"knight-lab": SOURCE_CANARY})}, "knight-lab", "172.18.0.2", "the daemon names no address of that family for the guard on its network"),
    ({"stdout": json.dumps({"knight-lab": {"IPAddress": SOURCE_CANARY}})}, "knight-lab", "172.18.0.2", "the daemon names an address Knight cannot read"),
    ({"stdout": json.dumps({"knight-lab": {"IPAddress": 172}})}, "knight-lab", "172.18.0.2", "the daemon names an address Knight cannot read"),
    ({"stdout": json.dumps({"knight-lab": {"IPAddress": " 172.18.0.5"}})}, "knight-lab", "172.18.0.2", "the daemon names an address Knight cannot read"),
    # A zone is free text a daemon chose, so an address carrying one is never kept.
    ({"stdout": json.dumps({"knight-lab": {"GlobalIPv6Address": f"fd00:db8::5%{SOURCE_CANARY}"}})}, "knight-lab", "fd00:db8::2", "the daemon names an address Knight cannot read"),
    # The family the guard opened decides which address is the source; one of the other family is never taken for it.
    ({"stdout": json.dumps({"knight-lab": {"IPAddress": "fd00:db8::5"}})}, "knight-lab", "172.18.0.2", "the daemon names an address Knight cannot read"),
    ({}, "knight-lab", f"not an address {SOURCE_CANARY}", "the address the guard opened is not an IP address"),
])
def test_a_source_address_that_cannot_be_read_is_a_guard_error_in_fixed_words(monkeypatch, kw, network, toward, why):
    # The commit records why the address is missing, and the chain outlives the shred of the evidence, so nothing the
    # daemon said, and no text the caller passed, ever reaches the reason: each is one of a few fixed sentences.
    if kw.get("stdout") == "LONG":
        # An answer past the cap, of any shape, is refused before it is parsed; it is read whole first.
        kw = {"stdout": json.dumps({"knight-lab": {"IPAddress": SOURCE_CANARY + "x" * guard.MAX_SOURCE_ANSWER}})}
        why = why.replace("LONG", str(guard.MAX_SOURCE_ANSWER))
    inspecting(monkeypatch, **kw)
    with pytest.raises(guard.GuardError) as exc:
        guard.source_address("knight-c1-1-guard", network, toward, daemon=daemons.lanes())
    assert str(exc.value) == f"{guard.SOURCE_UNREAD}: {why}"
    # Nothing the daemon said rides along as a cause or a context either.
    assert SOURCE_CANARY not in str(exc.value) and exc.value.__cause__ is None and (exc.value.__context__ is None or exc.value.__suppress_context__)


def test_a_source_address_read_takes_the_time_limit_its_caller_gives(monkeypatch):
    # The read runs before the commit, so Docker.run cuts its limit by the call's budget before the
    # commit and hands what is left here; with none given it is SOURCE_SECONDS.
    f = inspecting(monkeypatch)
    assert guard.source_address("knight-c1-1-guard", "knight-lab", "172.18.0.2", daemon=daemons.lanes(), seconds=1.5) == "172.18.0.5"
    ((_, kwargs),) = f.calls
    assert kwargs["timeout"] == 1.5


def test_a_source_address_read_with_no_docker_command_line_is_a_guard_error_in_fixed_words(monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda n, *a, **k: None)
    with pytest.raises(guard.GuardError) as exc:
        guard.source_address("knight-c1-1-guard", "knight-lab", "172.18.0.2", daemon=daemons.lanes())
    assert str(exc.value) == f"{guard.SOURCE_UNREAD}: docker inspect did not answer in time or could not run"


# --- the guard opens exactly one address literal (fail-open audit S8 with B2) --------------------------------------
# Each new behaviour below failed first: every test and row that changed what guard.start does failed at its parent.
# Some rows passed there, held as mutant or regression rows: ("::ffff:192.0.2.256", "ipv6") and ("1_2", "character")
# in REFUSED, which hold two messages against mutants; the spellings just outside each prefix and block guard.start
# refuses (CARRIES_NOT and RELAY_NOT), which hold what still opens; ::0.0.0.1 in REFUSED, whose reason did not
# change; and 1::2:0:0:0:3, ::ffff:1:2:3 and 1:0000:2:3:4:5:6:7 in SPELLINGS, which guard.start always passed and
# which hold guard.sh's own parse. The pin on the table's source holds the test's own helper.

LITERAL = "the guard opens one address literal"
# The last multicast address and the one below the block, written from the block: the repository's address tripwire
# (.gitleaks.toml, public-ipv4) reads a dotted quad outside its listed ranges as someone's host. For the same reason
# the C library's octal form is 0177.0.0.1 and 0300.0.2.7 here, in place of the plan read's octal example.
MULTICAST_TOP = str(ipaddress.ip_network("224.0.0.0/4")[-1])
BELOW_MULTICAST = str(ipaddress.ip_network("224.0.0.0/4")[0] - 1)


def _why(kind: str, address: object) -> str:
    """The GuardError guard.start gives for `address`, refused as `kind`."""
    a = repr(address)
    return {
        "number": f"{LITERAL} written as text, and {a} is a whole number",
        "bytes": f"{LITERAL} written as text, and {a} is packed bytes",
        "object": f"{LITERAL} written as text, and {a} is a {type(address).__name__}",
        "empty": f"{LITERAL}, and its address is empty",
        "prefix": f"{LITERAL}, and {a} carries a prefix or mask, which names a network; /32 and /128 are refused too",
        "comma": f"{LITERAL}, and {a} is a comma list",
        "spaces": f"{LITERAL}, and {a} is a list separated by spaces",
        "range": f"{LITERAL}, and {a} is a range",
        "zone": f"{LITERAL}, and {a} carries a zone id, which names an interface of the host and means nothing in the guard's own namespace",
        "ipv4 in ipv6": f"{LITERAL}, and {a} is an IPv4 address inside an IPv6 one",
        "dotted": f"{LITERAL}, and {a} is written with a dotted IPv4 tail; write it in hex",
        "carries": f"{LITERAL}, and {a} is an IPv6 address that carries another host's IPv4 address (NAT64, 6to4, Teredo or IPv4-compatible)",
        "relay": f"{LITERAL}, and {a} is a 6to4 relay anycast address (192.88.99.0/24), whose traffic goes through a relay to an IPv6 host the rule does not name",
        "quad": f"{LITERAL}, and {a} is not a dotted quad of four decimal parts from 0 to 255 written without a leading zero",
        "ipv6": f"{LITERAL}, and {a} is not an IPv6 address of at most eight groups of one to four hexadecimal digits with at most one ::",
        "name": f"{LITERAL}, and {a} is a name, which the guard never resolves",
        "character": f"{LITERAL}, and {a} holds a character outside an address literal",
        "unspecified": f"{LITERAL}, and {a} is the unspecified address, which stands for every address",
        "multicast": f"{LITERAL} to one host, and {a} is a multicast address, which reaches many",
        "broadcast": f"{LITERAL} to one host, and {a} is the limited broadcast address, which reaches every host on the link",
    }[kind]


# IPv6 addresses that carry another host's IPv4 address, in canonical text, each refused by name in both layers:
# NAT64 64:ff9b::/96 and 64:ff9b:1::/48, 6to4 2002::/16, Teredo 2001::/32 and IPv4-compatible ::/96. The last holds
# :: and ::1 too; the gate's translated() leaves out ::/127, so the guard does, and :: stays the unspecified address
# while ::1 stays loopback. Each address carried from a real host is a documentation one (192.0.2.7 is c000:207;
# the Teredo row carries 192.0.2.1 and 203.0.113.7, and 64:ff9b:1::c000:207 carries 192.0.2.7 under a /96 inside its
# /48). The rest are at or near the prefixes' edges, and carry an IPv4 address in 0.0.0.0/8 or 240.0.0.0/4, which is
# no one's host.
CARRIES = [
    "64:ff9b::c000:207", "64:ff9b::", "64:ff9b::ffff:ffff", "64:ff9b::1",
    "64:ff9b:1::c000:207", "64:ff9b:1::", "64:ff9b:1:ffff:ffff:ffff:ffff:ffff",
    "2002:c000:207::1", "2002::", "2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
    "2001:0:c000:201::34ff:8ef8", "2001::1", "2001::", "2001:0:ffff:ffff:ffff:ffff:ffff:ffff",
    "::c000:207", "::2", "::1:0", "::ffff:ffff", "::ffff:1",
]
# Just outside each of those prefixes, each still opened: below and above them, and inside each prefix widened by one
# bit (64:ff9b::1:0:0 and 64:ff9b:0:1::1 for the two NAT64 ones, 2003::1, 2001:1::1 and ::1:0:0), with loopback ::1.
CARRIES_NOT = [
    "64:ff9a::1", "64:ff9a:ffff:ffff:ffff:ffff:ffff:ffff", "64:ff9b::1:0:0", "64:ff9b:0:1::1", "64:ff9b:2::1",
    "2003::1", "2001:1::1", "2000:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "::1:0:0", "::1:2:3", "::1",
]
# The IPv4 side of 6to4, the relay anycast block 192.88.99.0/24, refused by name in both layers: its first, one and
# last address. Just outside it, each still opened: the address below the block and the one above it, written from
# the block, since the repository's address tripwire (.gitleaks.toml, public-ipv4) reads either as someone's host.
RELAY = ["192.88.99.0", "192.88.99.1", "192.88.99.255"]
RELAY_NOT = [str(ipaddress.ip_network("192.88.99.0/24")[0] - 1), str(ipaddress.ip_network("192.88.99.0/24")[-1] + 1)]


# Every form the guard refuses by name, with the form it names. The four texts runs/S8.md opened come first. The C
# library's forms (condition 3 of the plan read) are here because iptables itself would take them; upper case, the
# one the gate accepts, is in SPELLINGS, since guard.start hands it on in its canonical lower case.
REFUSED = [
    ("10.0.0.0/24", "prefix"), ("10.0.0.1,10.0.0.2", "comma"), ("0.0.0.0/0", "prefix"), ("localhost", "name"),
    ("203.0.113.7/32", "prefix"), ("2001:db8::7/128", "prefix"), ("10.0.0.0/255.255.255.0", "prefix"), ("::/0", "prefix"),
    ("203.0.113.7,", "comma"), ("2001:db8::7,2001:db8::8", "comma"),
    ("10.0.0.1 10.0.0.2", "spaces"), ("10.0.0.1\t10.0.0.2", "spaces"), ("2001:db8::7 2001:db8::8", "spaces"),
    ("10.0.0.1-10.0.0.9", "range"), ("10.0.0.1-9", "range"), ("2001:db8::1-2001:db8::9", "range"),
    ("0.0.0.0", "unspecified"), ("::", "unspecified"), ("0:0:0:0:0:0:0:0", "unspecified"),
    ("example.com", "name"), ("localhost.", "name"), ("knight-lab", "name"), ("cafe", "name"),
    ("", "empty"),
    (" 203.0.113.7", "character"), ("203.0.113.7 ", "character"), ("203.0.113.7\t", "character"), ("203.0.113.7\n", "character"),
    ("'203.0.113.7'", "character"), ('"203.0.113.7"', "character"), ("203.0.113.7;", "character"), ("$(id)", "character"),
    ("1.2.3.*", "character"), ("-203.0.113.7", "character"), ("203.0.113.7-", "character"), ("--help", "character"),
    ("fe80::1%eth0", "zone"), ("fe80::1%1", "zone"), ("fe80::1%", "zone"),
    ("fe80::1%br-1a2b3c4d5e6f", "zone"), ("fe80::1%a,b", "zone"), ("fe80::1%a b", "zone"), ("fe80::1%a/b", "zone"),
    ("::ffff:203.0.113.7", "ipv4 in ipv6"), ("::ffff:cb00:7107", "ipv4 in ipv6"), ("::FFFF:CB00:7107", "ipv4 in ipv6"),
    ("2001:db8::192.0.2.7", "dotted"), ("::0.0.0.1", "dotted"), ("64:ff9b::192.0.2.7", "carries"), ("::192.0.2.7", "carries"),
    ("2002:c000:207::192.0.2.7", "carries"), ("2001:0:c000:201::192.0.2.7", "carries"), ("::0.0.0.0", "unspecified"),
    ("ff02::192.0.2.7", "multicast"),
    *[(a, "carries") for a in CARRIES], ("64:FF9B::C000:207", "carries"), ("2001:0000:c000:201::34ff:8ef8", "carries"),
    *[(a, "relay") for a in RELAY],
    ("224.0.0.0", "multicast"), ("224.0.0.1", "multicast"), ("224.0.0.251", "multicast"), (MULTICAST_TOP, "multicast"),
    ("ff00::", "multicast"), ("ff02::1", "multicast"), ("FF02::1", "multicast"), ("ff05::1:3", "multicast"), ("ffff::1", "multicast"),
    ("255.255.255.255", "broadcast"),
    ("0177.0.0.1", "quad"), ("0300.0.2.7", "quad"), ("192.0.2", "quad"), ("0x7f.0.0.1", "quad"), ("2130706433", "quad"),
    ("192.0.2.256", "quad"), ("192.0.2.7.5", "quad"), ("192.0.2.7.", "quad"), ("192..0.2", "quad"), ("192.0.2.\u0664", "character"),
    (":::1", "ipv6"), ("1:2:3:4:5:6:7:8:9", "ipv6"), ("2001:db8::12345", "ipv6"), ("1::2::3", "ipv6"), (":1:2:3:4:5:6:7", "ipv6"),
    ("::ffff:192.0.2.256", "ipv6"), ("1_2", "character"),
    (2130706433, "number"), (True, "number"), (b"\x7f\x00\x00\x01", "bytes"), (bytearray(b"\x7f\x00\x00\x01"), "bytes"),
    (ipaddress.ip_address("203.0.113.7"), "object"), (None, "object"),
]


@pytest.mark.parametrize("resolve", [False, True], ids=["address", "resolve"])
@pytest.mark.parametrize(("address", "kind"), REFUSED, ids=[f"{k}-{a!r}" for a, k in REFUSED])
def test_guard_start_refuses_every_address_but_one_literal_by_name_before_any_docker_command(fake, monkeypatch, address, kind, resolve):
    # runs/S8.md: guard.start passed 10.0.0.0/24, a list, 0.0.0.0/0 and a name on to guard.sh, which opened each.
    # Each form is now a GuardError that names it, before the image, the network or any docker command.
    f = fake()
    monkeypatch.setattr(guard, "ensure_image", lambda **_: pytest.fail("the guard image was asked for a refused address"))
    with pytest.raises(guard.GuardError) as exc:
        guard.start(address, guard.EGRESS_NETWORK if not resolve else "knight-lab", "g", "r1", "lab-001", "scout", resolve=resolve, daemon=daemons.lanes())
    assert str(exc.value) == _why(kind, address)
    assert f.calls == []


def test_a_dotted_spelling_is_told_to_write_it_in_hex_only_when_its_hex_form_would_open():
    # Every IPv6 address of the tables, written with its last 32 bits as a dotted IPv4 tail, gets the reason its hex
    # form gets, and only one whose hex form opens is told to write it in hex: before, 64:ff9b::192.0.2.7 was sent to
    # a hex form refused as carried.
    hexes = sorted({str(ipaddress.ip_address(s)) for s in SPELLINGS if ":" in s and "%" not in s and guard._parses(s)})
    told = []
    for hexed in hexes:
        value = ipaddress.IPv6Address(hexed)
        dotted = ":".join(value.exploded.split(":")[:6]) + f":{ipaddress.IPv4Address(int(value) & 0xFFFFFFFF)}"
        with pytest.raises(guard.GuardError) as exc:
            guard.one_literal(dotted)
        try:
            opened = guard.one_literal(hexed)
        except guard.GuardError as hex_exc:
            assert str(exc.value).replace(repr(dotted), repr(hexed)) == str(hex_exc), dotted
        else:
            assert opened == hexed and str(exc.value) == _why("dotted", dotted), dotted
            told.append(hexed)
    assert {"::1", "2001:db8::7", *CARRIES_NOT} <= set(told) and not set(CARRIES) & set(told)


# Spellings of addresses, of every kind. The table of spellings the gate accepts is this list filtered by
# gate.is_ip_literal when each test runs (_gate_accepts), never a list of its own, so a change in the gate changes it.
SPELLINGS = [
    "203.0.113.7", "192.0.2.1", "198.51.100.255", "10.0.0.1", "172.18.0.2", "192.0.2.4", "0.0.0.1", "127.0.0.1",
    "127.0.0.11", BELOW_MULTICAST, "240.0.0.1", "255.255.255.254", *RELAY, *RELAY_NOT,
    "0.0.0.0", "224.0.0.0", "224.0.0.1", MULTICAST_TOP, "255.255.255.255",
    "2001:db8::7", "::1", "::2", "1::", "fe80::1", "fd7c:25d:384a:1::10", "1:2:3:4:5:6:7:8", "1:0:2:3:4:5:6:7",
    "2001:db8::1:0:0:1", "2001:db8:0:1:1:1:1:1", "feff::1", "fe00::", *CARRIES_NOT, *CARRIES, "64:FF9B::C000:207",
    "2001:0000:c000:201::34ff:8ef8", "1::2:0:0:0:3", "::ffff:1:2:3", "1:0000:2:3:4:5:6:7",
    "2001:DB8::7", "FE80::1", "2001:0db8:0000:0000:0000:0000:0000:0007", "2001:db8:0:0:0:0:0:7", "0:0:0:0:0:0:0:1",
    "0::1", "1:2:3:4:5:6:7::", "2001:db8:0:0:1:0:0:1", "2001:db8::00ff", "2001:db8:0:0:1::1",
    "::", "::0", "0:0:0:0:0:0:0:0", "fe80::1%eth0", "fe80::1%1", "::ffff:203.0.113.7", "::ffff:cb00:7107",
    "::FFFF:CB00:7107", "2001:db8::192.0.2.7", "64:ff9b::192.0.2.7", "::192.0.2.7", "2002:c000:207::192.0.2.7",
    "2001:0:c000:201::192.0.2.7", "::0.0.0.0", "::0.0.0.1", "ff02::192.0.2.7", "ff00::", "ff02::1", "FF02::1",
    "ff05::1:3", "ff0e::1",
    "10.0.0.0/24", "10.0.0.1,10.0.0.2", "0.0.0.0/0", "localhost", "203.0.113.7/32", "2001:db8::7/128", "0177.0.0.1",
    "192.0.2", "0x7f.0.0.1", "2130706433", "192.0.2.256", "192.0.2.7.5", "192.0.2.7.", "192.0.2.\u0664", ":::1",
    "1:2:3:4:5:6:7:8:9", "2001:db8::12345", "1::2::3", " 203.0.113.7", "203.0.113.7 ", "",
]
# The spellings the gate accepts that the guard refuses all the same, each with the form it names (a zone id;
# an IPv4 address inside an IPv6 one), an IPv6 address written with a
# dotted IPv4 tail ("dotted", given only when its hex form opens), the unspecified addresses, multicast, the limited
# broadcast address, an IPv6 address that carries another host's IPv4 address and a 6to4 relay anycast address.
NAMED_EXCEPTIONS = {
    "0.0.0.0": "unspecified", "::": "unspecified", "::0": "unspecified", "0:0:0:0:0:0:0:0": "unspecified",
    "fe80::1%eth0": "zone", "fe80::1%1": "zone",
    "::ffff:203.0.113.7": "ipv4 in ipv6", "::ffff:cb00:7107": "ipv4 in ipv6", "::FFFF:CB00:7107": "ipv4 in ipv6",
    "2001:db8::192.0.2.7": "dotted", "::0.0.0.1": "dotted", "64:ff9b::192.0.2.7": "carries", "::192.0.2.7": "carries",
    "2002:c000:207::192.0.2.7": "carries", "2001:0:c000:201::192.0.2.7": "carries", "::0.0.0.0": "unspecified",
    "ff02::192.0.2.7": "multicast",
    "224.0.0.0": "multicast", "224.0.0.1": "multicast", MULTICAST_TOP: "multicast", "ff00::": "multicast",
    "ff02::1": "multicast", "FF02::1": "multicast", "ff05::1:3": "multicast", "ff0e::1": "multicast",
    "255.255.255.255": "broadcast",
    **{a: "carries" for a in CARRIES}, "64:FF9B::C000:207": "carries", "2001:0000:c000:201::34ff:8ef8": "carries",
    **{a: "relay" for a in RELAY},
}


def _gate_accepts() -> list[str]:
    """SPELLINGS as the gate judges them now: each one gate.is_ip_literal accepts, in order."""
    return [s for s in SPELLINGS if gate.is_ip_literal(s)]


def test_the_accepted_table_is_the_spellings_list_filtered_by_the_gate_when_the_test_runs(monkeypatch):
    # The pin: the table is asked of the gate's own function at test time, so the two can never drift apart.
    accepted = _gate_accepts()
    assert accepted == [s for s in SPELLINGS if gate.is_ip_literal(s)]
    assert 0 < len(accepted) < len(SPELLINGS)
    assert set(NAMED_EXCEPTIONS) <= set(accepted), "a named exception the gate no longer accepts"
    asked = []
    monkeypatch.setattr(gate, "is_ip_literal", lambda s: asked.append(s) or s == "2001:db8::7")
    assert _gate_accepts() == ["2001:db8::7"]
    assert asked == SPELLINGS


def test_every_spelling_the_gate_accepts_starts_the_guard_with_its_canonical_text(fake):
    # Every spelling gate.is_ip_literal accepts, apart from the named exceptions, starts the guard, and the guard is
    # handed ipaddress's one spelling as its last argument: upper case and written-out zeros come down canonical.
    started = {}
    for spelling in _gate_accepts():
        f = fake()
        if spelling in NAMED_EXCEPTIONS:
            with pytest.raises(guard.GuardError) as exc:
                guard.start(spelling, "knight-lab", "g", "r1", "lab-001", "scout", daemon=daemons.lanes())
            assert str(exc.value) == _why(NAMED_EXCEPTIONS[spelling], spelling)
            assert f.calls == []
            continue
        assert guard.start(spelling, "knight-lab", "g", "r1", "lab-001", "scout", daemon=daemons.lanes()) == "g"
        started[spelling] = next(c for c in f.calls if dockerargv.sub(c) == "run")[-1]
    assert started == {s: str(ipaddress.ip_address(s)) for s in _gate_accepts() if s not in NAMED_EXCEPTIONS}
    # Loopback passes, Docker's resolver among it, and upper case comes down in lower case.
    assert started["127.0.0.11"] == "127.0.0.11" and started["127.0.0.1"] == "127.0.0.1"
    assert started["2001:DB8::7"] == "2001:db8::7" and started["2001:0db8:0000:0000:0000:0000:0000:0007"] == "2001:db8::7"
    # Just outside each prefix that carries another host's IPv4 address the guard still starts, ::1 among them.
    assert {s: started[s] for s in CARRIES_NOT} == {s: s for s in CARRIES_NOT}
    # Just outside the 6to4 relay anycast block, below it and above it, the guard still starts.
    assert {s: started[s] for s in RELAY_NOT} == {s: s for s in RELAY_NOT}


def test_every_spelling_the_gate_refuses_the_guard_refuses_too(fake):
    # The other half of the table: the guard is never wider than the gate's own reading of one address.
    for spelling in [s for s in SPELLINGS if s not in _gate_accepts()]:
        f = fake()
        with pytest.raises(guard.GuardError):
            guard.start(spelling, "knight-lab", "g", "r1", "lab-001", "scout", daemon=daemons.lanes())
        assert f.calls == []



# --- guard.sh parses its own address and opens one canonical literal alone (fail-open audit S8 with B2) ----------
# Each test below failed before its change, with two exceptions. The one that every canonical form still comes up
# holds the accepted side of the same parse. And twelve cases of the refusal table passed before it: the four dotted
# spellings ::ffff:203.0.113.7, 2001:db8::192.0.2.7, 64:ff9b::192.0.2.7 and ::192.0.2.7, each alone, with a port and
# with an owner, which the *:*.* arm held over from 3.7a PR2 already refused with the same line. Later rows that
# passed at their parent are held as mutant or regression rows: 64:FF9B::C000:207 and 2001:0000:c000:201::34ff:8ef8
# in SH_REFUSED (six cases), which the parse already refused as text; 1::2:0:0:0:3, 2001:db8::1:0:0:0:0 and
# 1:0000:2:3:4:5:6:7 (nine cases), which hold the :: rule and a lone zero group against mutants; and the spellings
# just outside each prefix and block, which hold what still comes up. Of the port tests, the leading-zero test
# failed first, and of the 24 cases of the one that opens a port exactly when guard.start could write it only 010,
# 0080, 01, 065535 and the 25-digit run did; the other 19 passed, held against mutants. Its exact refusal lines
# (PORT_REFUSAL) came later, to kill message mutants, and passed at their parent.

SH_LITERAL = (
    "a guard opens one address literal, a dotted quad of four decimal parts from 0 to 255 with no leading zero or "
    "lowercase IPv6 as Python prints it, and its address is neither"
)


def _sh_why(kind: str, address: str) -> str:
    """The line guard.sh gives on stderr for `address`, refused as `kind`."""
    return {
        "literal": SH_LITERAL,
        "zone": "a guard opens no zone id: a zone names an interface of the host, which means nothing in the guard's own namespace",
        "dotted": f"a guard opens an IPv6 address only in hexadecimal groups, not the IPv4 spelling inside {address}",
        "mapped": f"a guard opens no IPv4 address carried inside an IPv6 one, as {address} is",
        "carries": f"a guard opens no IPv6 address that carries another host's IPv4 address (NAT64, 6to4, Teredo or IPv4-compatible), as {address} does",
        "relay": f"a guard opens no 6to4 relay anycast address (192.88.99.0/24), as {address} is: its traffic goes through a relay to an IPv6 host the rule does not name",
        "unspecified": f"a guard opens one address, and {address} is the unspecified address, which stands for every address",
        "multicast": f"a guard opens one host, and {address} is a multicast address, which reaches many",
        "broadcast": f"a guard opens one host, and {address} is the limited broadcast address, which reaches every host on the link",
    }[kind]


# Every form guard.sh refuses, with the line it names. The four texts runs/S8.md opened come first. guard.start hands
# down only canonical text, so every other spelling, upper case and written-out zeros among them, is refused here
# too; so are the C library's forms (condition 3 of the plan read), since iptables itself would take them.
SH_REFUSED = [
    ("10.0.0.0/24", "literal"), ("10.0.0.1,10.0.0.2", "literal"), ("0.0.0.0/0", "literal"), ("localhost", "literal"),
    ("203.0.113.7/32", "literal"), ("2001:db8::7/128", "literal"), ("10.0.0.0/255.255.255.0", "literal"), ("::/0", "literal"),
    ("203.0.113.7,", "literal"), ("10.0.0.1 10.0.0.2", "literal"), ("10.0.0.1\t10.0.0.2", "literal"),
    ("10.0.0.1-10.0.0.9", "literal"), ("10.0.0.1-9", "literal"), ("2001:db8::1-2001:db8::9", "literal"),
    ("example.com", "literal"), ("knight-lab", "literal"), ("cafe", "literal"), ("abc", "literal"),
    (" 203.0.113.7", "literal"), ("203.0.113.7 ", "literal"), ("203.0.113.7\n", "literal"), ("'203.0.113.7'", "literal"),
    ('"203.0.113.7"', "literal"), ("203.0.113.7;", "literal"), ("$(id)", "literal"), ("`id`", "literal"),
    ("1.2.3.*", "literal"), ("*", "literal"), ("[0-9]", "literal"), ("203.0.113.7-", "literal"),
    ("fe80::1%eth0", "zone"), ("fe80::1%1", "zone"), ("%", "zone"),
    ("::ffff:203.0.113.7", "dotted"), ("2001:db8::192.0.2.7", "dotted"), ("64:ff9b::192.0.2.7", "dotted"), ("::192.0.2.7", "dotted"),
    ("::ffff:cb00:7107", "mapped"), ("::ffff:0:0", "mapped"),
    *[(a, "carries") for a in CARRIES], ("64:FF9B::C000:207", "literal"), ("2001:0000:c000:201::34ff:8ef8", "literal"),
    *[(a, "relay") for a in RELAY],
    ("0.0.0.0", "unspecified"), ("::", "unspecified"), ("0:0:0:0:0:0:0:0", "literal"), ("::0", "literal"),
    ("224.0.0.0", "multicast"), ("224.0.0.1", "multicast"), ("224.0.0.251", "multicast"), (MULTICAST_TOP, "multicast"),
    ("ff00::", "multicast"), ("ff02::1", "multicast"), ("ff05::1:3", "multicast"), ("ffff::1", "multicast"),
    ("FF02::1", "literal"),
    ("255.255.255.255", "broadcast"),
    ("0177.0.0.1", "literal"), ("0300.0.2.7", "literal"), ("192.0.2", "literal"), ("0x7f.0.0.1", "literal"),
    ("2130706433", "literal"), ("192.0.2.256", "literal"), ("192.0.2.7.5", "literal"), ("192.0.2.7.", "literal"),
    ("192..0.2", "literal"), (".192.0.2.7", "literal"), ("192.0.2.٤", "literal"), ("192.0.2.07", "literal"),
    ("192.0.2.99999999999999999999", "literal"), ("192.0.2.1000", "literal"),
    (":::1", "literal"), ("1:2:3:4:5:6:7:8:9", "literal"), ("2001:db8::12345", "literal"), ("1::2::3", "literal"),
    (":1:2:3:4:5:6:7", "literal"), ("1:2:3:4:5:6:7:", "literal"), (":", "literal"), ("1:2:3:4:5:6:7", "literal"),
    ("2001:DB8::7", "literal"), ("2001:0db8::7", "literal"), ("2001:db8:0:0:0:0:0:7", "literal"), ("0::1", "literal"),
    ("1:2:3:4:5:6:7::", "literal"), ("::2:3:4:5:6:7:8", "literal"), ("2001:db8:0:0:1::1", "literal"),
    ("2001:db8::1:0:0:0:1", "literal"), ("2001:db8::00ff", "literal"), ("fe80::0001", "literal"),
    ("1::2:0:0:0:3", "literal"), ("2001:db8::1:0:0:0:0", "literal"), ("1:0000:2:3:4:5:6:7", "literal"),
    ("-203.0.113.7", "literal"), ("--help", "literal"), ("-j", "literal"), ("-d", "literal"), ("-F", "literal"), ("-", "literal"),
]


@pytest.mark.parametrize("extra", [(), ("443",), ("443", "--owner", "1000")], ids=["alone", "port", "owner"])
@pytest.mark.parametrize(("address", "kind"), SH_REFUSED, ids=[f"{k}-{a!r}" for a, k in SH_REFUSED])
def test_guard_sh_refuses_every_address_but_one_canonical_literal_by_name_before_any_rule(tmp_path, address, kind, extra):
    # runs/S8.md: the real guard came up ready for a /24, a comma list, 0.0.0.0/0 and a name, and iptables opened each
    # as it read them. The script now judges its address itself, exits 2 with the line that names the form, and sets
    # no rule and no ready file, so its tool never starts.
    proc, rules = _guard_sh(tmp_path, address, *extra)
    assert proc.returncode == 2, proc.stdout + proc.stderr
    assert proc.stderr == f"{_sh_why(kind, address)}\n"
    assert proc.stdout == "" and rules == []
    assert not _ready_file(tmp_path).exists()


# SIIT's IPv4-translated form ::ffff:0:0:0/96, which the comments said was refused
# and the code let through. Each carries a documentation or no one's IPv4 address in its last two groups. Just outside
# it, each still opened: the mapped block's neighbour ::ffff:1:0:0 and its widened twin ::fffe:0:1:2.
TRANSLATED_V4 = ["::ffff:0:102:304", "::ffff:0:c000:207", "::ffff:0:0:0", "::ffff:0:ffff:ffff"]
TRANSLATED_V4_NOT = ["::ffff:1:0:0", "::fffe:0:1:2", "::ffff:0:1:2:3"]


@pytest.mark.parametrize("address", TRANSLATED_V4)
def test_both_layers_refuse_the_ipv4_translated_form(tmp_path, address):
    with pytest.raises(guard.GuardError) as exc:
        guard.one_literal(address)
    assert str(exc.value) == f"{LITERAL}, and {address!r} is an IPv6 address that carries another host's IPv4 address (SIIT's IPv4-translated form, ::ffff:0:0:0/96)"
    proc, rules = _guard_sh(tmp_path, address)
    assert proc.returncode == 2, proc.stdout + proc.stderr
    assert proc.stderr == f"a guard opens no IPv6 address that carries another host's IPv4 address (SIIT's IPv4-translated form, ::ffff:0:0:0/96), as {address} does\n"
    assert proc.stdout == "" and rules == [] and not _ready_file(tmp_path).exists()


@pytest.mark.parametrize("address", TRANSLATED_V4_NOT)
def test_both_layers_open_the_addresses_just_outside_the_ipv4_translated_form(tmp_path, address):
    assert guard.one_literal(address) == address
    proc, rules = _guard_sh(tmp_path, address)
    assert proc.returncode == 0 and proc.stdout == "ready\n", proc.stderr
    assert f"ip6tables -A OUTPUT -d {address} -j ACCEPT" in rules


@pytest.mark.parametrize("address", ["-203.0.113.7", "--help", "-j", "-d", "-F", "-P", "-", "--until"])
def test_guard_sh_never_hands_iptables_an_address_that_starts_with_a_dash(tmp_path, address):
    # Condition 1 of the plan read: a value starting with - would be read by iptables as an option, not an address.
    # A dash is no address character, so the parse refuses it before iptables runs at all.
    proc, rules = _guard_sh(tmp_path, address, "443")
    assert proc.returncode == 2 and proc.stderr == f"{SH_LITERAL}\n"
    assert rules == [] and not _ready_file(tmp_path).exists()


def _canonical_accepted() -> list[str]:
    """The canonical text guard.start hands down for every spelling the gate accepts and the guard does not name."""
    return sorted({str(ipaddress.ip_address(s)) for s in _gate_accepts() if s not in NAMED_EXCEPTIONS})


def test_guard_sh_opens_every_canonical_literal_guard_start_hands_down(tmp_path):
    # The other side of the parse: each canonical text from the gate's own table, loopback and Docker's resolver
    # among them, comes up ready with that address alone as its -d.
    canon = _canonical_accepted()
    assert {"127.0.0.11", "127.0.0.1", "2001:db8::7", "fd7c:25d:384a:1::10", "1:2:3:4:5:6:7:0"} <= set(canon)
    # Just outside each prefix that carries another host's IPv4 address, ::1 among them, still comes up.
    assert set(CARRIES_NOT) <= set(canon) and not set(CARRIES) & set(canon)
    # So does the address just outside the 6to4 relay anycast block on each side.
    assert set(RELAY_NOT) <= set(canon) and not set(RELAY) & set(canon)
    for i, address in enumerate(canon):
        case = tmp_path / f"case{i}"
        case.mkdir()
        proc, rules = _guard_sh(case, address)
        assert proc.returncode == 0 and proc.stdout == "ready\n", (address, proc.stderr)
        t = "ip6tables" if ":" in address else "iptables"
        assert f"{t} -A OUTPUT -d {address} -j ACCEPT" in rules, address
        # No other address is named, beside the drop of Docker's resolver every tool guard writes.
        assert {r.split(" -d ")[1].split()[0] for r in rules if " -d " in r} | {"127.0.0.11"} == {address, "127.0.0.11"}
    # The resolve guard's pin passes the same parse.
    (tmp_path / "resolve").mkdir()
    proc, _ = _guard_sh(tmp_path / "resolve", "resolve", "127.0.0.11")
    assert proc.returncode == 0 and proc.stdout == "ready\n", proc.stderr


def test_guard_sh_opens_exactly_the_text_guard_start_would_hand_it(tmp_path):
    # The two layers agree: over every spelling in both tables, guard.sh comes up only for the text that
    # guard.one_literal returns unchanged, and refuses every spelling it would have rewritten or refused.
    spellings = sorted(set(SPELLINGS) | {a for a, _ in SH_REFUSED} | set(_canonical_accepted()))
    for i, spelling in enumerate(spellings):
        try:
            handed = guard.one_literal(spelling)
        except guard.GuardError:
            handed = None
        case = tmp_path / f"case{i}"
        case.mkdir()
        proc, rules = _guard_sh(case, spelling, "443")
        if handed == spelling:
            assert proc.returncode == 0 and proc.stdout == "ready\n", (spelling, proc.stderr)
        else:
            assert (proc.returncode, rules) == (2, []), (spelling, handed, proc.stderr)


# The port, as guard.sh reads it: plain decimal digits as guard.start writes them (str of an int from 1 to 65535).
# iptables reads a leading zero as octal, so "010" would open port 8; the guard refuses it by name before any rule.
PORT_SPELLINGS = ("1", "8", "80", "443", "8080", "65535", "010", "0080", "00", "0", "01", "065535", "65536", "99999",
                  "100000", "4294967297", "9" * 25, "+80", "-80", " 80", "80 ", "8_0", "0x50", "٨٠", "")


# The line guard.sh gives for each port spelling it refuses, one line per arm of its port case.
PORT_NUMBER = "port must be a number"
PORT_RANGE = "port out of range"
PORT_ZERO = "a port is written without a leading zero, since iptables reads a leading zero as octal"
PORT_REFUSAL = {
    **dict.fromkeys(("+80", "-80", " 80", "80 ", "8_0", "0x50", "٨٠"), PORT_NUMBER),
    **dict.fromkeys(("0", "65536", "99999", "100000", "4294967297", "9" * 25), PORT_RANGE),
    **dict.fromkeys(("00", "010", "0080", "01", "065535"), PORT_ZERO),
}


def _start_writes(port: str) -> bool:
    """Whether guard.start could hand guard.sh this exact port text: str() of an int it accepts."""
    return port.isascii() and port.isdigit() and str(int(port)) == port and 1 <= int(port) <= 65535


@pytest.mark.parametrize("port", ["010", "0080", "01", "065535"])
def test_guard_sh_refuses_a_port_with_a_leading_zero_by_name_before_any_rule(tmp_path, port):
    result, rules = _guard_sh(tmp_path, "203.0.113.7", port)
    assert result.returncode == 2, (result.stdout, result.stderr)
    assert "a port is written without a leading zero, since iptables reads a leading zero as octal" in result.stderr
    assert rules == [] and not _ready_file(tmp_path).exists()


@pytest.mark.parametrize("port", [p for p in PORT_SPELLINGS if p])
def test_guard_sh_opens_a_port_exactly_when_guard_start_could_write_it(tmp_path, port):
    result, rules = _guard_sh(tmp_path, "203.0.113.7", port)
    if _start_writes(port):
        assert result.returncode == 0 and result.stdout == "ready\n", (result.stdout, result.stderr)
        assert any(f"--dport {port} " in r for r in rules), rules
    else:
        assert result.returncode == 2, (port, result.stdout, result.stderr)
        assert result.stderr == f"{PORT_REFUSAL[port]}\n", port
        assert rules == [] and not _ready_file(tmp_path).exists()
# --- Every address guard counts the connections it lets out, with a connmark-once pair ----------------------
# A connection's first packet that passes the pair's first rule bumps its packet counter, and the second rule marks the
# connection, so its later packets, a SYN sent again included, pass uncounted. The pair sits right before the accept
# it counts, with that accept's own match, so only a packet the accept lets out is counted. Each test below failed at
# the branch's base, where no guard counted, except the resolve guard's pins, which pass there and say so where they
# stand.

COUNT = "-m connmark --mark 0x0/0x1"
MARK = f"{COUNT} -j CONNMARK --set-xmark 0x1/0x1"
# A TCP connection opened again on the 5-tuple of one whose conntrack entry is still alive, as after a
# reset from the target, is no new entry: its SYN passes as `ESTABLISHED` with the mark already set. The reopen rule
# beside the pair counts that SYN. A first SYN sent again is still `NEW`, so it passes this rule uncounted.
REOPEN = "--syn -m conntrack --ctstate ESTABLISHED"
COUNTED = {
    "ipv4": ("192.0.2.7",), "ipv4-port": ("192.0.2.7", "443"), "ipv4-owner": ("192.0.2.7", "443", "--owner", OWNER),
    "ipv6": (V6,), "ipv6-port": (V6, "443"), "ipv6-owner": (V6, "443", "--owner", OWNER),
}


def _counting(rules: list[str]) -> list[str]:
    """The lines of `rules` that count: the counting pair, the reopen rule beside it, and their checks."""
    return [r for r in rules if "connmark" in r or "CONNMARK" in r or r.endswith(f" {REOPEN}")]


def _reopen(t: str, command: str, match: str) -> str:
    """The reopen rule for the accept whose match is `match`, set (-A) or checked (-C); TCP alone, so a match with no
    protocol gains one."""
    tcp = "" if " -p tcp " in f" {match} " else " -p tcp"
    return f"{t} {command} OUTPUT {match}{tcp} {REOPEN}"


@pytest.mark.parametrize("mode", list(COUNTED))
def test_each_accept_that_lets_a_connection_out_follows_its_counting_pair_with_the_same_match(tmp_path, mode):
    args = COUNTED[mode]
    address, t = args[0], _family(args[0])
    rules = _rules(tmp_path, *args)
    out = [i for i, r in enumerate(rules) if r.startswith(f"{t} -A OUTPUT -d {address} ") and r.endswith(" -j ACCEPT")]
    assert len(out) == 1, rules
    accept = rules[out[0]]
    match = accept.removeprefix(f"{t} -A OUTPUT ").removesuffix(" -j ACCEPT")
    pair = [f"{t} -A OUTPUT {match} {COUNT}", f"{t} -A OUTPUT {match} {MARK}", _reopen(t, "-A", match)]
    assert rules[out[0] - 3:out[0]] == pair
    # Checked in place before the ready file, after every rule is set; nothing else names the mark or counts.
    assert rules[-3:] == [r.replace(" -A ", " -C ", 1) for r in pair]
    assert _counting(rules) == [*pair, *rules[-3:]]
    # Never a packet counter: no new state and no byte or packet count of a connection, and the SYN flag only on the
    # reopen rule, where conntrack has already seen a reply, so a first SYN sent again never reaches it.
    for r in rules:
        words = r.split()
        assert "connbytes" not in words, r
        assert not any("NEW" in w.split(",") for w in words), r
        assert "--syn" not in words or r in (pair[2], rules[-1]), r


@pytest.mark.parametrize("mode", list(BEFORE))
def test_a_guards_rules_are_the_bases_plus_only_the_counting_rules(tmp_path, mode):
    # K8c, the rule list: with the counting rules taken out, every guard, brokered (--owner) or not, sets byte for byte
    # the rules it set before them, in the same order, so the counting rules change no verdict of the guard's own.
    # The resolve case is a pin: it passes at the base, where no guard set a counting rule, and holds that it never will.
    args = BEFORE_ARGS[mode]
    rules = _rules(tmp_path, *args)
    assert [r for r in rules if r not in _counting(rules)] == BEFORE[mode].splitlines()
    assert len(_counting(rules)) == (0 if mode == "resolve" else 6)
    if not mode.endswith("-port"):
        return
    address, port = args
    accept = f"-A OUTPUT -d {address} -p tcp --dport {port} -j ACCEPT"
    base = [r.replace(accept, accept.replace(" -j ACCEPT", f" {OWNER_MATCH} -j ACCEPT")) for r in BEFORE[mode].splitlines()]
    owned = _rules(tmp_path, address, port, "--owner", OWNER)
    counting = _counting(owned)
    assert [r for r in owned if r not in counting] == base
    t, match = _family(address), f"-d {address} -p tcp --dport {port} {OWNER_MATCH}"
    assert counting == [r for c in ("-A", "-C") for r in (f"{t} {c} OUTPUT {match} {COUNT}", f"{t} {c} OUTPUT {match} {MARK}", _reopen(t, c, match))]


# A pin of the resolve guard, not a failing-first test: it passes at the base, where no guard set a counting rule.
def test_a_resolve_guard_sets_no_counting_rule(tmp_path):
    # It opens no address, so nothing it lets out is counted, and it checks nothing.
    assert _counting(_rules(tmp_path, "resolve", "127.0.0.11")) == []


# --- A call that names OAST opens its target and Knight's callback listener, and nothing else ------
# The listener is a second guard address, opened as narrowly as the target: one TCP port, outbound from the tool, its
# answers in the established state alone, counted on its own connmark bit 0x2, in the target's family. Each test below
# failed before this commit, where guard.sh refused --callback as unknown.
CALLBACK = "198.51.100.9"
V6_CALLBACK = "2001:db8::99"
CBPORT = "8888"
COUNT2 = "-m connmark --mark 0x0/0x2"
MARK2 = f"{COUNT2} -j CONNMARK --set-xmark 0x2/0x2"


@pytest.mark.parametrize(("target", "listener"), [(("192.0.2.7", "443"), CALLBACK), ((V6, "443"), V6_CALLBACK)],
                         ids=["ipv4", "ipv6"])
def test_a_callback_opens_one_second_address_as_narrowly_as_the_target(tmp_path, target, listener):
    rules = _rules(tmp_path, *target, "--callback", listener, "--callback-port", CBPORT)
    t = _family(listener)
    match = f"-d {listener} -p tcp --dport {CBPORT}"
    # One outbound accept to the listener on its port, its counting pair and reopen before it on bit 0x2, and its -C.
    pair = [f"{t} -A OUTPUT {match} {COUNT2}", f"{t} -A OUTPUT {match} {MARK2}", _reopen(t, "-A", match)]
    accept = rules.index(f"{t} -A OUTPUT {match} -j ACCEPT")
    assert rules[accept - 3:accept] == pair
    assert rules[-3:] == [r.replace(" -A ", " -C ", 1) for r in pair]
    # Its answers come back in the established state alone, with the related state for the control-message errors an
    # answer may bring; nothing else inbound names the listener, and it opens no bare accept and no second port.
    assert f"{t} -A INPUT -s {listener} -p tcp --sport {CBPORT} -m conntrack --ctstate ESTABLISHED -j ACCEPT" in rules
    inbound = [r for r in rules if " -A INPUT " in r and listener in r.split()]
    assert all(" --ctstate ESTABLISHED " in r or " --ctstate RELATED " in r for r in inbound), inbound
    assert not any(r.endswith(f"-d {listener} -j ACCEPT") or r.endswith(f"-s {listener} -j ACCEPT") for r in rules)


def test_a_callback_leg_is_counted_apart_from_the_target_leg_on_its_own_bit(tmp_path):
    # The target leg counts on bit 0x1 and the listener leg on bit 0x2, so a counts read tells the two apart.
    rules = _rules(tmp_path, "192.0.2.7", "443", "--callback", CALLBACK, "--callback-port", CBPORT)
    target = [r for r in _counting(rules) if "192.0.2.7" in r]
    listener = [r for r in _counting(rules) if CALLBACK in r]
    assert target and listener
    assert all("0x0/0x1" in r or "0x1/0x1" in r or r.endswith(REOPEN) for r in target)
    assert all("0x2" in r or r.endswith(REOPEN) for r in listener)
    assert not any("0x2" in r for r in target) and not any("0x0/0x1" in r or "0x1/0x1" in r for r in listener)


def test_a_brokered_callback_leg_carries_the_brokers_owner_too(tmp_path):
    # When the call is brokered, the listener leg is at least as narrow as the target: it carries the owner match too.
    rules = _rules(tmp_path, "192.0.2.7", "443", "--owner", OWNER, "--callback", CALLBACK, "--callback-port", CBPORT)
    assert f"iptables -A OUTPUT -d {CALLBACK} -p tcp --dport {CBPORT} {OWNER_MATCH} -j ACCEPT" in rules
    assert f"iptables -A OUTPUT -d {CALLBACK} -p tcp --dport {CBPORT} {OWNER_MATCH} {COUNT2}" in rules


def test_an_ipv6_callback_is_route_checked_like_an_ipv6_target(tmp_path):
    rules = _rules(tmp_path, V6, "443", "--callback", V6_CALLBACK, "--callback-port", CBPORT)
    assert [r for r in rules if r.startswith("ip -6 route get ")] == [f"ip -6 route get {V6}", f"ip -6 route get {V6_CALLBACK}"]


@pytest.mark.parametrize(("args", "why"), [
    (("192.0.2.7", "443", "--callback", "2001:db8::99", "--callback-port", "8888"),
     "a guard opens its callback address in the family of its target, and 2001:db8::99 is not 192.0.2.7's family"),
    ((V6, "443", "--callback", "198.51.100.9", "--callback-port", "8888"),
     "a guard opens its callback address in the family of its target, and 198.51.100.9 is not 2001:db8::7's family"),
    (("192.0.2.7", "443", "--callback", "224.0.0.1", "--callback-port", "8888"),
     "a guard opens one host, and 224.0.0.1 is a multicast address, which reaches many"),
    (("192.0.2.7", "443", "--callback", "not-an-address", "--callback-port", "8888"),
     "a guard opens one address literal, a dotted quad of four decimal parts from 0 to 255 with no leading zero or lowercase IPv6 as Python prints it, and its address is neither"),
    (("192.0.2.7", "443", "--callback", "198.51.100.9"), "a callback opens one port on Knight's listener; --callback needs --callback-port"),
    (("192.0.2.7", "443", "--callback", "198.51.100.9", "--callback-port", "70000"), "port out of range"),
    (("192.0.2.7", "443", "--callback", "198.51.100.9", "--callback-port", "08888"), "a port is written without a leading zero, since iptables reads a leading zero as octal"),
    (("resolve", "127.0.0.11", "--callback", "198.51.100.9", "--callback-port", "8888"), "a resolve guard opens Docker's resolver alone and takes no callback"),
], ids=["v4-target-v6-callback", "v6-target-v4-callback", "multicast", "garbage", "no-port", "port-range", "port-zero", "resolve"])
def test_guard_sh_refuses_a_callback_it_cannot_open_before_any_rule(tmp_path, args, why):
    proc, rules = _guard_sh(tmp_path, *args)
    assert proc.returncode == 2 and "ready" not in proc.stdout, (proc.stdout, proc.stderr)
    assert proc.stderr == f"{why}\n"
    assert rules == [] and not _ready_file(tmp_path).exists()


def test_guard_sh_refuses_a_callback_port_with_no_callback_address(tmp_path):
    proc, rules = _guard_sh(tmp_path, "192.0.2.7", "443", "--callback-port", "8888")
    assert proc.returncode == 2 and rules == []
    # Its own argument never read, --callback-port falls to the deadline check, which takes only --until.
    assert proc.stderr == "after the address and port a guard takes only --until and a whole number of seconds since 1970\n"


def _refusing(tmp_path: Path, family: str, refused: str) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    """Run guard.sh for a brokered guard of `family` whose iptables or ip6tables stand-in refuses every command whose
    words, with a space on each side, match the shell pattern `refused`, as a kernel with no connmark match would, and
    logs every command it was given."""
    address = "192.0.2.7" if family == "ipv4" else V6
    _guard_sh(tmp_path, "resolve", "127.0.0.11")
    _ready_file(tmp_path).unlink()
    log = tmp_path / "rules.log"
    log.unlink()
    t = _family(address)
    _script(tmp_path / "bin" / t, (
        f'echo "{t} $*" >> "{log}"\n'
        f'case " $* " in {refused}) echo "{t}: No chain/target/match by that name." >&2; exit 2 ;; esac\n'
    ))
    env = {"PATH": str(tmp_path / "bin"), "KNIGHT_GUARD_READY": str(_ready_file(tmp_path))}
    proc = subprocess.run(["/bin/sh", str(GUARD_SH), address, "443", "--owner", OWNER], env=env, capture_output=True, text=True, timeout=30, check=False)
    return proc, log.read_text().splitlines()


@pytest.mark.parametrize("family", ["ipv4", "ipv6"])
def test_a_guard_whose_kernel_refuses_connmark_never_says_ready(tmp_path, family):
    # K6e: a kernel that refuses the connmark match fails the counting pair's first rule. The guard says why in one
    # fixed line, exits 4 with every policy at DROP, writes no ready file and never opens the address, so no call
    # runs uncounted.
    proc, rules = _refusing(tmp_path, family, '*" -m connmark "*')
    assert proc.returncode == 4 and "ready" not in proc.stdout
    assert proc.stderr.splitlines()[-1] == f"guard_uncounted: {family} refused"
    assert not _ready_file(tmp_path).exists()
    address = "192.0.2.7" if family == "ipv4" else V6
    assert not [r for r in _accepts(rules) if address in r.split()]
    assert rules[-1].endswith(f" {COUNT}") and " -A OUTPUT " in rules[-1]
    assert {"iptables -P OUTPUT DROP", "ip6tables -P OUTPUT DROP", "iptables -P INPUT DROP", "ip6tables -P INPUT DROP"} <= set(rules)


@pytest.mark.parametrize("family", ["ipv4", "ipv6"])
def test_a_counting_rule_missing_at_the_check_means_no_ready_file(tmp_path, family):
    # A rule the kernel took but does not hold when asked with -C fails the guard the same way, with its own reason.
    proc, rules = _refusing(tmp_path, family, '*" -C "*')
    assert proc.returncode == 4 and "ready" not in proc.stdout
    assert proc.stderr.splitlines()[-1] == f"guard_uncounted: {family} missing"
    assert not _ready_file(tmp_path).exists()
    assert " -C OUTPUT " in rules[-1]


# Pins, not failing-first tests; they pass at the round's base. A brokered guard's first rule with the
# owner match, and every address guard's first with the conntrack match, is a counting rule, so a kernel without
# either match stops the guard in its count, with the iptables line that names the match and then the fixed one.
@pytest.mark.parametrize("family", ["ipv4", "ipv6"])
@pytest.mark.parametrize("match", ["owner", "conntrack"])
def test_a_kernel_without_the_owner_or_conntrack_match_stops_the_guard_uncounted(tmp_path, family, match):
    proc, rules = _refusing(tmp_path, family, f'*" -m {match} "*')
    assert proc.returncode == 4 and "ready" not in proc.stdout
    t = "iptables" if family == "ipv4" else "ip6tables"
    assert proc.stderr.splitlines()[-2:] == [f"{t}: No chain/target/match by that name.", f"guard_uncounted: {family} refused"]
    assert not _ready_file(tmp_path).exists()
    assert f" -m {match} " in rules[-1] and " -A OUTPUT " in rules[-1], rules[-1]
    address = "192.0.2.7" if family == "ipv4" else V6
    assert not [r for r in _accepts(rules) if address in r.split()]


# A kernel, or an nf_tables compatibility layer, that takes the connmark match but refuses the `CONNMARK`
# target or the reopen rule's matches, or holds one of the later rules alone missing at the check. Each refuses only
# that one command, so the guard gets past every rule before it.
LATER_REFUSALS = {
    "mark": ('*" -A OUTPUT "*" -j CONNMARK "*', "refused"),
    "reopen": ('*" -A OUTPUT "*" --syn "*', "refused"),
    "mark-check": ('*" -C OUTPUT "*" -j CONNMARK "*', "missing"),
    "reopen-check": ('*" -C OUTPUT "*" --syn "*', "missing"),
}


@pytest.mark.parametrize("family", ["ipv4", "ipv6"])
@pytest.mark.parametrize("case", list(LATER_REFUSALS))
def test_a_later_counting_rule_refused_or_missing_means_no_ready_file(tmp_path, family, case):
    # Every rule of the count is checked, not only the first: the guard says which family would run uncounted, exits
    # 4, writes no ready file, and when a rule is refused as it is set, never opens the address.
    refused, why = LATER_REFUSALS[case]
    proc, rules = _refusing(tmp_path, family, refused)
    assert proc.returncode == 4 and "ready" not in proc.stdout
    assert proc.stderr.splitlines()[-1] == f"guard_uncounted: {family} {why}"
    assert not _ready_file(tmp_path).exists()
    command = "-A" if why == "refused" else "-C"
    word = "-j CONNMARK" if case.startswith("mark") else "--syn"
    assert f" {command} OUTPUT " in rules[-1] and word in rules[-1], rules[-1]
    address = "192.0.2.7" if family == "ipv4" else V6
    if why == "refused":
        assert not [r for r in _accepts(rules) if address in r.split()]
        # The rules before the refused one were taken.
        assert f" -A OUTPUT -d {address} " in rules[-2] and "connmark" in rules[-2]


# What iptables 1.8.13 (nf_tables) in the guard image lists for `-L OUTPUT -n -v -x` with a counting pair set, as read
# from a throwaway guard container, with these counts in place of its zeros and its trailing spaces trimmed.
LISTED_V4 = """\
Chain OUTPUT (policy DROP {dropped} packets, 720 bytes)
    pkts      bytes target     prot opt in     out     source               destination
       0        0 DROP       all  --  *      *       0.0.0.0/0            0.0.0.0/0            u32 "0x0>>0x18&0xf=0x6:0xf"
       0        0 DROP       all  --  *      *       0.0.0.0/0            127.0.0.11
       4      240 ACCEPT     all  --  *      lo      0.0.0.0/0            0.0.0.0/0
{rules}"""
PAIR_V4 = """\
       {count}      180            tcp  --  *      *       0.0.0.0/0            192.0.2.7            tcp dpt:443 owner UID match 65533 connmark match  0x0/0x1
       3      180 CONNMARK   tcp  --  *      *       0.0.0.0/0            192.0.2.7            tcp dpt:443 owner UID match 65533 connmark match  0x0/0x1 CONNMARK or 0x1
       {again}      120            tcp  --  *      *       0.0.0.0/0            192.0.2.7            tcp dpt:443 flags:0x17/0x02 owner UID match 65533 ctstate ESTABLISHED
      21     1460 ACCEPT     tcp  --  *      *       0.0.0.0/0            192.0.2.7            tcp dpt:443 owner UID match 65533
"""


def _pair(count: object, again: object = 0) -> str:
    """PAIR_V4 with `count` on the pair's counting rule and `again` on the reopen rule."""
    return PAIR_V4.format(count=count, again=again)


# The callback leg's counting pair and reopen rule, as the guard image would list them in the same outbound chain: to
# Knight's listener on bit 0x2, no owner, right before the callback accept. Its spacing collapses the same way the
# target pair's does when counts splits a line.
CBPAIR_V4 = """\
       {count}      180            tcp  --  *      *       0.0.0.0/0            198.51.100.9         tcp dpt:8888 connmark match  0x0/0x2
       3      180 CONNMARK   tcp  --  *      *       0.0.0.0/0            198.51.100.9         tcp dpt:8888 connmark match  0x0/0x2 CONNMARK or 0x2
       {again}      120            tcp  --  *      *       0.0.0.0/0            198.51.100.9         tcp dpt:8888 flags:0x17/0x02 ctstate ESTABLISHED
      21     1460 ACCEPT     tcp  --  *      *       0.0.0.0/0            198.51.100.9         tcp dpt:8888
"""


def _cbpair(count: object, again: object = 0) -> str:
    """CBPAIR_V4 with `count` on the callback pair's counting rule and `again` on its reopen rule."""
    return CBPAIR_V4.format(count=count, again=again)


LISTED_V6 = """\
Chain OUTPUT (policy DROP {dropped} packets, 0 bytes)
    pkts      bytes target     prot opt in     out     source               destination
       0        0 DROP       all  --  *      *       ::/0                 ::/0                 rt
       0        0 ACCEPT     all  --  *      lo      ::/0                 ::/0
"""


# These stand-ins take under dash, the host's /bin/sh. This host's busybox runs its own sleep, ip and date applets
# ahead of a stand-in on PATH, so the unit tests below speak for dash. The guard image's shell is busybox ash, and
# the live module (tests/live/test_guard_counts_live.py) is what runs guard.sh under it, on the real iptables.
def _counts(tmp_path: Path, v4: str, v6: str, code: int = 0, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    """Run `guard.sh counts` in `cwd` with iptables and ip6tables stand-ins that print `v4` and `v6` for any
    listing, exit with `code`, and log every command they were given to rules.log."""
    log = tmp_path / "rules.log"
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, text in (("iptables", v4), ("ip6tables", v6)):
        (tmp_path / f"{name}.txt").write_text(text)
        _script(bin_dir / name, f'echo "{name} $*" >> "{log}"\nwhile IFS= read -r line; do printf \'%s\\n\' "$line"; done < "{tmp_path / f"{name}.txt"}"\nexit {code}\n')
    env = {"PATH": str(bin_dir), "KNIGHT_GUARD_READY": str(_ready_file(tmp_path))}
    return subprocess.run(["/bin/sh", str(GUARD_SH), "counts"], env=env, capture_output=True, text=True, timeout=30, check=False,
                          cwd=cwd)


def test_guard_sh_counts_prints_one_line_of_whole_numbers_and_changes_nothing(tmp_path):
    proc = _counts(tmp_path, LISTED_V4.format(dropped=12, rules=_pair(3)), LISTED_V6.format(dropped=5))
    assert (proc.returncode, proc.stdout, proc.stderr) == (0, "counts v4=3 v6=0 dropped4=12 dropped6=5 cb4=0 cb6=0\n", "")
    # It only lists: no rule, policy or counter is set, checked or zeroed, and no ready file is written.
    assert (tmp_path / "rules.log").read_text().splitlines() == ["iptables -L OUTPUT -n -v -x", "ip6tables -L OUTPUT -n -v -x"]
    assert not _ready_file(tmp_path).exists()


def test_guard_sh_counts_reads_an_ipv6_guards_pair(tmp_path):
    pair = _pair(7, 1).replace("0.0.0.0/0  ", "::/0       ").replace("192.0.2.7", "2001:db8::7")
    proc = _counts(tmp_path, LISTED_V4.format(dropped=0, rules=""), LISTED_V6.format(dropped=2) + pair)
    assert (proc.returncode, proc.stdout, proc.stderr) == (0, "counts v4=0 v6=8 dropped4=0 dropped6=2 cb4=0 cb6=0\n", "")


def test_guard_sh_counts_adds_the_connections_opened_again_on_a_live_entry(tmp_path):
    # One connection counted by the pair and two opened again on its 5-tuple after a reset, which the
    # reopen rule counted, are three connections.
    proc = _counts(tmp_path, LISTED_V4.format(dropped=12, rules=_pair(1, 2)), LISTED_V6.format(dropped=5))
    assert (proc.returncode, proc.stdout, proc.stderr) == (0, "counts v4=3 v6=0 dropped4=12 dropped6=5 cb4=0 cb6=0\n", "")


def _no_reopen(text: str) -> str:
    return "".join(line for line in text.splitlines(keepends=True) if " ctstate ESTABLISHED" not in line)


def _reopen_only(text: str) -> str:
    return "".join(line for line in text.splitlines(keepends=True) if " ctstate ESTABLISHED" in line)


# A resolve guard's `OUTPUT` chains, as the guard image lists them, read from a throwaway resolve guard
# with these counts in place of its zeros and its trailing spaces trimmed: a drop to every address and the loopback
# accept, in each family. It sets no counting rule, since it opens no address.
RESOLVE_V4 = """\
Chain OUTPUT (policy DROP {dropped} packets, 180 bytes)
    pkts      bytes target     prot opt in     out     source               destination
       0        0 DROP       all  --  *      *       0.0.0.0/0            0.0.0.0/0            u32 "0x0>>0x18&0xf=0x6:0xf"
       9      540 ACCEPT     all  --  *      lo      0.0.0.0/0            0.0.0.0/0
{rules}"""
RESOLVE_V6 = """\
Chain OUTPUT (policy DROP {dropped} packets, 0 bytes)
    pkts      bytes target     prot opt in     out     source               destination
       0        0 DROP       all  --  *      *       ::/0                 ::/0                 rt
       0        0 ACCEPT     all  --  *      lo      ::/0                 ::/0
{rules}"""
FLUSHED = """\
Chain OUTPUT (policy DROP {dropped} packets, 0 bytes)
    pkts      bytes target     prot opt in     out     source               destination
"""
# An address guard's accept, as it would stand with its counting rules gone.
BARE_ACCEPT = "      21     1460 ACCEPT     tcp  --  *      *       0.0.0.0/0            192.0.2.7            tcp dpt:443\n"


def test_guard_sh_counts_reads_a_resolve_guard_as_no_connection_in_either_family(tmp_path):
    # A resolve guard opens no address, so it lets no connection out, and its counts say so with both policies read.
    proc = _counts(tmp_path, RESOLVE_V4.format(dropped=3, rules=""), RESOLVE_V6.format(dropped=1, rules=""))
    assert (proc.returncode, proc.stdout, proc.stderr) == (0, "counts v4=0 v6=0 dropped4=3 dropped6=1 cb4=0 cb6=0\n", "")


# The IPv6 routing header drop as `ip6tables -L OUTPUT -n -v -x` lists it in the guard image, read from
# a throwaway address guard and a throwaway resolve guard, its trailing spaces trimmed.
V6_RT_ROW = "       0        0 DROP       all  --  *      *       ::/0                 ::/0                 rt"


def test_both_ipv6_listings_spell_the_routing_header_drop_as_the_guard_image_lists_it():
    for text in (LISTED_V6.format(dropped=0), RESOLVE_V6.format(dropped=0, rules="")):
        assert text.splitlines()[2] == V6_RT_ROW


@pytest.mark.parametrize(("v4", "v6"), [
    # An address guard whose pair is gone: its accept to the address, or its drop of Docker's resolver, is still there.
    (RESOLVE_V4.format(dropped=3, rules=BARE_ACCEPT), RESOLVE_V6.format(dropped=1, rules="")),
    (RESOLVE_V4.format(dropped=3, rules=""), RESOLVE_V6.format(dropped=1, rules=BARE_ACCEPT.replace("0.0.0.0/0  ", "::/0       ").replace("192.0.2.7", "2001:db8::7"))),
    (LISTED_V4.format(dropped=3, rules=""), RESOLVE_V6.format(dropped=1, rules="")),
    # A guard whose rules were flushed, as by `guard.sh drop`, or that holds a loopback accept in one family alone.
    (FLUSHED.format(dropped=3), FLUSHED.format(dropped=1)),
    (RESOLVE_V4.format(dropped=3, rules=""), FLUSHED.format(dropped=1)),
    (RESOLVE_V4.format(dropped=3, rules="       0        0 ACCEPT     all  --  *      lo      0.0.0.0/0            0.0.0.0/0\n"),
     RESOLVE_V6.format(dropped=1, rules="")),
], ids=["v4-accept", "v6-accept", "resolver-drop", "flushed", "one-family", "two-loopback-accepts"])
def test_guard_sh_counts_reads_no_zero_for_an_address_guard_with_no_counting_rule(tmp_path, v4, v6):
    # Only the resolve guard's own rule set reads as no connection; any other guard with no pair is unread.
    proc = _counts(tmp_path, v4, v6)
    assert proc.returncode == 1 and proc.stdout == ""
    assert proc.stderr.splitlines()[-1] == "guard_counts_unread: no counting rule"


@pytest.mark.parametrize(("v4", "v6", "code", "why"), [
    (LISTED_V4.format(dropped=12, rules=_pair(3)), LISTED_V6.format(dropped=5), 1, "ipv4 listing failed"),
    (LISTED_V4.format(dropped=12, rules=""), LISTED_V6.format(dropped=5), 0, "no counting rule"),
    (LISTED_V4.format(dropped=12, rules=_pair(3) * 2), LISTED_V6.format(dropped=5), 0, "ipv4 counted twice"),
    (LISTED_V4.format(dropped=12, rules=_pair(3)), LISTED_V6.format(dropped=5) + _pair(1), 0, "counting rules in both families"),
    (LISTED_V4.format(dropped=12, rules=_pair("3K")), LISTED_V6.format(dropped=5), 0, "ipv4 counter unread"),
    (LISTED_V4.format(dropped=12, rules=_pair("-3")), LISTED_V6.format(dropped=5), 0, "ipv4 counter unread"),
    (LISTED_V4.format(dropped="", rules=_pair(3)), LISTED_V6.format(dropped=5), 0, "ipv4 policy unread"),
    (LISTED_V4.format(dropped=12, rules=_pair(3)).replace("policy DROP", "policy ACCEPT"), LISTED_V6.format(dropped=5), 0, "ipv4 policy unread"),
    (LISTED_V4.format(dropped=12, rules=_pair(3)), LISTED_V6.format(dropped="x"), 0, "ipv6 policy unread"),
    (LISTED_V4.format(dropped=12, rules=_pair(3)), "", 0, "ipv6 policy unread"),
    # The reopen rule stands beside each pair, once.
    (LISTED_V4.format(dropped=12, rules=_no_reopen(_pair(3))), LISTED_V6.format(dropped=5), 0, "ipv4 counting rules unpaired"),
    (LISTED_V4.format(dropped=12, rules=_reopen_only(_pair(3))), LISTED_V6.format(dropped=5), 0, "ipv4 counting rules unpaired"),
    (LISTED_V4.format(dropped=12, rules=_pair(3) + _reopen_only(_pair(3))), LISTED_V6.format(dropped=5), 0, "ipv4 reopen counted twice"),
    (LISTED_V4.format(dropped=12, rules=_pair(3, "2K")), LISTED_V6.format(dropped=5), 0, "ipv4 reopen counter unread"),
    (LISTED_V4.format(dropped=12, rules=_pair(3, "-2")), LISTED_V6.format(dropped=5), 0, "ipv4 reopen counter unread"),
    # Two counters of 19 digits could overflow the shell's addition, so a counter that long is not read.
    (LISTED_V4.format(dropped=12, rules=_pair(1, "9" * 19)), LISTED_V6.format(dropped=5), 0, "ipv4 reopen counter unread"),
    (LISTED_V4.format(dropped=12, rules=_pair("9" * 19)), LISTED_V6.format(dropped=5), 0, "ipv4 counter unread"),
    # B2c (the hand-mutant record, G15): the policy line is read once; a second one is not read over the first.
    (LISTED_V4.format(dropped=12, rules=_pair(3)) + "Chain OUTPUT (policy DROP 99 packets, 0 bytes)\n", LISTED_V6.format(dropped=5), 0,
     "ipv4 policy unread"),
    # B2c (G25): only a rule with the SYN flags is the reopen rule; one in ESTABLISHED state without them is not.
    (LISTED_V4.format(dropped=12, rules=_pair(3, 2).replace(" flags:0x17/0x02 ", " ")), LISTED_V6.format(dropped=5), 0,
     "ipv4 counting rules unpaired"),
], ids=["listing-failed", "no-rule", "twice", "both-families", "suffix", "negative", "empty-policy", "accept-policy", "word-policy",
        "empty-listing", "no-reopen", "reopen-alone", "reopen-twice", "reopen-suffix", "reopen-negative", "reopen-huge",
        "huge", "two-policy-lines", "reopen-without-syn"])
def test_guard_sh_counts_never_reads_a_count_it_cannot_read_as_zero(tmp_path, v4, v6, code, why):
    # A listing that fails, a counter or policy count that is not a whole number, or a guard holding no counting rule,
    # or more than one, prints no line on standard output and exits 1 with one fixed line, so no reader takes it as 0.
    proc = _counts(tmp_path, v4, v6, code)
    assert proc.returncode == 1 and proc.stdout == ""
    assert proc.stderr.splitlines()[-1] == f"guard_counts_unread: {why}"


def _folder_of(tmp_path: Path, *names: str) -> Path:
    folder = tmp_path / "cwd"
    folder.mkdir()
    for name in names:
        (folder / name).write_text("")
    return folder


# B2c (the hand-mutant record, G6): `counts` splits each listed line with globbing off, so a * column stays a word
# whatever folder it runs in. With globbing on, a file named lo would turn the * columns of an address guard's accept
# into lo, and that guard, its counting pair gone, would read as a resolve guard that let nothing out.
def test_guard_sh_counts_reads_no_zero_for_a_guard_with_no_counting_rule_in_a_folder_holding_lo(tmp_path):
    v4 = FLUSHED.format(dropped=7) + BARE_ACCEPT
    proc = _counts(tmp_path, v4, RESOLVE_V6.format(dropped=7, rules=""), cwd=_folder_of(tmp_path, "lo"))
    assert (proc.returncode, proc.stdout) == (1, "")
    assert proc.stderr.splitlines()[-1] == "guard_counts_unread: no counting rule"


@pytest.mark.parametrize("names", [("lo",), ("127.0.0.11",), ("lo", "127.0.0.11")], ids=["lo", "resolver", "both"])
def test_guard_sh_counts_reads_the_same_lines_in_a_folder_holding_a_columns_words(tmp_path, names):
    # With globbing on, a file named 127.0.0.11 would turn a resolve guard's drops into drops of Docker's resolver.
    folder = _folder_of(tmp_path, *names)
    resolve_dir, pair_dir = tmp_path / "resolve", tmp_path / "pair"
    resolve_dir.mkdir()
    pair_dir.mkdir()
    resolve = _counts(resolve_dir, RESOLVE_V4.format(dropped=3, rules=""), RESOLVE_V6.format(dropped=1, rules=""), cwd=folder)
    assert (resolve.returncode, resolve.stdout, resolve.stderr) == (0, "counts v4=0 v6=0 dropped4=3 dropped6=1 cb4=0 cb6=0\n", "")
    pair = _counts(pair_dir, LISTED_V4.format(dropped=12, rules=_pair(3)), LISTED_V6.format(dropped=5), cwd=folder)
    assert (pair.returncode, pair.stdout, pair.stderr) == (0, "counts v4=3 v6=0 dropped4=12 dropped6=5 cb4=0 cb6=0\n", "")


def test_guard_sh_counts_reads_exact_counters_and_never_the_rounded_ones(tmp_path):
    # B2c (the hand-mutant record's thin kill G10): without -x, iptables rounds a counter past 99999 to K or M. A
    # stand-in that lists rounded counters unless it is asked for exact ones shows counts asks for exact ones.
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    texts = {"iptables": (LISTED_V4.format(dropped=123456, rules=_pair(234567)), LISTED_V4.format(dropped="123K", rules=_pair("234K"))),
             "ip6tables": (LISTED_V6.format(dropped=5), LISTED_V6.format(dropped=5))}
    for name, (exact, rounded) in texts.items():
        (tmp_path / f"{name}-exact.txt").write_text(exact)
        (tmp_path / f"{name}-rounded.txt").write_text(rounded)
        _script(bin_dir / name, f'case " $* " in *" -x "*) f="{tmp_path}/{name}-exact.txt" ;; *) f="{tmp_path}/{name}-rounded.txt" ;; esac\n'
                                'while IFS= read -r line; do printf \'%s\\n\' "$line"; done < "$f"\n')
    env = {"PATH": str(bin_dir), "KNIGHT_GUARD_READY": str(_ready_file(tmp_path))}
    proc = subprocess.run(["/bin/sh", str(GUARD_SH), "counts"], env=env, capture_output=True, text=True, timeout=30, check=False)
    assert (proc.returncode, proc.stdout, proc.stderr) == (0, "counts v4=234567 v6=0 dropped4=123456 dropped6=5 cb4=0 cb6=0\n", "")


# --- Counts reads the callback leg apart from the target leg, on cb4 and cb6 --------------------
def test_guard_sh_counts_reads_the_callback_leg_apart_from_the_target_leg(tmp_path):
    # An oast guard's outbound chain holds the target pair on bit 0x1 and the listener pair on bit 0x2. Their counts are
    # read apart: the target's into v4, the listener's into cb4, each the pair's counter plus its reopen rule's.
    v4 = LISTED_V4.format(dropped=12, rules=_pair(3, 1) + _cbpair(2, 4))
    proc = _counts(tmp_path, v4, LISTED_V6.format(dropped=5))
    assert (proc.returncode, proc.stdout, proc.stderr) == (0, "counts v4=4 v6=0 dropped4=12 dropped6=5 cb4=6 cb6=0\n", "")


def test_guard_sh_counts_reads_an_ipv6_callback_leg_into_cb6(tmp_path):
    cb = _cbpair(2, 0).replace("0.0.0.0/0  ", "::/0       ").replace("198.51.100.9", "2001:db8::99")
    v6 = LISTED_V6.format(dropped=5) + _pair(3, 0).replace("0.0.0.0/0  ", "::/0       ").replace("192.0.2.7", "2001:db8::7") + cb
    proc = _counts(tmp_path, LISTED_V4.format(dropped=0, rules=""), v6)
    assert (proc.returncode, proc.stdout, proc.stderr) == (0, "counts v4=0 v6=3 dropped4=0 dropped6=5 cb4=0 cb6=2\n", "")


@pytest.mark.parametrize(("rules", "why"), [
    (_pair(3) + _cbpair(2) * 2, "ipv4 callback counted twice"),
    (_pair(3) + _no_reopen(_cbpair(2)), "ipv4 callback counting rules unpaired"),
    # A lone callback reopen, with no callback counting rule before it to name its leg, reads as a second reopen on the
    # target leg the last counting rule named, so counts refuses it.
    (_pair(3) + _reopen_only(_cbpair(2)), "ipv4 reopen counted twice"),
    (_pair(3) + _cbpair("2K"), "ipv4 callback counter unread"),
    (_pair(3) + _cbpair(2, "4K"), "ipv4 callback reopen counter unread"),
], ids=["twice", "no-reopen", "reopen-alone", "counter", "reopen-counter"])
def test_guard_sh_counts_never_reads_a_callback_count_it_cannot_read(tmp_path, rules, why):
    # The callback leg is held to the same reading as the target leg: one pair, one reopen rule beside it, each a
    # whole number, or counts prints no line and exits 1 with one fixed reason.
    proc = _counts(tmp_path, LISTED_V4.format(dropped=12, rules=rules), LISTED_V6.format(dropped=5))
    assert proc.returncode == 1 and proc.stdout == ""
    assert proc.stderr.splitlines()[-1] == f"guard_counts_unread: {why}"


# --- guard.counts reads `guard.sh counts` in a running guard, strictly, and never reads a failure as 0 -------
# Each test below failed before the change: guard.counts did not exist.

COUNTS_ARGS = ["exec", "knight-c1-1-guard", "/bin/sh", "/usr/local/bin/guard.sh", "counts"]


class CountsExec:
    """Answers the one docker exec guard.counts runs, and keeps it with the time limit it was given."""

    def __init__(self, stdout="counts v4=3 v6=0 dropped4=12 dropped6=5 cb4=0 cb6=0\n", code=0, stderr="", raises=None):
        self.stdout, self.code, self.stderr, self.raises = stdout, code, stderr, raises
        self.calls = []

    def __call__(self, cmd, **kwargs):
        self.calls.append((cmd, kwargs))
        if self.raises is not None:
            raise self.raises
        return subprocess.CompletedProcess(cmd, self.code, self.stdout, self.stderr)


def counting(monkeypatch, **kw) -> CountsExec:
    f = CountsExec(**kw)
    monkeypatch.setattr(shutil, "which", lambda n, *a, **k: "/usr/bin/docker")
    monkeypatch.setattr(guard.subprocess, "run", f)
    return f


def test_guard_counts_reads_the_one_line_into_whole_numbers_with_one_bounded_exec(monkeypatch):
    f = counting(monkeypatch)
    found = guard.counts("knight-c1-1-guard", daemon=daemons.lanes())
    assert found == guard.Counts(v4=3, v6=0, dropped4=12, dropped6=5, cb4=0, cb6=0)
    assert all(type(getattr(found, k)) is int for k in ("v4", "v6", "dropped4", "dropped6", "cb4", "cb6"))
    ((cmd, kwargs),) = f.calls
    assert dockerargv.args(cmd) == COUNTS_ARGS
    assert dockerargv.split(cmd)[0][1:] == ["--host", daemons.lanes().host]
    assert kwargs["timeout"] == guard.COUNTS_SECONDS and 0 < guard.COUNTS_SECONDS <= guard.READY_SECONDS
    with pytest.raises(AttributeError):
        found.v4 = 0  # frozen: what was read stays what was read


def test_guard_counts_takes_the_time_limit_its_caller_gives(monkeypatch):
    f = counting(monkeypatch)
    guard.counts("knight-c1-1-guard", daemon=daemons.lanes(), seconds=1.5)
    ((_, kwargs),) = f.calls
    assert kwargs["timeout"] == 1.5


def test_guard_counts_reads_what_guard_sh_counts_prints(tmp_path, monkeypatch):
    # The parser and the script agree on the line: the stand-in listing goes through the real guard.sh counts.
    proc = _counts(tmp_path, LISTED_V4.format(dropped=12, rules=_pair(3)), LISTED_V6.format(dropped=5))
    counting(monkeypatch, stdout=proc.stdout)
    assert guard.counts("knight-c1-1-guard", daemon=daemons.lanes()) == guard.Counts(v4=3, v6=0, dropped4=12, dropped6=5, cb4=0, cb6=0)


@pytest.mark.parametrize("stdout", [
    "",
    "\n",
    "counts v4=3 v6=0 dropped4=12\n",
    "counts v4=3 v6=0 dropped4=12 dropped6=5 v5=1\n",
    "counts v4=3 v6=0 dropped6=5 dropped4=12\n",
    "counts v4=3 v4=3 v6=0 dropped4=12 dropped6=5\n",
    "counts v4=-3 v6=0 dropped4=12 dropped6=5\n",
    "counts v4= v6=0 dropped4=12 dropped6=5\n",
    "counts v4=3 v6=x dropped4=12 dropped6=5\n",
    "counts v4=3.0 v6=0 dropped4=12 dropped6=5\n",
    "counts v4=3K v6=0 dropped4=12 dropped6=5\n",
    "counts v4=03 v6=0 dropped4=12 dropped6=5\n",
    "counts v4=+3 v6=0 dropped4=12 dropped6=5\n",
    "counts v4=٣ v6=0 dropped4=12 dropped6=5\n",
    "counts v4=1" + "0" * 20 + " v6=0 dropped4=12 dropped6=5\n",
    "counts  v4=3 v6=0 dropped4=12 dropped6=5\n",
    "counts v4=3 v6=0 dropped4=12 dropped6=5 \n",
    " counts v4=3 v6=0 dropped4=12 dropped6=5\n",
    "Counts v4=3 v6=0 dropped4=12 dropped6=5\n",
    "v4=3 v6=0 dropped4=12 dropped6=5\n",
    "counts v4=3 v6=0 dropped4=12 dropped6=5",
    "counts v4=3 v6=0 dropped4=12 dropped6=5\r\n",
    "counts v4=3 v6=0 dropped4=12 dropped6=5\n\n",
    "counts v4=3 v6=0 dropped4=12 dropped6=5\ncounts v4=3 v6=0 dropped4=12 dropped6=5\n",
    "ready\ncounts v4=3 v6=0 dropped4=12 dropped6=5\n",
    "counts v4=3 v6=0 dropped4=12 dropped6=5\n" + "x" * 300,
], ids=["empty", "blank", "missing-key", "extra-key", "reordered", "repeated-key", "negative", "empty-field", "word",
        "decimal", "suffix", "leading-zero", "plus", "other-script-digit", "past-64-bits", "double-space",
        "trailing-space", "leading-space", "capital", "no-word", "no-newline", "carriage-return", "two-newlines",
        "two-lines", "line-before", "long"])
def test_guard_counts_refuses_a_line_it_cannot_read_and_never_reads_it_as_zero(monkeypatch, stdout):
    counting(monkeypatch, stdout=stdout)
    with pytest.raises(guard.GuardError) as exc:
        guard.counts("knight-c1-1-guard", daemon=daemons.lanes())
    assert str(exc.value).startswith(f"{guard.COUNTS_UNREAD} knight-c1-1-guard: guard.sh counts printed no line of the form ")


@pytest.mark.parametrize(("kw", "why"), [
    # The guard's own fixed words, or Docker's, are kept, cleaned, so a reader learns why the count is missing.
    ({"code": 1, "stdout": "", "stderr": "guard_counts_unread: no counting rule\n"}, "guard_counts_unread: no counting rule"),
    ({"code": 1, "stdout": "", "stderr": "guard_counts_unread: ipv4 counter unread\n"}, "guard_counts_unread: ipv4 counter unread"),
    ({"code": 1, "stdout": "", "stderr": "Error response from daemon: No such container: knight-c1-1-guard\n"},
     "Error response from daemon: No such container: knight-c1-1-guard"),
    ({"code": 126, "stdout": "", "stderr": "line one\nlast \x1b[31mline\n"}, "last [31mline"),
    # A line on standard output beside a failed exit is no count either.
    ({"code": 1, "stdout": "counts v4=0 v6=0 dropped4=0 dropped6=0\n", "stderr": ""}, "docker exec exited with 1"),
    ({"code": 137, "stdout": "", "stderr": ""}, "docker exec exited with 137"),
    ({"raises": subprocess.TimeoutExpired(["docker"], 5)}, "docker exec did not finish in 5 seconds"),
    ({"raises": OSError("no such file")}, "no such file"),
], ids=["no-rule", "counter", "no-container", "control", "line-on-failure", "killed", "timeout", "oserror"])
def test_a_counts_exec_that_fails_is_a_guard_error_in_the_daemons_words(monkeypatch, kw, why):
    counting(monkeypatch, **kw)
    with pytest.raises(guard.GuardError) as exc:
        guard.counts("knight-c1-1-guard", daemon=daemons.lanes())
    assert str(exc.value) == f"{guard.COUNTS_UNREAD} knight-c1-1-guard: {why}"


def test_a_counts_read_with_no_docker_command_line_is_a_guard_error(monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda n, *a, **k: None)
    monkeypatch.setattr(guard.subprocess, "run", lambda *a, **k: pytest.fail("ran with no docker command line"))
    with pytest.raises(guard.GuardError) as exc:
        guard.counts("knight-c1-1-guard", daemon=daemons.lanes())
    assert str(exc.value).startswith(f"{guard.COUNTS_UNREAD} knight-c1-1-guard: `docker` is not on PATH")


@pytest.mark.parametrize("name", ["", "-x", "--privileged", "a b", "knight/guard", "g\n"])
def test_guard_counts_runs_no_exec_for_a_name_that_is_not_a_container_name(monkeypatch, name):
    # docker exec reads a word that starts with a dash as its own option, so only a container name reaches it.
    f = counting(monkeypatch)
    with pytest.raises(guard.GuardError, match="is not a container name"):
        guard.counts(name, daemon=daemons.lanes())
    assert f.calls == []


# The guard's `OUTPUT` chain as CI's lab job listed it at a0a401d3 (run 43850934796, the brokered call's guard), the shape
# tests/brokerrules.py holds: B2's three rules to the destination that give no verdict, then the broker's one `ACCEPT`.
BROKER_OUTPUT_AT_A0A401D3 = """-P OUTPUT DROP
-A OUTPUT -m u32 --u32 "0x0>>0x18&0xf=0x6:0xf" -j DROP
-A OUTPUT -d 127.0.0.11/32 -j DROP
-A OUTPUT -o lo -j ACCEPT
-A OUTPUT -d 172.24.225.7/32 -p tcp -m tcp --dport 443 -m owner --uid-owner 65533 -m connmark --mark 0x0/0x1
-A OUTPUT -d 172.24.225.7/32 -p tcp -m tcp --dport 443 -m owner --uid-owner 65533 -m connmark --mark 0x0/0x1 -j CONNMARK --set-xmark 0x1/0x1
-A OUTPUT -d 172.24.225.7/32 -p tcp -m tcp --dport 443 --tcp-flags FIN,SYN,RST,ACK SYN -m owner --uid-owner 65533 -m conntrack --ctstate ESTABLISHED
-A OUTPUT -d 172.24.225.7/32 -p tcp -m tcp --dport 443 -m owner --uid-owner 65533 -j ACCEPT
"""
BROKER_DESTINATION = "172.24.225.7"
BROKER_COUNTING = ("-A OUTPUT -d 172.24.225.7/32 -p tcp -m tcp --dport 443 -m owner --uid-owner 65533 -m connmark --mark"
                   " 0x0/0x1\n")


def test_the_broker_output_rules_ci_listed_hold_the_shape_and_the_old_count_did_not():
    import brokerrules

    rules = BROKER_OUTPUT_AT_A0A401D3
    assert brokerrules.destination_problems(rules, BROKER_DESTINATION, "65533") == []
    owned = brokerrules.destination_rules(rules, BROKER_DESTINATION)
    assert len(owned) == 4 and owned[-1].endswith("-j ACCEPT")
    # The stale assert the lab job failed on.
    assert len(owned) != 1


@pytest.mark.parametrize("broken", [
    # A fifth rule to the destination.
    pytest.param(BROKER_OUTPUT_AT_A0A401D3.replace("-A OUTPUT -o lo", BROKER_COUNTING.rstrip("\n") + "\n-A OUTPUT -o lo"),
                 id="a-fifth-rule"),
    # A counting rule that gives a verdict.
    pytest.param(BROKER_OUTPUT_AT_A0A401D3.replace("--mark 0x0/0x1\n", "--mark 0x0/0x1 -j ACCEPT\n"),
                 id="a-counting-rule-accepts"),
    # A counting rule without the broker's owner match, so it would count the tool's dropped packets.
    pytest.param(BROKER_OUTPUT_AT_A0A401D3.replace(
        "--dport 443 -m owner --uid-owner 65533 -m connmark --mark 0x0/0x1\n", "--dport 443 -m connmark --mark 0x0/0x1\n"),
        id="a-counting-rule-without-the-owner"),
    # The broker's `ACCEPT` no longer last.
    pytest.param(BROKER_OUTPUT_AT_A0A401D3.rstrip("\n").rsplit("\n", 1)[0].replace(
        "-A OUTPUT -o lo -j ACCEPT\n",
        "-A OUTPUT -o lo -j ACCEPT\n-A OUTPUT -d 172.24.225.7/32 -p tcp -m tcp --dport 443 -m owner --uid-owner 65533 -j ACCEPT\n"),
        id="the-accept-not-last"),
    # Another `ACCEPT` in `OUTPUT` besides loopback's and the broker's.
    pytest.param(BROKER_OUTPUT_AT_A0A401D3 + "-A OUTPUT -d 10.0.0.9/32 -j ACCEPT\n", id="a-stray-accept"),
    # The `CONNMARK` target with another word.
    pytest.param(BROKER_OUTPUT_AT_A0A401D3.replace("--set-xmark 0x1/0x1", "--set-xmark 0x1/0x1 --nfmask 0x1"),
                 id="another-target-word"),
    # The broker's `ACCEPT` on another port.
    pytest.param(BROKER_OUTPUT_AT_A0A401D3.replace("--dport 443 -m owner --uid-owner 65533 -j ACCEPT",
                                                   "--dport 8443 -m owner --uid-owner 65533 -j ACCEPT"),
                 id="the-accept-on-another-port"),
    # Each kills a mutant of tests/brokerrules.py the cases above let live.
    # The `ACCEPT` for another user than the broker's (mutant: any uid passes).
    pytest.param(BROKER_OUTPUT_AT_A0A401D3.replace("--uid-owner 65533 -j ACCEPT", "--uid-owner 0 -j ACCEPT"),
                 id="the-accept-for-uid-0"),
    # A counting rule that leaves by `RETURN` (mutant: the rules with no -j are not counted).
    pytest.param(BROKER_OUTPUT_AT_A0A401D3.replace("--ctstate ESTABLISHED\n", "--ctstate ESTABLISHED -j RETURN\n"),
                 id="a-counting-rule-returns"),
    # Every interface but loopback let out in place of loopback's line (mutant: loopback's is any rule naming lo).
    pytest.param(BROKER_OUTPUT_AT_A0A401D3.replace("-A OUTPUT -o lo -j ACCEPT", "-A OUTPUT ! -o lo -j ACCEPT"),
                 id="not-loopback-accepted"),
    # (B): what the five points let by, named now.
    pytest.param(BROKER_OUTPUT_AT_A0A401D3.replace("--dport 443 -m owner --uid-owner 65533 -j ACCEPT",
                                                   "! --dport 443 -m owner --uid-owner 65533 -j ACCEPT"),
                 id="the-accept-on-every-port-but-443"),
    pytest.param(BROKER_OUTPUT_AT_A0A401D3.replace("-A OUTPUT -d 172.24.225.7/32 -p tcp -m tcp --dport 443 -m owner --uid-owner 65533 -j ACCEPT",
                                                   "-A OUTPUT ! -d 172.24.225.7/32 -p tcp -m tcp --dport 443 -m owner --uid-owner 65533 -j ACCEPT"),
                 id="the-accept-to-every-address-but-the-destination"),
    pytest.param(BROKER_OUTPUT_AT_A0A401D3.replace("--ctstate ESTABLISHED\n", "--ctstate ESTABLISHED -g OPEN\n"),
                 id="a-counting-rule-goes-to-a-chain"),
    pytest.param(BROKER_OUTPUT_AT_A0A401D3.replace("-A OUTPUT -o lo -j ACCEPT\n", "-A OUTPUT -o lo -j ACCEPT\n-A OUTPUT -j OPEN\n"),
                 id="a-jump-to-a-chain-of-its-own"),
    pytest.param(BROKER_OUTPUT_AT_A0A401D3.replace("-P OUTPUT DROP", "-P OUTPUT ACCEPT"), id="the-policy-accepts"),
])
def test_a_broker_output_listing_off_the_shape_is_named(broken):
    import brokerrules

    assert broken != BROKER_OUTPUT_AT_A0A401D3
    assert brokerrules.destination_problems(broken, BROKER_DESTINATION, "65533")
