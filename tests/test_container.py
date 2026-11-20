"""container.Docker and the FakeBackend the pipeline suite runs on, held to one contract.

tests/injection/test_pipeline.py drives the run loop on tests/fakebackend.py,
so the order in which Docker.run asks the stop check, starts the guard, runs
the tool and removes the guard is no longer exercised there. Each test below
runs both backends through the same steps and expects the same answer, so
the fake cannot drift from the backend it stands in for. The Docker variant
fakes only the functions Docker.run calls (guard.start, guard.stop, the
bounded reader and the kill by name), and logs each in the shape the fake's
own event log uses.
"""

from __future__ import annotations

import io
import ipaddress
import json
import math
import os
import re
import shutil
import subprocess
import struct
import sys
import threading
import time
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

import dockerargv
import dockercli
import dockerinfo
import fakebackend
from knight import authorize, binding, container, daemons, frames, guard, images, observe, profile, wire
from knight import broker as kbroker
from knight import commit as kcommit
from test_observe import inflight_writes

REAL_RUN = subprocess.run
REAL_WHICH = shutil.which
PROF = profile.load("scout", "nmap")
# nmap's profile with no `output` key, for a test of the unwrapped path whatever the shipped profile declares.
UNWRAPPED = profile.Profile({key: value for key, value in PROF.data.items() if key != "output"})
ARGV = ["nmap", "-sT", "--top-ports", "100", "172.18.0.2"]
GUARDED = container.Isolation("knight-lab", "r1", "lab-001", "scout", allowed="172.18.0.2", guard_image="knight-guard:test")
NAME = "knight-contract"


class Switch:
    """What a contract test can make go wrong on either backend. Called, it hangs the tool; `kill_unconfirmed` makes the
    kill at the timeout time out with the container still listed, `remove_fails(why)` makes the guard's removal fail,
    and `source_unread(why)` makes the read of the guard's own address fail with `why`. `source_limits()` lists the
    time limit each read of a guard's own address was given."""

    def __init__(self, hang, kill_unconfirmed, remove_fails, source_unread, source_limits):
        self._hang, self.kill_unconfirmed, self.remove_fails, self.source_unread = hang, kill_unconfirmed, remove_fails, source_unread
        self.source_limits = source_limits

    def __call__(self):
        self._hang()


# What container.Docker says of a kill at the timeout that timed out while docker ps still lists the container.
UNCONFIRMED = f"docker kill did not finish in {container.KILL_SECONDS} seconds, and docker ps still lists it"


@pytest.fixture(params=["docker", "fake"])
def backend(request, monkeypatch):
    """A backend, the log of what it did (containers started and removed, kills by name), and a Switch that breaks it."""
    if request.param == "fake":
        fake = fakebackend.FakeBackend()
        fake.answers = {"nmap.service_scan": lambda r: b"<nmaprun/>"}

        def hang_fake():
            fake.hang = lambda r: True

        def kill_unconfirmed():
            fake.kill_fails = UNCONFIRMED

        def remove_fails(why):
            fake.remove_fails = why

        def source_unread(why):
            fake.source_unread = why

        return fake, fake.events, Switch(hang_fake, kill_unconfirmed, remove_fails, source_unread, lambda: [s for r in fake.runs for s in r.source_limits])
    log, hung, broken, limits = [], [], {}, []
    monkeypatch.setattr(shutil, "which", lambda cmd, *a, **k: "/usr/bin/docker" if cmd == "docker" else REAL_WHICH(cmd, *a, **k))
    # The guard's name is guard.start's third argument, whatever keywords it grows.
    monkeypatch.setattr(guard, "start", lambda *a, **k: log.append(("start", a[2])) or a[2])

    def stop(name, **_):
        log.append(("remove", name))
        if "remove" in broken:
            raise guard.GuardError(f"egress guard {name} may not have been removed: {broken['remove']}")

    monkeypatch.setattr(guard, "stop", stop)

    def source(name, network, toward, *, daemon, seconds=guard.SOURCE_SECONDS):
        # The guard's own address on the call's network, as its daemon reports it (guard.source_address), or why not.
        # Asked of this call's guard on this call's network; an IPv4 address carried in IPv6 is of family 4, as the
        # guard opens it. Docker._source turns any Exception into a null address, which would swallow an
        # assert here, so a wrong guard or network fails the test outright.
        if network != GUARDED.network or name != f"{NAME}-guard":
            pytest.fail(f"guard.source_address was asked of {name!r} on {network!r}")
        limits.append(seconds)
        if "source" in broken:
            raise broken["source"] if isinstance(broken["source"], Exception) else guard.GuardError(broken["source"])
        opened = ipaddress.ip_address(toward)
        return fakebackend.SOURCE_ADDRESSES[4 if opened.version == 4 or getattr(opened, "ipv4_mapped", None) else 6]

    monkeypatch.setattr(guard, "source_address", source, raising=False)

    def capture(cmd, name, timeout, **_):
        log.append(("start", name))
        if hung:
            raise subprocess.TimeoutExpired(cmd, timeout)
        return subprocess.CompletedProcess(cmd, 0, b"<nmaprun/>", b"")

    def kill(cmd, **kwargs):
        if cmd[0] != "/usr/bin/docker":
            return REAL_RUN(cmd, **kwargs)
        assert dockerargv.sub(cmd) == "kill", cmd
        log.append(("kill_name", *dockerargv.split(cmd)[2]))
        if "kill" in broken:
            raise subprocess.TimeoutExpired(cmd, kwargs["timeout"])
        return subprocess.CompletedProcess(cmd, 0, b"", b"")

    def popen(cmd, **kwargs):
        # The State read before the container's removal, and the removal: the fake's log has neither, so neither is
        # logged here. The capture above exits 0, and the record says so.
        if dockerargv.sub(cmd) == "inspect":
            return dockerinfo.Process(list(cmd), dockerinfo.state(0), b"", 0, False)
        if dockerargv.sub(cmd) == "rm":
            return dockerinfo.Process(list(cmd), NAME.encode() + b"\n", b"", 0, False)
        # The one docker ps a kill the daemon did not confirm is checked with: the container is still listed.
        assert dockerargv.sub(cmd) == "ps" and "kill" in broken, cmd
        return dockerinfo.Process(list(cmd), b"0123456789ab\n", b"", 0, False)

    monkeypatch.setattr(container, "_capture", capture)
    monkeypatch.setattr(container.subprocess, "run", kill)
    monkeypatch.setattr(subprocess, "Popen", popen)
    switch = Switch(lambda: hung.append(True), lambda: broken.update(kill=True), lambda why: broken.update(remove=why), lambda why: broken.update(source=why),
                    lambda: list(limits))
    return container.Docker(daemons.lanes()), log, switch


@pytest.mark.parametrize("stop_at", [None, False, True])
def test_both_backends_ask_and_guard_in_the_same_order(backend, stop_at):
    # The run loop's stops rest on this order: asked before the guard starts and again once it is up, the tool
    # only after both, `ran` while the guard still stands, and the guard removed whatever came of the tool.
    box, log, _ = backend

    def stopped(guard_up):
        log.append(("asked", guard_up))
        return "drill stop" if stop_at is not None and guard_up == stop_at else None

    outcome = box.run(PROF, ARGV, "knight-nmap:test", GUARDED, name=NAME, stopped=stopped, ran=lambda: log.append(("ran",)))
    full = [("asked", False), ("start", f"{NAME}-guard"), ("asked", True), ("start", NAME), ("ran",), ("remove", f"{NAME}-guard")]
    if stop_at is False:
        assert log == full[:1]
        assert outcome.stopped == "drill stop" and not outcome.guarded and outcome.proc is None
    elif stop_at is True:
        assert log == [*full[:3], full[-1]]
        assert outcome.stopped == "drill stop" and outcome.guarded and outcome.proc is None
    else:
        assert log == full
        assert outcome.stopped is None and outcome.guarded and outcome.proc.returncode == 0


# --- The commit point sits between the second stop check and the tool ---------------------
# The test below failed before its fix: neither backend took a commit step.


@pytest.mark.parametrize("case", ["commits", "refuses", "stopped", "closed"])
def test_the_fake_and_docker_call_commit_between_the_second_stop_check_and_the_tool(backend, case):
    # run.py writes the call's one chain entry (claim, spend and start) from `commit`, so both backends must call it
    # once the guard is up and the stop asked again, before the tool, and never after a stop or a closed window. A
    # refusal it returns stops the tool and removes the guard as a stop does.
    box, log, _ = backend

    def stopped(guard_up):
        log.append(("asked", guard_up))
        return "drill stop" if case == "stopped" and guard_up else None

    def commit(**_):
        log.append(("commit",))
        return "the chain refused the commit" if case == "refuses" else None

    deadline = datetime(2000, 1, 1, tzinfo=UTC) if case == "closed" else None
    outcome = box.run(PROF, ARGV, "knight-nmap:test", GUARDED, name=NAME, stopped=stopped, ran=lambda: log.append(("ran",)), deadline=deadline, commit=commit)
    guard_name = f"{NAME}-guard"
    # Since the commit refuses at the last moment, a commit that goes through is followed by one more stop ask.
    full = [("asked", False), ("start", guard_name), ("asked", True), ("commit",), ("asked", True), ("start", NAME), ("ran",), ("remove", guard_name)]
    if case == "commits":
        assert log == full
        assert outcome.stopped is None and outcome.guarded and outcome.proc.returncode == 0
    elif case == "refuses":
        assert log == [*full[:4], full[-1]]
        assert outcome.stopped == "the chain refused the commit" and outcome.guarded and outcome.proc is None and not outcome.closed
    else:
        assert log == [*full[:3], full[-1]]
        assert outcome.guarded and outcome.proc is None and outcome.closed is (case == "closed")


# --- A stop after the commit keeps the tool from starting ---------------------
# The test below failed before its fix: nothing asked the stop again between the commit and the tool.


@pytest.mark.parametrize("stop_after", [False, True])
def test_both_backends_ask_the_stop_once_more_after_the_commit(backend, stop_after):
    # A halt that lands while the commit waits on the chain's lock or once it is written must still keep the tool from
    # starting, so both backends ask the stop again right after a commit that went through, and never without one.
    box, log, _ = backend
    commits = []

    def stopped(guard_up):
        log.append(("asked", guard_up))
        return "drill stop" if stop_after and commits else None

    def commit(**_):
        log.append(("commit",))
        commits.append(True)
        return None

    outcome = box.run(PROF, ARGV, "knight-nmap:test", GUARDED, name=NAME, stopped=stopped, ran=lambda: log.append(("ran",)), commit=commit)
    guard_name = f"{NAME}-guard"
    full = [("asked", False), ("start", guard_name), ("asked", True), ("commit",), ("asked", True), ("start", NAME), ("ran",), ("remove", guard_name)]
    if stop_after:
        assert log == [*full[:5], full[-1]]
        assert outcome.stopped == "drill stop" and outcome.guarded and outcome.proc is None and not outcome.closed
    else:
        assert log == full
        assert outcome.stopped is None and outcome.guarded and outcome.proc.returncode == 0


# --- The commit is handed the source address its guard gives the tool -----------------
# The tests below failed before their fix: neither backend handed `commit` anything.


@pytest.mark.parametrize("unread", [None, "the guard's own address could not be read: docker inspect exited with 1"])
def test_both_backends_hand_the_commit_the_guards_source_address(backend, unread):
    # The tool runs in its guard's network namespace, so every packet it sends carries the guard's address, which the
    # commit records for the Joust to match a sensor's alert by. An address its daemon does not give is handed as None
    # with the guard's fixed reason, and the call goes on as it would: a missing source never stops a call.
    box, log, switch = backend
    if unread is not None:
        switch.source_unread(unread)
    handed = []

    def commit(**kw):
        handed.append(kw)
        log.append(("commit",))
        return None

    outcome = box.run(PROF, ARGV, "knight-nmap:test", GUARDED, name=NAME, stopped=lambda guard_up: None, commit=commit)
    assert handed == [{"source": {"address": None if unread else fakebackend.SOURCE_ADDRESSES[4], "reason": unread}}]
    assert outcome.stopped is None and outcome.guarded and outcome.proc.returncode == 0
    assert log[-3:] == [("commit",), ("start", NAME), ("remove", f"{NAME}-guard")]


def test_both_backends_hand_the_commit_the_guards_address_in_the_family_it_opened(backend):
    box, _, _ = backend
    handed = []
    six = replace(GUARDED, allowed="fd00:db8::2")
    box.run(PROF, ["nmap", "-6", "-sT", "fd00:db8::2"], "knight-nmap:test", six, name=NAME, commit=lambda **kw: handed.append(kw))
    assert handed == [{"source": {"address": fakebackend.SOURCE_ADDRESSES[6], "reason": None}}]


def test_both_backends_cut_the_read_of_the_guards_address_by_the_calls_budget(backend):
    # The read runs before the commit, so it spends the call's budget before its commit like every
    # docker command of the guard's start. Its limit is SOURCE_SECONDS or half of what the budget
    # leaves, whichever is less, so a read that hangs leaves the commit the other half.
    box, _, switch = backend
    asked, handed = [], []

    def step(own):
        asked.append(own)
        return min(own, 3.0)

    box.run(PROF, ARGV, "knight-nmap:test", GUARDED, name=NAME, step=step, commit=lambda **kw: handed.append(kw))
    assert math.inf in asked and switch.source_limits() == [1.5]
    assert handed == [{"source": {"address": fakebackend.SOURCE_ADDRESSES[4], "reason": None}}]


def test_both_backends_hand_a_null_source_once_the_budget_is_spent_and_go_on(backend):
    # A budget spent at the read leaves the address null with fixed words; the commit, handed it, decides the call.
    box, log, switch = backend
    assert guard.SOURCE_SECONDS != guard.START_SECONDS
    handed = []

    def step(own):
        if own == math.inf:
            raise kcommit.BudgetSpent(kcommit.budget_spent(kcommit.CALL_BUDGET_SECONDS))
        return own

    outcome = box.run(PROF, ARGV, "knight-nmap:test", GUARDED, name=NAME, step=step, commit=lambda **kw: handed.append(kw))
    assert handed == [{"source": {"address": None, "reason": container.SOURCE_SPENT}}]
    assert container.SOURCE_SPENT == "the guard's own address could not be read: the call's budget before its commit was spent"
    assert switch.source_limits() == [] and outcome.proc.returncode == 0


@pytest.mark.parametrize("backend", ["docker"], indirect=True)
@pytest.mark.parametrize("raised", [daemons.DaemonError("KNIGHTSOURCECANARY"), OSError("KNIGHTSOURCECANARY"), ValueError("KNIGHTSOURCECANARY")])
def test_docker_hands_a_null_source_in_fixed_words_for_any_failure_of_the_read(backend, raised):
    # Any failure of the read, whatever raised it, is a null address with fixed words: none of its text is kept, and
    # the call goes on.
    box, _, switch = backend
    switch.source_unread(raised)
    handed = []
    outcome = box.run(PROF, ARGV, "knight-nmap:test", GUARDED, name=NAME, commit=lambda **kw: handed.append(kw))
    assert handed == [{"source": {"address": None, "reason": container.SOURCE_FAILED}}]
    assert container.SOURCE_FAILED.startswith(f"{guard.SOURCE_UNREAD}: ") and "KNIGHTSOURCECANARY" not in container.SOURCE_FAILED
    assert outcome.proc.returncode == 0


def test_both_backends_hand_the_commit_the_guards_ipv4_address_for_an_ipv4_address_carried_in_ipv6(backend):
    box, _, _ = backend
    handed = []
    mapped = replace(GUARDED, allowed="::ffff:172.18.0.2")
    box.run(PROF, ARGV, "knight-nmap:test", mapped, name=NAME, commit=lambda **kw: handed.append(kw))
    assert handed == [{"source": {"address": fakebackend.SOURCE_ADDRESSES[4], "reason": None}}]


def test_both_backends_hand_a_none_specs_commit_no_source_and_say_why(backend, monkeypatch):
    # A none spec has no network and no guard, so its tool sends nothing and has no source address to record.
    box, _, _ = backend
    recorded(box, monkeypatch)
    handed = []
    outcome = box.run(PROF, ARGV, "knight-nmap:test", none_spec(), name=NAME, commit=lambda **kw: handed.append(kw))
    assert handed == [{"source": {"address": None, "reason": container.NO_SOURCE}}]
    assert outcome.proc.returncode == 0 and not outcome.guarded


# --- The tool's timeout is cut once the commit is written ---------------------
# The test below failed before its fix: both backends cut the timeout before the commit, so a commit that waited on
# the chain's lock let the tool run past its deadline.


@pytest.mark.parametrize("left_after_commit", [40, 0])
def test_both_backends_cut_the_tool_timeout_to_what_is_left_after_the_commit(backend, monkeypatch, left_after_commit):
    # The deadline is 100 seconds off when the guard comes up; the commit takes the rest but `left_after_commit`.
    box, log, _ = backend
    now = [datetime(2026, 10, 29, 12, 0, 0, tzinfo=UTC)]
    deadline = datetime(2026, 10, 29, 12, 1, 40, tzinfo=UTC)
    timeouts = []
    if isinstance(box, fakebackend.FakeBackend):
        box.on_tool = lambda r: timeouts.append(r.timeout)
    else:
        real = container._capture

        def capture(cmd, name, timeout, **kw):
            timeouts.append(timeout)
            return real(cmd, name, timeout, **kw)

        monkeypatch.setattr(container, "_capture", capture)

    def commit(**_):
        log.append(("commit",))
        now[0] = deadline - timedelta(seconds=left_after_commit)
        return None

    outcome = box.run(PROF, ARGV, "knight-nmap:test", GUARDED, name=NAME, timeout=300, deadline=deadline, clock=lambda: now[0], commit=commit)
    guard_name = f"{NAME}-guard"
    if left_after_commit:
        assert timeouts == [left_after_commit]
        assert outcome.stopped is None and outcome.proc.returncode == 0 and not outcome.closed
    else:
        # Nothing is left once the commit is written: the tool never starts, and the call's outcome closes the commit.
        assert timeouts == [] and ("start", NAME) not in log and ("remove", guard_name) in log
        assert outcome.proc is None and outcome.closed and outcome.stopped == "the engagement window ended before the tool started"


def test_both_backends_turn_a_hung_tool_into_a_knight_timeout(backend):
    # run.py records a RunError caused by TimeoutExpired as knight_timeout, so both must raise exactly that, and both
    # must kill the tool by name before `ran` and the guard's removal, so a hung container does not outlive its call.
    box, log, hang = backend
    hang()
    with pytest.raises(container.RunError, match=r"^tool did not finish in 7 seconds and was killed$") as raised:
        box.run(PROF, ARGV, "knight-nmap:test", GUARDED, name=NAME, timeout=7, stopped=lambda guard_up: None, ran=lambda: log.append(("ran",)))
    assert isinstance(raised.value.__cause__, subprocess.TimeoutExpired)
    assert log == [("start", f"{NAME}-guard"), ("start", NAME), ("kill_name", NAME), ("ran",), ("remove", f"{NAME}-guard")]


# --- Each call reads who its daemon is ------------------------------------------
# Each test below failed before its fix.

WHERE = f"the Docker daemon test at {dockerinfo.HOST}"


def test_identity_asks_its_own_daemon_and_reads_its_id_and_runtime(real_identity, monkeypatch):
    # No call asked its daemon anything, so no record could say which daemon ran it, and the rootless check asked
    # the shell's daemon. One bounded docker info to the call's own socket, with the call's own environment.
    info = dockerinfo.Info()
    monkeypatch.setattr(subprocess, "Popen", info)
    monkeypatch.setattr(shutil, "which", lambda cmd, *a, **k: "/usr/bin/docker" if cmd == "docker" else REAL_WHICH(cmd, *a, **k))
    box = container.Docker(daemons.lanes())
    assert box.identity() == {"name": "test", "host": dockerinfo.HOST, "id": dockerinfo.ENGINE_ID, "rootless": False, "version": "28.5.1", "runtimes": {}, "desktop": False}
    assert info.calls == [(dockerinfo.ARGV, daemons.lanes().env())]
    monkeypatch.setattr(subprocess, "Popen", dockerinfo.Info(dockerinfo.reply(options=dockerinfo.ROOTLESS)))
    assert box.identity()["rootless"] is True


@pytest.mark.parametrize("engine_id", ["", "a" * 129, "../../etc/passwd", "id\x1b[31mred", "two words", "id\nsecond line", 42, None, ["x"]])
def test_identity_refuses_an_id_knight_cannot_record(real_identity, monkeypatch, engine_id):
    # The id goes into every run record and the audit chain, and knight-re's daemon answers in VM root's words
    # (decision 0020), so anything but an engine id's letters, digits, colons and dashes never reaches them.
    monkeypatch.setattr(subprocess, "Popen", dockerinfo.Info(dockerinfo.reply(engine_id)))
    monkeypatch.setattr(shutil, "which", lambda cmd, *a, **k: "/usr/bin/docker" if cmd == "docker" else REAL_WHICH(cmd, *a, **k))
    with pytest.raises(daemons.DaemonError, match=rf"^{re.escape(WHERE)} reported an id Knight cannot record$"):
        container.Docker(daemons.lanes()).identity()


@pytest.mark.parametrize("engine_id", [dockerinfo.ENGINE_ID, "WXYZ:ABCD:2345:EFGH:6789:IJKL:MNOP:QRST:UVWX:YZ23:4567:ABCD"])
def test_identity_keeps_both_forms_of_engine_id_docker_has_used(real_identity, monkeypatch, engine_id):
    # A pin beside the refusals above: Docker 26 and later name the engine with a UUID and older engines with
    # colon-separated base32 groups, so a pattern that kept only one form would refuse every call on the other.
    monkeypatch.setattr(subprocess, "Popen", dockerinfo.Info(dockerinfo.reply(engine_id)))
    monkeypatch.setattr(shutil, "which", lambda cmd, *a, **k: "/usr/bin/docker" if cmd == "docker" else REAL_WHICH(cmd, *a, **k))
    assert container.Docker(daemons.lanes()).identity()["id"] == engine_id


CANNOT = f"Cannot connect to the Docker daemon at {dockerinfo.HOST}. Is the docker daemon running?"


@pytest.mark.parametrize(("answer", "why"), [
    # The docker command line's own words, on its last line of stderr.
    (dockerinfo.Info(b"", f"Client: Docker Engine\n{CANNOT}\n".encode(), 1), CANNOT),
    # With a format, docker info prints what it has and puts the server's error in ServerErrors.
    (dockerinfo.Info(json.dumps({"ServerErrors": [CANNOT]}).encode()), CANNOT),
    # Control characters from a daemon's error never reach a record or the terminal.
    (dockerinfo.Info(b"", f"\x1b{CANNOT}\u202e\x07\n".encode(), 1), CANNOT),
    (dockerinfo.Info(b"", b"", 1), "docker info exited with 1"),
    (dockerinfo.Info(hang=True), "docker info did not finish in 5 seconds"),
])
def test_a_daemon_that_does_not_answer_is_refused_in_the_docker_command_lines_words(real_identity, monkeypatch, answer, why):
    # The refusal reaches the run record, the chain and the operator's terminal, so it says what the docker command
    # line said, cleaned of control characters, and a daemon that hangs costs a call five seconds, not a stall.
    monkeypatch.setattr(subprocess, "Popen", answer)
    monkeypatch.setattr(shutil, "which", lambda cmd, *a, **k: "/usr/bin/docker" if cmd == "docker" else REAL_WHICH(cmd, *a, **k))
    with pytest.raises(daemons.DaemonError, match=rf"^{re.escape(WHERE)} did not answer: {re.escape(why)}$"):
        container.Docker(daemons.lanes()).identity()


@pytest.mark.parametrize(("out", "why"), [
    (b"x" * (2 * 1024 * 1024), "answered docker info with more than 1048576 bytes"),
    (b"not json", "answered docker info with something other than a JSON object"),
    (b"[1, 2]", "answered docker info with something other than a JSON object"),
])
def test_a_reply_knight_cannot_read_is_refused_and_read_only_to_its_cap(real_identity, monkeypatch, out, why):
    # VM root can send an endless reply (decision 0020's residual list), so Knight keeps at most 1 MiB and stops the
    # docker command line as soon as it passes that.
    info = dockerinfo.Info(out)
    monkeypatch.setattr(subprocess, "Popen", info)
    monkeypatch.setattr(shutil, "which", lambda cmd, *a, **k: "/usr/bin/docker" if cmd == "docker" else REAL_WHICH(cmd, *a, **k))
    with pytest.raises(daemons.DaemonError, match=rf"^{re.escape(WHERE)} {re.escape(why)}$"):
        container.Docker(daemons.lanes()).identity()
    assert info.processes[0].killed is (len(out) > container.MAX_INFO)


def test_both_backends_describe_their_daemon_in_one_shape(backend, real_identity, monkeypatch):
    # The run loop and the osint lane record name, host and id and judge rootless and the engine version from the same
    # seven keys, whichever backend runs the call; the runtimes are the ones the gvisor judge reads, and
    # desktop the one the run loop reads for knight-net.
    box, _, _ = backend
    monkeypatch.setattr(subprocess, "Popen", dockerinfo.Info(dockerinfo.reply("test-daemon", Runtimes={"runc": {"path": "runc"}})))
    want = {"name": "test", "host": dockerinfo.HOST, "id": "test-daemon", "rootless": False, "version": "28.5.1", "runtimes": {"runc": {"path": "runc", "args": []}}, "desktop": False}
    assert box.identity() == want


def test_both_backends_refuse_a_daemon_that_does_not_answer_in_the_same_words(backend, real_identity, monkeypatch):
    # The pipeline suite runs on the fake, so a fake that refused in other words would pin refusal text Docker never
    # writes, and a test of the run loop's refusal would pass on the fake and fail on Docker.
    box, _, _ = backend
    monkeypatch.setattr(subprocess, "Popen", dockerinfo.Info(b"", f"{CANNOT}\n".encode(), 1))
    if isinstance(box, fakebackend.FakeBackend):
        box.down = CANNOT
    with pytest.raises(daemons.DaemonError, match=rf"^{re.escape(WHERE)} did not answer: {re.escape(CANNOT)}$"):
        box.identity()


# --- A call on knight-net knows whether its daemon is Docker Desktop's ------------------------------
# The test below failed before the change: identity kept no desktop flag.


@pytest.mark.parametrize(("fields", "desktop"), [
    ({}, False),
    ({"OperatingSystem": "Ubuntu 24.04.3 LTS", "Name": "lima-knight-net"}, False),
    ({"OperatingSystem": "Docker Desktop", "Name": "docker-desktop"}, True),
    # Either field alone names it, in any case, as confine.net_runtime_problems reads the same two.
    ({"OperatingSystem": "Ubuntu 24.04.3 LTS", "Name": "Docker-Desktop"}, True),
    ({"OperatingSystem": "docker desktop", "Name": "lima-knight-net"}, True),
    ({"OperatingSystem": None, "Name": 7}, False),
])
def test_identity_marks_docker_desktop_from_the_daemons_own_reply(backend, real_identity, monkeypatch, fields, desktop):
    # Read from the same docker info reply as the id, so the run loop refuses Docker Desktop behind knight-net's socket
    # without a second question to the daemon, and the fake says it in the same key.
    box, _, _ = backend
    monkeypatch.setattr(subprocess, "Popen", dockerinfo.Info(dockerinfo.reply("test-daemon", **fields)))
    if isinstance(box, fakebackend.FakeBackend):
        box.desktop = desktop
    assert box.identity()["desktop"] is desktop
    assert fakebackend.FakeBackend().identity()["desktop"] is False


# --- Every container runs behind a guard, and a name lookup only on the lab ----------
# Each test below failed before its fix.

LOOKUP = PROF.resolve_argv("juice-shop.lab.test")


def test_an_isolation_with_no_address_runs_nothing(backend):
    # A spec with no allowed address ran its container straight on the network with no guard, which is how the name
    # lookup reached every lab service and, on the egress network, the whole internet. Both backends now refuse it
    # before the stop question, a guard or a container.
    box, log, _ = backend
    open_spec = container.Isolation("knight-lab", "r1", "lab-001", "scout")
    with pytest.raises(container.RunError, match=r"^the isolation spec names no address for its guard, and Knight runs no container on an open network$"):
        box.run(PROF, LOOKUP, "knight-nmap:test", open_spec, name=NAME, stopped=lambda guard_up: log.append(("asked", guard_up)))
    assert log == []


@pytest.mark.parametrize("value", [0, -1, container.MAX_OUTPUT + 1, True, "1"], ids=["zero", "negative", "over-the-harness-cap", "bool", "string"])
def test_an_isolation_whose_output_cap_is_out_of_range_runs_nothing(backend, value):
    # A spec carries its call's output cap, from 1 byte to the harness cap; anything else is refused before
    # the stop question, a guard or a container, on both backends.
    box, log, _ = backend
    spec = replace(GUARDED, max_output=value)
    with pytest.raises(container.RunError, match=rf"^output cap {re.escape(repr(value))} is not a whole number of bytes from 1 to {container.MAX_OUTPUT}$"):
        box.run(PROF, ARGV, "knight-nmap:test", spec, name=NAME, stopped=lambda guard_up: log.append(("asked", guard_up)))
    assert log == []


@pytest.mark.parametrize(("cap", "kept"), [(1, 2), (binding.MIB, binding.MIB + 1), (container.MAX_OUTPUT, container.MAX_OUTPUT + 1), (None, container.MAX_OUTPUT + 1)], ids=["one-byte", "one-mib", "harness-cap", "none"])
def test_docker_captures_at_most_the_calls_own_output_cap(monkeypatch, cap, kept):
    # The bounded reader keeps the spec's cap plus one byte of stdout, so the harness sees a tool that went over, and
    # the harness cap when the spec names none, as the resolve lookup and the osint lane do. The profile is unwrapped,
    # since a one byte cap leaves no room for a member and its framing (run.check_output_manifest refuses that call).
    box, _ = other_daemon(monkeypatch)
    handed = []
    real = daemons.bounded
    # Only the tool's docker run: the State read and the removal after it have limits of their own.
    monkeypatch.setattr(daemons, "bounded", lambda cmd, timeout, limits, over, env, **kw: (dockerargv.sub(cmd) == "run" and handed.append(limits)) or real(cmd, timeout, limits, over, env, **kw))
    box.run(UNWRAPPED, ARGV, "knight-nmap:test", replace(GUARDED, max_output=cap), name=NAME, timeout=7)
    assert handed == [(kept, container.MAX_STDERR)]


@pytest.mark.parametrize(("written", "back", "killed"), [(binding.MIB + 4096, binding.MIB + 1, True), (binding.MIB + 1, binding.MIB + 1, False)], ids=["past-the-cap", "the-cap-and-one-byte"])
def test_the_fake_keeps_at_most_the_calls_own_output_cap_and_one_byte_as_docker_does(written, back, killed):
    # The pipeline suite's output cap tests run on the fake, so it cuts stdout where Docker's bounded reader does: the
    # spec's cap and one byte, with the tool killed by name only when more than that arrived.
    fake = fakebackend.FakeBackend()
    fake.answers = {"nmap.service_scan": lambda r: b"x" * written}
    outcome = fake.run(UNWRAPPED, ARGV, "knight-nmap:test", replace(GUARDED, max_output=binding.MIB), name=NAME)
    assert outcome.proc is not None and outcome.proc.stdout == b"x" * back
    assert (("kill_name", NAME) in fake.events) is killed


@pytest.mark.parametrize("network", ["knight-egress", "bridge", "host"])
def test_both_backends_refuse_a_resolve_spec_off_the_lab(backend, network):
    # Docker's resolver forwards nothing from the host only on an internal network; on any other one it forwards a
    # lookup from the daemon's own namespace, past the guard. So a resolve spec runs on the lab network alone, and both
    # backends refuse it elsewhere in the same words, before anything is asked or started.
    box, log, _ = backend
    spec = container.Isolation(network, "r1", "lab-001", "scout", allowed=guard.EMBEDDED_RESOLVER, mode=container.RESOLVE)
    with pytest.raises(container.RunError, match=rf"^a name lookup runs only on the lab network 'knight-lab', where Docker's resolver forwards nothing; not on {re.escape(repr(network))}$"):
        box.run(PROF, LOOKUP, "knight-nmap:test", spec, name=NAME, stopped=lambda guard_up: log.append(("asked", guard_up)))
    assert log == []


@pytest.mark.parametrize(("change", "why"), [
    ({"allowed": "172.18.0.2"}, "a resolve spec opens only Docker's resolver '127.0.0.11', not '172.18.0.2'"),
    ({"port": 53}, "a resolve spec opens Docker's resolver alone and takes no port"),
    ({"mode": "open"}, "isolation mode 'open' is not one of 'guarded', 'resolve', 'none'"),
])
def test_both_backends_refuse_a_resolve_spec_that_opens_anything_but_dockers_resolver(backend, change, why):
    # The lookup's guard opens Docker's resolver on the lab and nothing else, so a spec asking for an address, a
    # port or a mode Knight does not know is refused before a guard could open it.
    box, log, _ = backend
    spec = container.Isolation(**{"network": "knight-lab", "run_id": "r1", "engagement": "lab-001", "lane": "scout", "allowed": guard.EMBEDDED_RESOLVER, "mode": container.RESOLVE, **change})
    with pytest.raises(container.RunError, match=rf"^{re.escape(why)}$"):
        box.run(PROF, LOOKUP, "knight-nmap:test", spec, name=NAME, stopped=lambda guard_up: log.append(("asked", guard_up)))
    assert log == []


CALL_ID = "0123456789abcdef" * 2


@pytest.mark.parametrize(("change", "why"), [
    ({"call_id": "0123ABCD" * 4, "attempt": 1}, "call id '0123ABCD0123ABCD0123ABCD0123ABCD' is not 32 lowercase hexadecimal digits"),
    ({"call_id": "knight-x", "attempt": 1}, "call id 'knight-x' is not 32 lowercase hexadecimal digits"),
    ({"call_id": CALL_ID, "attempt": 0}, "attempt 0 is not a whole number from 1"),
    ({"call_id": CALL_ID, "attempt": True}, "attempt True is not a whole number from 1"),
    ({"call_id": CALL_ID}, "attempt None is not a whole number from 1"),
    ({"attempt": 1}, "an attempt, a deadline or a guard's until belongs to a call, and this spec names no call id"),
    ({"call_id": CALL_ID, "attempt": 1, "deadline": datetime(2026, 10, 29, 12, 0)}, "deadline 2026-10-29 12:00:00 is not a time with its time zone"),
    ({"call_id": CALL_ID, "attempt": 1, "deadline": "2026-10-29T12:00:00Z"}, "deadline '2026-10-29T12:00:00Z' is not a time with its time zone"),
    # When a guard drops all traffic is a call's too, and a time with its zone.
    ({"until": datetime(2026, 10, 29, 12, 0, tzinfo=UTC)}, "an attempt, a deadline or a guard's until belongs to a call, and this spec names no call id"),
    ({"call_id": CALL_ID, "attempt": 1, "until": datetime(2026, 10, 29, 12, 0)}, "guard until 2026-10-29 12:00:00 is not a time with its time zone"),
    ({"call_id": CALL_ID, "attempt": 1, "until": 1793277005}, "guard until 1793277005 is not a time with its time zone"),
])
def test_both_backends_refuse_a_spec_whose_call_is_misshapen(backend, change, why):
    # Slice 1.7: the call id, the attempt and the deadline become names and labels a sweep finds containers by, so a
    # spec that carries a malformed one is refused in the same words before anything is asked or started.
    box, log, _ = backend
    spec = container.Isolation(**{"network": "knight-lab", "run_id": "r1", "engagement": "lab-001", "lane": "scout", "allowed": "172.18.0.2", **change})
    with pytest.raises(container.RunError, match=rf"^{re.escape(why)}$"):
        box.run(PROF, ARGV, "knight-nmap:test", spec, name=NAME, stopped=lambda guard_up: log.append(("asked", guard_up)))
    assert log == []



@pytest.mark.parametrize(("change", "why"), [
    ({"call_id": "knight-x", "attempt": 1}, "call id 'knight-x' is not 32 lowercase hexadecimal digits"),
    ({"call_id": CALL_ID, "attempt": 0}, "attempt 0 is not a whole number from 1"),
    ({"attempt": 1}, "an attempt, a deadline or a guard's until belongs to a call, and this spec names no call id"),
    ({"call_id": CALL_ID, "attempt": 1, "deadline": datetime(2026, 10, 29, 12, 0)}, "deadline 2026-10-29 12:00:00 is not a time with its time zone"),
    ({"until": datetime(2026, 10, 29, 12, 0, tzinfo=UTC)}, "an attempt, a deadline or a guard's until belongs to a call, and this spec names no call id"),
])
def test_both_backends_refuse_a_none_spec_whose_call_is_misshapen(backend, change, why):
    # Slice 3.3: a container with no network still carries its call's names and labels, so the call checks run
    # before the none mode's own, in the same words as for a guarded spec.
    box, log, _ = backend
    spec = container.Isolation(**{"network": "none", "run_id": "r1", "engagement": "lab-001", "lane": "scout", "mode": "none", **change})
    with pytest.raises(container.RunError, match=rf"^{re.escape(why)}$"):
        box.run(PROF, ARGV, "knight-nmap:test", spec, name=NAME, stopped=lambda guard_up: log.append(("asked", guard_up)))
    assert log == []

def test_the_fake_labels_a_calls_containers_as_docker_does():
    # Docker labels the tool and its guard with the call (container_argv, guard.start); the fake's containers carry
    # the same labels, so a sweep by call label finds on the fake what it would find on a daemon.
    fake = fakebackend.FakeBackend()
    fake.answers = {"nmap.service_scan": lambda r: b"<nmaprun/>"}
    spec = container.Isolation("knight-lab", "r1", "lab-001", "scout", allowed="172.18.0.2", call_id=CALL_ID, attempt=1, deadline=datetime(2026, 10, 29, 12, 0, tzinfo=UTC))
    fake.run(PROF, ARGV, "knight-nmap:test", spec, name=f"knight-{CALL_ID}-1")
    (run,) = fake.runs
    want = {"knight.call": CALL_ID, "knight.attempt": "1", "knight.deadline": "2026-10-29T12:00:00Z"}
    assert {k: run.tool_box.labels[k] for k in want} == {k: run.guard_box.labels[k] for k in want} == want
    plain = fake.place("lab-001")
    assert not set(want) & set(plain.labels)


def test_both_backends_put_a_lab_lookup_behind_its_guard_in_the_same_order(backend):
    # The lookup now has a guard of its own, so it is asked, guarded and cleaned up exactly as a tool is: the run
    # loop's stops reach it, and its guard is gone before the call's tool guard starts.
    box, log, _ = backend
    spec = container.Isolation("knight-lab", "r1", "lab-001", "scout", allowed=guard.EMBEDDED_RESOLVER, guard_image="knight-guard:test", mode=container.RESOLVE)
    outcome = box.run(PROF, LOOKUP, "knight-nmap:test", spec, name=NAME, timeout=60, stopped=lambda guard_up: log.append(("asked", guard_up)), ran=lambda: log.append(("ran",)))
    assert log == [("asked", False), ("start", f"{NAME}-guard"), ("asked", True), ("start", NAME), ("ran",), ("remove", f"{NAME}-guard")]
    assert outcome.guarded and outcome.stopped is None


# --- The none network mode ------------------------------------------------------------
# Each test below failed before its fix; test_an_isolation_with_no_address_runs_nothing above is its pin, since a
# default spec with no address is still refused.

NONE_SPEC = {"network": "none", "run_id": "r1", "engagement": "lab-001", "lane": "scout", "mode": "none"}


def none_spec(**change):
    return container.Isolation(**{**NONE_SPEC, **change})


def recorded(box, monkeypatch):
    """The docker run command lines Docker hands its bounded reader, kept as they pass; the fake keeps none."""
    cmds = []
    if not isinstance(box, fakebackend.FakeBackend):
        real = container._capture

        def capture(cmd, name, timeout, **kw):
            cmds.append(list(cmd))
            return real(cmd, name, timeout, **kw)

        monkeypatch.setattr(container, "_capture", capture)
    return cmds


@pytest.mark.parametrize("case", ["commits", "refuses", "stopped", "closed"])
def test_both_backends_run_a_none_spec_with_no_guard(backend, monkeypatch, case):
    # ADR 0023 item 1: a `none` container runs with no network at all, so nothing is there for a guard to open and it
    # runs with none. Both backends still ask the stop before and after where the guard would start, check the window,
    # commit and ask once more in a guarded call's order, start and remove no guard, never ask the call's budget for
    # one, and Docker runs the tool on Docker's `none` network. The outcome says no guard came up, so no record names
    # an egress.
    box, log, _ = backend
    cmds = recorded(box, monkeypatch)
    steps = []

    def stopped(guard_up):
        log.append(("asked", guard_up))
        return "drill stop" if case == "stopped" and guard_up else None

    def commit(**_):
        log.append(("commit",))
        return "the chain refused the commit" if case == "refuses" else None

    deadline = datetime(2000, 1, 1, tzinfo=UTC) if case == "closed" else None
    outcome = box.run(
        PROF, ARGV, "knight-nmap:test", none_spec(), name=NAME, stopped=stopped, ran=lambda: log.append(("ran",)), deadline=deadline,
        commit=commit, step=lambda s: steps.append(s) or s,
    )
    full = [("asked", False), ("asked", True), ("commit",), ("asked", True), ("start", NAME), ("ran",)]
    assert steps == [] and not outcome.guarded and not outcome.unstopped
    if case == "commits":
        assert log == full
        assert outcome.stopped is None and outcome.proc.returncode == 0
    elif case == "refuses":
        assert log == full[:3]
        assert outcome.stopped == "the chain refused the commit" and outcome.proc is None and not outcome.closed
    else:
        assert log == full[:2]
        assert outcome.proc is None and outcome.closed is (case == "closed")
    if isinstance(box, fakebackend.FakeBackend):
        (run,) = box.runs
        assert run.guard_box is None and [b.role for b in box.boxes] == (["tool"] if case == "commits" else [])
    else:
        assert len(cmds) == (1 if case == "commits" else 0)
        for cmd in cmds:
            args = dockerargv.args(cmd)
            assert args.count("--network") == 1 and args[args.index("--network") + 1] == "none"


@pytest.mark.parametrize(("change", "why"), [
    ({"allowed": "172.18.0.2"}, "a none spec opens nothing and takes no address, not '172.18.0.2'"),
    ({"port": 443}, "a none spec opens nothing and takes no port"),
    ({"guard_image": "knight-guard:test"}, "a none spec runs no guard and takes no guard image"),
    ({"call_id": CALL_ID, "attempt": 1, "until": datetime(2026, 10, 29, 12, 0, tzinfo=UTC)}, "a none spec runs no guard and takes no guard's until"),
], ids=["address", "port", "guard-image", "until"])
def test_a_none_spec_takes_no_address_port_guard_image_or_until(backend, change, why):
    # A none spec has no guard, so an address, a port, a guard image or a time for the guard to drop its traffic would
    # each say a guard opens something; both backends refuse each in its own words before anything is asked or started.
    box, log, _ = backend
    with pytest.raises(container.RunError, match=rf"^{re.escape(why)}$"):
        box.run(PROF, ARGV, "knight-nmap:test", none_spec(**change), name=NAME, stopped=lambda guard_up: log.append(("asked", guard_up)))
    assert log == []


@pytest.mark.parametrize("network", ["knight-lab", "knight-egress", "bridge", "host", "container:knight-other-guard"])
def test_a_none_spec_on_a_named_network_is_refused(backend, network):
    # A none container is one with no network at all, which is Docker's `none` network; on any other one it would reach
    # whatever that network reaches with no guard in front, so both backends refuse it before anything is asked or started.
    box, log, _ = backend
    with pytest.raises(container.RunError, match=rf"^a none spec runs on Docker's network 'none', with no network at all; not on {re.escape(repr(network))}$"):
        box.run(PROF, ARGV, "knight-nmap:test", none_spec(network=network), name=NAME, stopped=lambda guard_up: log.append(("asked", guard_up)))
    assert log == []


def test_a_none_container_is_found_by_its_labels(backend, monkeypatch):
    # With no guard, a halt's guard drop has nothing to tell, so the tool container itself must carry every label a
    # halt kills by (the engagement and lane) and reconcile removes by (the call): the fake's halt mid tool finds and
    # kills it, and Docker's command line sets each label those filters name.
    box, log, _ = backend
    cmds = recorded(box, monkeypatch)
    spec = none_spec(call_id=CALL_ID, attempt=1, deadline=datetime(2026, 10, 29, 12, 0, tzinfo=UTC))
    want = {"knight.run": "r1", "knight.engagement": "lab-001", "knight.lane": "scout", "knight.call": CALL_ID, "knight.attempt": "1", "knight.deadline": "2026-10-29T12:00:00Z"}
    filters = [*container._labelled("lab-001", "scout"), "--filter", f"label=knight.call={CALL_ID}"]
    if isinstance(box, fakebackend.FakeBackend):
        found = {}

        def halt(run):
            found.update(labelled=box.labelled("lab-001").calls, dropped=box.drop_guards("lab-001"), killed=box.kill("lab-001", "scout"))

        box.on_tool = halt
        outcome = box.run(PROF, ARGV, "knight-nmap:test", spec, name=f"knight-{CALL_ID}-1")
        (run,) = box.runs
        assert {k: run.tool_box.labels[k] for k in want} == want and "knight.role" not in run.tool_box.labels
        assert found == {"labelled": {run.tool_box.id: CALL_ID}, "dropped": [], "killed": [run.tool_box.id]}
        assert outcome.proc.returncode == 137
    else:
        box.run(PROF, ARGV, "knight-nmap:test", spec, name=f"knight-{CALL_ID}-1")
        (cmd,) = cmds
        args = dockerargv.args(cmd)
        labels = dict(args[i + 1].split("=", 1) for i, word in enumerate(args) if word == "--label")
        assert {k: labels[k] for k in want} == want and "knight.role" not in labels
        for value in filters[1::2]:
            key, _, wanted = value.removeprefix("label=").partition("=")
            assert labels[key] == wanted


# --- The gvisor class and the runtime check ---------------------------------------------
# Each test below failed before its fix; test_both_backends_ask_their_daemon_only_for_a_gvisor_spec is also the pin
# that a runc spec costs no docker info.

# Docker's own spelling of a daemon that registers runc and the one runsc entry knight-re provisions.
RUNSC_INFO = {"runc": {"path": "runc"}, "runsc": {"path": "/usr/bin/runsc", "runtimeArgs": ["--platform=systrap"]}}
NO_RUNSC = f"isolation gvisor unavailable: {WHERE} has no runsc runtime registered"
GUARDED_GVISOR = ("isolation gvisor runs only in mode 'none', with no network: a guard's rules live in the network namespace, and a gVisor"
                  " tool's frames and loopback never pass through it, so a gVisor tool behind a guard would be an unguarded tool;"
                  " a {!r} spec is refused (decision 0020, as amended)")
VM = "isolation vm unavailable: Knight runs no virtual machine backend yet, so a call that needs one is refused and never run under a weaker class"


def reports(box, monkeypatch, runtimes, rootless=False):
    """Either backend's daemon registers `runtimes`, in docker info's own shape, and says whether it runs rootless.

    The Docker backend reads them from the docker info it asks, so a test using this asks for real_identity too.
    """
    if isinstance(box, fakebackend.FakeBackend):
        box.runtimes, box.rootless = runtimes, rootless
    else:
        monkeypatch.setattr(subprocess, "Popen", dockerinfo.Info(dockerinfo.reply(options=dockerinfo.ROOTLESS if rootless else None, Runtimes=runtimes)))


def test_both_backends_refuse_gvisor_where_runsc_is_not_registered(backend, real_identity, monkeypatch):
    # The exit sentence: a gvisor call on a host without runsc is refused with "isolation gvisor unavailable". Each
    # backend asks its own daemon and refuses before the stop question, a guard or a container.
    box, log, _ = backend
    reports(box, monkeypatch, {"runc": {"path": "runc"}})
    with pytest.raises(container.RunError, match=rf"^{re.escape(NO_RUNSC)}$"):
        box.run(PROF, ARGV, "knight-nmap:test", none_spec(isolation="gvisor"), name=NAME, stopped=lambda guard_up: log.append(("asked", guard_up)))
    assert log == []


def test_a_runsc_entry_pointing_at_runc_is_refused(backend, real_identity, monkeypatch):
    # The exit sentence: a runsc entry that points at runc would run the call under runc while its record said gvisor,
    # so it fails the call, naming the path the daemon gave.
    box, log, _ = backend
    reports(box, monkeypatch, {"runc": {"path": "runc"}, "runsc": {"path": "/usr/bin/runc"}})
    why = f"isolation gvisor unavailable: {WHERE} registers runsc at '/usr/bin/runc', which is not a runsc binary"
    with pytest.raises(container.RunError, match=rf"^{re.escape(why)}$"):
        box.run(PROF, ARGV, "knight-nmap:test", none_spec(isolation="gvisor"), name=NAME, stopped=lambda guard_up: log.append(("asked", guard_up)))
    assert log == []


def test_both_backends_refuse_gvisor_on_a_rootless_daemon(backend, real_identity, monkeypatch):
    # runsc does not run under a rootless daemon (gVisor issue 12575), whatever its entry says.
    box, log, _ = backend
    reports(box, monkeypatch, RUNSC_INFO, rootless=True)
    why = f"isolation gvisor unavailable: {WHERE} does not report a rootful daemon, and runsc does not run under a rootless one (gVisor issue 12575)"
    with pytest.raises(container.RunError, match=rf"^{re.escape(why)}$"):
        box.run(PROF, ARGV, "knight-nmap:test", none_spec(isolation="gvisor"), name=NAME, stopped=lambda guard_up: log.append(("asked", guard_up)))
    assert log == []


@pytest.mark.parametrize(("fields", "mode"), [
    ({"allowed": "172.18.0.2", "guard_image": "knight-guard:test"}, "guarded"),
    ({"allowed": "172.18.0.2", "call_id": CALL_ID, "attempt": 1}, "guarded"),
    ({}, "guarded"),
    ({"allowed": guard.EMBEDDED_RESOLVER, "mode": "resolve"}, "resolve"),
], ids=["guarded", "guarded-call", "guarded-no-address", "resolve"])
def test_both_backends_refuse_a_guarded_gvisor_spec(backend, real_identity, monkeypatch, fields, mode):
    # Decision 0020: gVisor runs with network none only, since a guard's rules never cover a gVisor tool. A guarded or
    # resolve spec of that class is refused by the class rule itself, on a daemon whose runsc entry is the one knight-re
    # provisions, before its address is read and before anything is asked or started.
    box, log, _ = backend
    reports(box, monkeypatch, RUNSC_INFO)
    spec = container.Isolation("knight-lab", "r1", "lab-001", "scout", isolation="gvisor", **fields)
    with pytest.raises(container.RunError, match=rf"^{re.escape(GUARDED_GVISOR.format(mode))}$"):
        box.run(PROF, ARGV, "knight-nmap:test", spec, name=NAME, stopped=lambda guard_up: log.append(("asked", guard_up)))
    assert log == []


@pytest.mark.parametrize("backend", ["docker"], indirect=True)
def test_docker_refuses_a_guarded_gvisor_spec_the_class_rule_let_through(backend, real_identity, monkeypatch):
    # Should the class rule ever let a guarded gvisor spec through, Docker.run still refuses it before the tool's docker
    # run: with no runtime named it would run under runc behind the guard, a weaker class in silence, which
    # class_refusal promises never happens (decision 0020, as amended).
    box, log, _ = backend
    reports(box, monkeypatch, RUNSC_INFO)
    monkeypatch.setattr(container, "class_refusal", lambda isolation, mode: None)
    cmds = recorded(box, monkeypatch)
    spec = container.Isolation("knight-lab", "r1", "lab-001", "scout", allowed="172.18.0.2", guard_image="knight-guard:test", isolation="gvisor")
    with pytest.raises(container.RunError, match=rf"^{re.escape(container.UNGUARDED_GVISOR)}$"):
        box.run(PROF, ARGV, "knight-nmap:test", spec, name=NAME)
    assert cmds == [] and log == [("start", f"{NAME}-guard"), ("remove", f"{NAME}-guard")]


@pytest.mark.parametrize(("change", "why"), [
    ({"network": "knight-lab", "mode": "guarded", "allowed": "172.18.0.2", "call_id": "knight-x", "attempt": 1}, "call id 'knight-x' is not 32 lowercase hexadecimal digits"),
    ({"call_id": "knight-x", "attempt": 1}, "call id 'knight-x' is not 32 lowercase hexadecimal digits"),
    ({"attempt": 1}, "an attempt, a deadline or a guard's until belongs to a call, and this spec names no call id"),
    ({"network": "bridge"}, "a none spec runs on Docker's network 'none', with no network at all; not on 'bridge'"),
    ({"allowed": "172.18.0.2"}, "a none spec opens nothing and takes no address, not '172.18.0.2'"),
    ({"guard_image": "knight-guard:test"}, "a none spec runs no guard and takes no guard image"),
], ids=["guarded-call", "none-call", "none-attempt", "none-network", "none-address", "none-guard-image"])
def test_a_gvisor_spec_meets_the_call_checks_first_and_the_none_checks_after_its_class(backend, change, why):
    # The check order: a misshapen call is refused in its own words first, whatever the class, and a gvisor none spec
    # still meets every none check. All of them come before the backend asks its daemon about runsc, which this test
    # daemon does not register, so a check moved after the runtime judge would answer with that refusal instead.
    box, log, _ = backend
    with pytest.raises(container.RunError, match=rf"^{re.escape(why)}$"):
        box.run(PROF, ARGV, "knight-nmap:test", none_spec(isolation="gvisor", **change), name=NAME, stopped=lambda guard_up: log.append(("asked", guard_up)))
    assert log == []


def test_docker_passes_runtime_runsc_for_gvisor_only(backend, real_identity, monkeypatch):
    # A gvisor spec runs under runsc, named after --cpus, so every other argv stays byte for byte what it was; a runc
    # spec names no runtime (map section 8 item 15), so the parity golden's argv holds. The fake keeps the class.
    box, _, _ = backend
    reports(box, monkeypatch, RUNSC_INFO)
    cmds = recorded(box, monkeypatch)
    specs = [none_spec(isolation="gvisor"), none_spec(), none_spec(isolation="runc"), GUARDED]
    for spec in specs:
        outcome = box.run(PROF, ARGV, "knight-nmap:test", spec, name=NAME)
        assert outcome.proc.returncode == 0
    if isinstance(box, fakebackend.FakeBackend):
        assert [r.isolation.isolation for r in box.runs] == ["gvisor", "runc", "runc", "runc"]
        assert [r.guard_box is None for r in box.runs] == [True, True, True, False]
        return
    gvisor, plain, runc, guarded = (dockerargv.args(cmd) for cmd in cmds)
    at = gvisor.index("--cpus")
    assert gvisor[at : at + 4] == ["--cpus", "1", "--runtime", "runsc"] and gvisor.count("--runtime") == 1
    assert gvisor[: at + 2] + gvisor[at + 4 :] == plain == runc
    assert "--runtime" not in guarded and "--runtime" not in plain
    want = container_argv_words(daemons.lanes(), runtime=None)
    assert container_argv_words(daemons.lanes()) == want and "--runtime" not in want
    # runsc runs only with no network (test_container_argv_refuses_runsc_with_any_network_but_none), so its words are
    # read on network none.
    bare = container_argv_words(daemons.lanes(), network=container.NONE)
    assert container_argv_words(daemons.lanes(), network=container.NONE, runtime="runsc") == [
        *bare[: bare.index("--cpus") + 2], "--runtime", "runsc", *bare[bare.index("--cpus") + 2 :],
    ]


def container_argv_words(daemon, network=f"container:{NAME}-guard", **runtime):
    """container_argv for one nmap call, guarded unless `network` says otherwise, past the daemon's name, with `runtime` given or left out."""
    return dockerargv.args(container.container_argv(PROF, ARGV, network, NAME, "r1", "lab-001", "scout", "knight-nmap:test", daemon=daemon, **runtime))


def test_the_gvisor_refusal_names_the_structural_reason():
    # Decision 0020, as amended: a guarded or resolve gvisor spec is refused because a guard's rules live in the
    # network namespace and a gVisor tool's frames and loopback never pass through it. The refusal names that reason in
    # the decision's own words, and only the text moved: a none spec and every runc spec are still not refused.
    for mode in (container.GUARDED, container.RESOLVE):
        assert container.class_refusal("gvisor", mode) == GUARDED_GVISOR.format(mode)
    assert container.class_refusal("gvisor", container.NONE) is None
    assert all(container.class_refusal("runc", mode) is None for mode in (container.GUARDED, container.RESOLVE, container.NONE))
    decision = (Path(__file__).resolve().parents[1] / "docs" / "decisions" / "0020-knight-re-confined-vm.md").read_text(encoding="utf-8")
    assert "a gVisor tool behind a guard would be an unguarded tool" in decision


@pytest.mark.parametrize("network", [f"container:{NAME}-guard", "knight-lab", "bridge", "host", "default", ""])
def test_container_argv_refuses_runsc_with_any_network_but_none(network):
    # A second stop under the class rule: whatever spec reached it, container_argv never builds a runsc run on a
    # network, since a gVisor tool behind a guard would be an unguarded tool. On network none it builds as before, and
    # a runc call (no runtime) on a guard's network is untouched.
    why = (f"runtime 'runsc' runs only on network 'none': a guard's rules live in the network namespace, and a gVisor tool's"
           f" frames and loopback never pass through it, so a gVisor tool behind a guard would be an unguarded tool;"
           f" network {network!r} is refused (decision 0020, as amended)")
    with pytest.raises(container.RunError, match=rf"^{re.escape(why)}$"):
        container_argv_words(daemons.lanes(), network=network, runtime="runsc")
    words = container_argv_words(daemons.lanes(), network=container.NONE, runtime="runsc")
    assert words[words.index("--network") + 1] == "none" and words[words.index("--runtime") + 1] == "runsc"
    assert "--runtime" not in container_argv_words(daemons.lanes(), network=network)


@pytest.mark.parametrize("isolation", ["kata", "", "GVISOR", "runsc", None, 1])
@pytest.mark.parametrize("spec", ["guarded", "none"])
def test_an_isolation_class_outside_the_known_classes_is_refused(backend, isolation, spec):
    # A class Knight does not know is never run as runc: both backends refuse it before anything is asked or started.
    box, log, _ = backend
    run_spec = GUARDED if spec == "guarded" else none_spec()
    why = f"isolation class {isolation!r} is not one of 'runc', 'gvisor', 'vm'"
    with pytest.raises(container.RunError, match=rf"^{re.escape(why)}$"):
        box.run(PROF, ARGV, "knight-nmap:test", replace(run_spec, isolation=isolation), name=NAME, stopped=lambda guard_up: log.append(("asked", guard_up)))
    assert log == []


@pytest.mark.parametrize("spec", ["guarded", "none"])
def test_vm_is_refused_as_unavailable(backend, spec):
    # vm parses in a profile, and no backend runs one yet, so a vm spec is refused, never run under runc.
    box, log, _ = backend
    run_spec = replace(GUARDED if spec == "guarded" else none_spec(), isolation="vm")
    with pytest.raises(container.RunError, match=rf"^{re.escape(VM)}$"):
        box.run(PROF, ARGV, "knight-nmap:test", run_spec, name=NAME, stopped=lambda guard_up: log.append(("asked", guard_up)))
    assert log == []


def test_both_backends_ask_their_daemon_only_for_a_gvisor_spec(backend, real_identity, monkeypatch):
    # A direct backend call is judged too (the live runsc test makes one), by the backend's own docker info, before
    # the stop question; a runc spec, guarded or none, costs no docker info at all.
    box, log, _ = backend
    reports(box, monkeypatch, RUNSC_INFO)
    real = type(box).identity
    monkeypatch.setattr(type(box), "identity", lambda self: log.append(("identity",)) or real(self))

    def stopped(guard_up):
        log.append(("asked", guard_up))

    for spec in (GUARDED, none_spec(), none_spec(isolation="runc")):
        box.run(PROF, ARGV, "knight-nmap:test", spec, name=NAME, stopped=stopped)
    assert ("identity",) not in log
    log.clear()
    box.run(PROF, ARGV, "knight-nmap:test", none_spec(isolation="gvisor"), name=NAME, stopped=stopped)
    assert log[:2] == [("identity",), ("asked", False)] and log.count(("identity",)) == 1


# Every runtime a daemon reports, in docker info's own shape, with what Knight keeps of each: only a name, a path and
# arguments already clean, never a cleaned copy that could pass for another value, and no argument list past its cap.
REPORTED = {
    "runc": {"path": "runc", "status": {"org.opencontainers.runtime-spec.features": "{}"}},
    "runsc": {"path": "/usr/bin/runsc", "runtimeArgs": ["--platform=systrap", "--debug-log=/tmp/x\x1b[31m"]},
    "crun": {"path": "/usr/bin/crun‮", "runtimeArgs": None},
    "kata": "not an entry",
    "many": {"path": "/usr/bin/many", "runtimeArgs": ["--x"] * 33},
    "odd": {"path": 7, "runtimeArgs": "--network=host"},
    "bad name!": {"path": "/usr/bin/bad"},
}
KEPT = {
    "runc": {"path": "runc", "args": []},
    "runsc": {"path": "/usr/bin/runsc", "args": ["--platform=systrap", None]},
    "crun": {"path": None, "args": []},
    "kata": {"path": None, "args": []},
    "many": {"path": "/usr/bin/many", "args": None},
    "odd": {"path": None, "args": None},
}


def test_both_backends_report_runtimes_in_identity(backend, real_identity, monkeypatch):
    # The runtime judge reads each registered runtime's path and arguments from identity, the sixth key, and a daemon VM
    # root controls answers there, so both backends keep only what Knight would print, read the same way.
    box, _, _ = backend
    reports(box, monkeypatch, REPORTED)
    if not isinstance(box, fakebackend.FakeBackend):
        monkeypatch.setattr(subprocess, "Popen", dockerinfo.Info(dockerinfo.reply("test-daemon", Runtimes=REPORTED)))
    assert box.identity() == {"name": "test", "host": dockerinfo.HOST, "id": "test-daemon", "rootless": False, "version": "28.5.1", "runtimes": KEPT, "desktop": False}
    # The fake's own daemon registers runc alone, as a host with no gVisor does.
    assert fakebackend.FakeBackend().identity()["runtimes"] == {"runc": {"path": "runc", "args": []}}


# --- The image ids a run record carries ---------------------------------------------


def test_both_backends_answer_image_id(backend, monkeypatch):
    # A run record names each image by the id its daemon gives it before the run (map section 8 item 14): the id
    # for an image the daemon has, None for one it lacks. Docker asks its own daemon, by its host flag: here one other
    # than the lanes daemon, so an id asked of any other daemon is seen.
    box, _, _ = backend
    have, lacked, odd = "knight-nmap:test", "example.test/check@sha256:" + "a" * 64, "knight-odd:test"
    found = "sha256:" + "c" * 64
    asked = []
    if isinstance(box, fakebackend.FakeBackend):
        box.image_ids = {have: found, lacked: None, odd: "latest"}
    else:
        other = "unix:///knight-test/other.sock"
        box = container.Docker(daemons.Daemon("other", other))

        def inspect(cmd, **kwargs):
            asked.append(cmd)
            assert cmd[:3] == ["/usr/bin/docker", "--host", other], cmd
            assert dockerargv.args(cmd)[:-1] == ["image", "inspect", "--format", "{{.Id}}"], cmd
            if cmd[-1] in (have, odd):
                return subprocess.CompletedProcess(cmd, 0, f"{found if cmd[-1] == have else 'latest'}\n", "")
            return subprocess.CompletedProcess(cmd, 1, "", f"Error response from daemon: No such image: {cmd[-1]}\n")

        monkeypatch.setattr(subprocess, "run", inspect)
    assert box.image_id(have) == found
    assert box.image_id(lacked) is None
    # An id that is not one is refused, never recorded as one or as None.
    with pytest.raises(images.ImageError, match=r"^the Docker daemon gave knight-odd:test the id 'latest', which is not sha256:<64 hexadecimal characters>$"):
        box.image_id(odd)
    if not isinstance(box, fakebackend.FakeBackend):
        assert [c[-1] for c in asked] == [have, lacked, odd]
    # The fake's default id is made from the name, the same each time and different for each image.
    fake = fakebackend.FakeBackend()
    assert fake.image_id(have) == fake.image_id(have) == fakebackend.fake_image_id(have) != fake.image_id(lacked)
    assert re.fullmatch(r"sha256:[0-9a-f]{64}", fake.image_id(have))


# --- A kill or a guard drop on a daemon that does not answer -------------------------
# Each test below failed before its fix.


def test_both_backends_refuse_a_kill_and_a_guard_drop_when_their_daemon_does_not_answer(backend, real_drop_all, monkeypatch):
    # Docker read a docker ps that failed as an empty list, so a halt that reached no daemon killed nothing and said
    # it killed nothing. Both backends now refuse a kill and a guard drop on a daemon that does not answer, alike.
    box, _, _ = backend
    if isinstance(box, fakebackend.FakeBackend):
        box.down = CANNOT
    def down(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 1, "", f"{CANNOT}\n")

    monkeypatch.setattr(container.subprocess, "run", down)
    monkeypatch.setattr(subprocess, "Popen", dockercli.popen_from(down))
    for step in (lambda: box.kill("lab-001"), lambda: box.drop_guards("lab-001")):
        with pytest.raises(daemons.DaemonError, match=rf"^{re.escape(WHERE)} did not answer: {re.escape(CANNOT)}$"):
            step()


# --- The lab's subnets, a kill by name, and the daemon each command reaches ------
# Each test below failed before its fix.

OTHER = daemons.Daemon("other", "unix:///knight-test/other.sock")


class Inspect:
    """subprocess.Popen for `docker network inspect` of `network`: `out`, `err` and `code` are its answer, and `hang` makes it never finish."""

    def __init__(self, out: bytes = b"", err: bytes = b"", code: int = 0, hang: bool = False, network: str = "knight-lab") -> None:
        self.out, self.err, self.code, self.hang, self.network = out, err, code, hang, network
        self.calls: list[list[str]] = []
        self.processes: list[dockerinfo.Process] = []

    def __call__(self, cmd, **kwargs):
        if dockerargv.args(cmd)[:3] != ["network", "inspect", self.network]:
            pytest.fail(f"the network inspect fake answers docker network inspect {self.network}, not {list(cmd)!r}")
        self.calls.append(list(cmd))
        proc = dockerinfo.Process(list(cmd), self.out, self.err, self.code, self.hang)
        self.processes.append(proc)
        return proc


@pytest.mark.parametrize(("answer", "why"), [
    (Inspect(err=f"{CANNOT}\n".encode(), code=1), f"did not answer: {CANNOT}"),
    (Inspect(hang=True), "did not answer: docker network inspect did not finish in 10 seconds"),
    (Inspect(b"172.18.0.1/16 "), "gave the lab network a subnet Knight cannot read: '172.18.0.1/16'"),
    (Inspect(b"not-a-subnet "), "gave the lab network a subnet Knight cannot read: 'not-a-subnet'"),
], ids=["down", "hang", "host-bits", "garbage"])
def test_a_daemon_that_cannot_name_the_labs_subnets_is_refused(monkeypatch, answer, why):
    # Any failure read as "no lab network", so the run loop sent a lab address to the egress bridge, where its packets
    # left by the Docker host's default route for whatever holds that address on the operator's network; a hang held
    # the call with no record, and a subnet with host bits set raised ValueError out of run.execute.
    monkeypatch.setattr(subprocess, "Popen", answer)
    monkeypatch.setattr(shutil, "which", lambda cmd, *a, **k: "/usr/bin/docker" if cmd == "docker" else REAL_WHICH(cmd, *a, **k))
    with pytest.raises(daemons.DaemonError, match=rf"^{re.escape(WHERE)} {re.escape(why)}$"):
        container.Docker(daemons.lanes()).lab_subnets()


@pytest.mark.parametrize(("answer", "subnets"), [
    (Inspect(err=b"Error response from daemon: network knight-lab not found\n", code=1), []),
    (Inspect(err=b"Error: No such network: knight-lab\n", code=1), []),
    (Inspect(b"172.18.0.0/16 fd00:18::/64 "), ["172.18.0.0/16", "fd00:18::/64"]),
    (Inspect(b""), []),
], ids=["not-found", "no-such-network", "two-subnets", "no-config"])
def test_only_dockers_own_words_for_a_missing_lab_network_mean_no_lab(monkeypatch, answer, subnets):
    # A pin beside the refusals above: with no lab network up there is no lab address, and a call to an address goes
    # to the egress bridge as before; both spellings Docker has used for a missing network count.
    monkeypatch.setattr(subprocess, "Popen", answer)
    monkeypatch.setattr(shutil, "which", lambda cmd, *a, **k: "/usr/bin/docker" if cmd == "docker" else REAL_WHICH(cmd, *a, **k))
    assert [str(n) for n in container.Docker(daemons.lanes()).lab_subnets()] == subnets
    assert answer.calls[0][:3] == ["/usr/bin/docker", "--host", dockerinfo.HOST]


def test_both_backends_refuse_a_lab_network_they_cannot_read_in_the_same_words(backend, monkeypatch):
    # The pipeline suite and the run loop's tests run on the fake, so it refuses as Docker does now, not with the empty
    # list both used to give.
    box, _, _ = backend
    monkeypatch.setattr(subprocess, "Popen", Inspect(err=f"{CANNOT}\n".encode(), code=1))
    if isinstance(box, fakebackend.FakeBackend):
        box.lab_down = CANNOT
    with pytest.raises(daemons.DaemonError, match=rf"^{re.escape(WHERE)} did not answer: {re.escape(CANNOT)}$"):
        box.lab_subnets()


# --- The gateway the lab network reports, in both families -----------------
# Each test below failed before its fix.

LAB_CONFIG = (b'[{"Subnet":"172.18.0.0/16","Gateway":"172.18.0.254"},'
              b'{"Subnet":"fd7c:25d:384a:1::/64","IPRange":"fd7c:25d:384a:1::100/120","Gateway":"fd7c:25d:384a:1::100"}]\n')


@pytest.mark.parametrize(("answer", "gateways"), [
    (Inspect(LAB_CONFIG), [("172.18.0.0/16", "172.18.0.254"), ("fd7c:25d:384a:1::/64", "fd7c:25d:384a:1::100")]),
    (Inspect(b'[{"Subnet":"172.18.0.0/16","Gateway":""},{"Subnet":"fd7c:25d:384a:1::/64"}]\n'), [("172.18.0.0/16", None), ("fd7c:25d:384a:1::/64", None)]),
    (Inspect(b"null\n"), []),
    (Inspect(err=b"Error response from daemon: network knight-lab not found\n", code=1), []),
], ids=["reported", "none-reported", "no-config", "not-found"])
def test_docker_reads_the_gateway_the_lab_network_reports_for_each_subnet(monkeypatch, answer, gateways):
    # The lab gateway check took each lab subnet's first address for its gateway, while Docker gives an IPv6 network
    # with an ip_range and no named gateway the first free address of that range (::100 for the lab's). The gateway
    # is now read as the daemon reports it, beside its subnet, and None where it reports none.
    monkeypatch.setattr(subprocess, "Popen", answer)
    monkeypatch.setattr(shutil, "which", lambda cmd, *a, **k: "/usr/bin/docker" if cmd == "docker" else REAL_WHICH(cmd, *a, **k))
    found = container.Docker(daemons.lanes()).lab_gateways()
    assert [(str(n), None if g is None else str(g)) for n, g in found] == gateways
    assert dockerargv.args(answer.calls[0]) == ["network", "inspect", "knight-lab", "--format", "{{json .IPAM.Config}}"]


@pytest.mark.parametrize(("answer", "why"), [
    (Inspect(err=f"{CANNOT}\n".encode(), code=1), f"did not answer: {CANNOT}"),
    (Inspect(hang=True), "did not answer: docker network inspect did not finish in 10 seconds"),
    (Inspect(b"not json\n"), "gave the lab network an address configuration Knight cannot read"),
    (Inspect(b'{"Subnet":"172.18.0.0/16"}\n'), "gave the lab network an address configuration Knight cannot read"),
    (Inspect(b'[{"Gateway":"172.18.0.1"}]\n'), "gave the lab network an address configuration Knight cannot read"),
    (Inspect(b'[{"Subnet":"172.18.0.1/16","Gateway":"172.18.0.1"}]\n'), "gave the lab network a subnet Knight cannot read: '172.18.0.1/16'"),
    (Inspect(b'[{"Subnet":"172.18.0.0/16","Gateway":"172.18.0.1/16"}]\n'), "gave the lab network a gateway Knight cannot read: '172.18.0.1/16'"),
    (Inspect(b'[{"Subnet":"172.18.0.0/16","Gateway":7}]\n'), "gave the lab network a gateway Knight cannot read: '7'"),
], ids=["down", "hang", "not-json", "not-list", "no-subnet", "host-bits", "gateway-prefix", "gateway-not-text"])
def test_a_daemon_that_cannot_name_the_labs_gateways_is_refused(monkeypatch, answer, why):
    # What Knight cannot read places no gateway, so it raises, and the run loop refuses the call on it.
    monkeypatch.setattr(subprocess, "Popen", answer)
    monkeypatch.setattr(shutil, "which", lambda cmd, *a, **k: "/usr/bin/docker" if cmd == "docker" else REAL_WHICH(cmd, *a, **k))
    with pytest.raises(daemons.DaemonError, match=rf"^{re.escape(WHERE)} {re.escape(why)}$"):
        container.Docker(daemons.lanes()).lab_gateways()


def test_both_backends_name_each_lab_subnets_gateway(backend, monkeypatch):
    # The run loop's tests run on the fake, so it reports the lab's gateways as Docker does, and fails as Docker does.
    box, _, _ = backend
    monkeypatch.setattr(subprocess, "Popen", Inspect(LAB_CONFIG))
    if isinstance(box, fakebackend.FakeBackend):
        box.subnets = [ipaddress.ip_network("172.18.0.0/16"), ipaddress.ip_network("fd7c:25d:384a:1::/64")]
        box.gateways = {"172.18.0.0/16": "172.18.0.254", "fd7c:25d:384a:1::/64": "fd7c:25d:384a:1::100"}
    assert [(str(n), str(g)) for n, g in box.lab_gateways()] == [("172.18.0.0/16", "172.18.0.254"), ("fd7c:25d:384a:1::/64", "fd7c:25d:384a:1::100")]
    monkeypatch.setattr(subprocess, "Popen", Inspect(err=f"{CANNOT}\n".encode(), code=1))
    if isinstance(box, fakebackend.FakeBackend):
        box.lab_down = CANNOT
    with pytest.raises(daemons.DaemonError, match=rf"^{re.escape(WHERE)} did not answer: {re.escape(CANNOT)}$"):
        box.lab_gateways()


def other_daemon(
    monkeypatch, out: bytes = b"<nmaprun/>", hang: bool = False, kill: str = "ok", listed: bytes | None = b"", state: bytes | None = None, inspect: str = "ok",
    rm: str = "ok", code: int = 0, raises: BaseException | None = None,
):
    """container.Docker on a daemon that is not the lanes daemon, with guard.start and guard.stop logging the daemon each was given.

    `kill` is how the daemon answers the kill by name: "ok" (exit 0), "hang" (past its time limit), "refused" (exit 1)
    or "oserror" (the docker command line cannot run). `listed` is what a docker ps for that name then prints, None
    for a docker ps that hangs too. `code` is the exit the tool's docker run gives, and `raises`, when set, is raised
    by its docker run in place of a reply. `state` is what docker inspect prints for the container's State, a clean
    record of `code` when None; `inspect` is how that inspect ends: "ok", "refused" (exit 1), "hang", "oserror" or
    "interrupt" (KeyboardInterrupt). `rm` is how docker rm ends: "ok", "refused" (exit 1) or "gone" (exit 1, no such
    container).
    """
    log = []
    monkeypatch.setattr(shutil, "which", lambda cmd, *a, **k: "/usr/bin/docker" if cmd == "docker" else REAL_WHICH(cmd, *a, **k))
    monkeypatch.setattr(guard, "start", lambda *a, daemon, **k: log.append(("start", a[2], daemon.host)) or a[2])
    monkeypatch.setattr(guard, "stop", lambda name, *, daemon: log.append(("remove", name, daemon.host)))

    def popen(cmd, **kwargs):
        if dockerargv.sub(cmd) == "ps":
            log.append(("ps", cmd[:3], dockerargv.args(cmd)))
            return dockerinfo.Process(list(cmd), listed or b"", b"", 0, listed is None)
        if dockerargv.sub(cmd) == "inspect":
            log.append(("inspect", cmd[:3], dockerargv.args(cmd)))
            if inspect == "oserror":
                raise PermissionError(13, "Permission denied")
            if inspect == "interrupt":
                raise KeyboardInterrupt
            if inspect == "refused":
                return dockerinfo.Process(list(cmd), b"", b"Error: No such object: knight-contract\n", 1, False)
            return dockerinfo.Process(list(cmd), dockerinfo.state(code) if state is None else state, b"", 0, inspect == "hang")
        if dockerargv.sub(cmd) == "rm":
            log.append(("rm", cmd[:3], dockerargv.args(cmd)))
            if rm == "ok":
                return dockerinfo.Process(list(cmd), b"knight-contract\n", b"", 0, False)
            said = b"Error response from daemon: No such container: knight-contract\n" if rm == "gone" else b"Error response from daemon: cannot remove container\n"
            return dockerinfo.Process(list(cmd), b"", said, 1, False)
        log.append(("run", cmd[:3]))
        if raises is not None:
            raise raises
        # A wrapped tool's docker run asks for a stdin pipe, which its feed writes.
        return dockerinfo.Process(list(cmd), out, b"", code, hang, stdin=kwargs.get("stdin"))

    def run(cmd, **kwargs):
        if kwargs.get("timeout") is None:
            pytest.fail(f"the kill by name ran with no time limit: {cmd!r}")
        # Its reply is never read, so a daemon that answers a kill with gigabytes costs Knight nothing.
        if kwargs.get("stdout") is not subprocess.DEVNULL or kwargs.get("stderr") is not subprocess.DEVNULL or kwargs.get("capture_output"):
            pytest.fail(f"the kill by name kept its reply: {kwargs!r}")
        log.append(("kill", cmd[:3], dockerargv.args(cmd)))
        if kill == "hang":
            raise subprocess.TimeoutExpired(cmd, kwargs["timeout"])
        if kill == "oserror":
            raise PermissionError(13, "Permission denied")
        return subprocess.CompletedProcess(cmd, 1 if kill == "refused" else 0, None, None)

    monkeypatch.setattr(subprocess, "Popen", popen)
    monkeypatch.setattr(subprocess, "run", run)
    return container.Docker(OTHER), log


@pytest.mark.parametrize("why", ["timeout", "cap"])
def test_every_command_of_a_run_goes_to_the_daemon_its_backend_was_built_on(monkeypatch, why):
    # Every Docker in the run loop's tests was built on the lanes daemon, so a kill rebuilt from daemons.lanes(), or a
    # guard started there, sent the same argv and passed. On a daemon of its own, the guard's start and removal, the
    # tool and the kill at its timeout or for output over the cap all name that daemon, and the kill has a time limit.
    # The profile is unwrapped, since a 10 byte cap leaves no room for a member and its framing.
    monkeypatch.setattr(container, "MAX_OUTPUT", 10)
    box, log = other_daemon(monkeypatch, out=b"x" * 64 if why == "cap" else b"", hang=why == "timeout")
    if why == "timeout":
        with pytest.raises(container.RunError, match="did not finish in 7 seconds and was killed"):
            box.run(UNWRAPPED, ARGV, "knight-nmap:test", GUARDED, name=NAME, timeout=7)
    else:
        assert len(box.run(UNWRAPPED, ARGV, "knight-nmap:test", GUARDED, name=NAME, timeout=7).proc.stdout) == 11
    host = ["/usr/bin/docker", "--host", OTHER.host]
    # The container's removal follows on that daemon too, after the read of its State when the tool returned.
    after = [RM] if why == "timeout" else [INSPECT, RM]
    assert log == [("start", f"{NAME}-guard", OTHER.host), ("run", host), ("kill", host, ["kill", NAME]), *after, ("remove", f"{NAME}-guard", OTHER.host)]


def test_a_guard_that_cannot_be_removed_after_a_finished_tool_keeps_its_output(monkeypatch):
    # guard.stop now gives up on a stalled daemon with a GuardError, and it runs in Docker.run's finally, once the
    # guard is up and the tool may have run. Let out as it is, run and osint would record a refusal, which says nothing
    # reached the network. (NEW-1.6-3) a tool that finished keeps its output, and the outcome is
    # marked unstopped with the removal's failure in `cleanup`; until then this pinned an UnstoppedError.
    box, _ = other_daemon(monkeypatch)

    def stuck(name, *, daemon):
        raise guard.GuardError(f"egress guard {name} may not have been removed: docker rm did not finish in 60 seconds")

    monkeypatch.setattr(guard, "stop", stuck)
    outcome = box.run(PROF, ARGV, "knight-nmap:test", GUARDED, name=NAME, timeout=7)
    assert outcome.proc is not None and outcome.proc.returncode == 0 and outcome.stopped is None
    assert outcome.guarded and outcome.unstopped and outcome.seconds is not None
    assert outcome.cleanup == f"egress guard {NAME}-guard may not have been removed: docker rm did not finish in 60 seconds"


# --- A kill or a removal Knight could not confirm is never recorded as done ---------
# Each test below failed before its fix, except where it says it is a pin.

# A docker ps reply past the cap that holds no word shaped like a container id: 12 letters a line.
NO_IDS = b"notacontainr\n" * (daemons.MAX_PS // 13 + 10)


@pytest.mark.parametrize(("kill", "listed", "why"), [
    ("hang", b"0123456789ab\n", f"docker kill did not finish in {container.KILL_SECONDS} seconds, and docker ps still lists it"),
    ("hang", None, f"docker kill did not finish in {container.KILL_SECONDS} seconds, and the Docker daemon other at {OTHER.host} did not answer: docker ps did not finish in {daemons.PS_SECONDS} seconds"),
    ("refused", b"0123456789ab\n", "docker kill exited with 1, and docker ps still lists it"),
    ("oserror", b"0123456789ab\n", "docker kill could not run: [Errno 13] Permission denied, and docker ps still lists it"),
    # A listing cut at the cap may leave the container out past the
    # cut, so it confirms nothing. It fails with `listed.more` taken out of _kill's check.
    ("refused", NO_IDS, "docker kill exited with 1, and docker ps still lists it"),
], ids=["kill-hangs", "kill-and-ps-hang", "kill-refused", "no-command-line", "kill-refused-listing-cut"])
def test_a_timeout_kill_the_daemon_does_not_confirm_says_the_tool_may_still_run(monkeypatch, kill, listed, why):
    # The kill at the timeout swallowed its own timeout and its exit code, so a daemon that stalled on it left the tool
    # running while the call was recorded "killed" and its `call` entry closed the start a halt tracks the daemon by.
    box, log = other_daemon(monkeypatch, hang=True, kill=kill, listed=listed)
    with pytest.raises(container.UnstoppedError) as raised:
        box.run(PROF, ARGV, "knight-nmap:test", GUARDED, name=NAME, timeout=7)
    assert str(raised.value) == f"tool did not finish in 7 seconds and Knight could not confirm its kill: {why}; its container {NAME} may still run"
    # Still Knight's timeout in the record, and the guard is still removed.
    assert isinstance(raised.value.__cause__, subprocess.TimeoutExpired) and raised.value.ran is True
    host = ["/usr/bin/docker", "--host", OTHER.host]
    assert log == [
        ("start", f"{NAME}-guard", OTHER.host), ("run", host), ("kill", host, ["kill", NAME]),
        ("ps", host, ["ps", "-q", "--filter", f"name=^/?{NAME}$"]), RM, ("remove", f"{NAME}-guard", OTHER.host),
    ]


def test_a_timeout_kill_that_fails_because_the_container_is_gone_counts_as_killed(monkeypatch):
    # A pin beside the test above: a container that exited on its own at its timeout is gone when the kill comes, so
    # docker kill fails; docker ps no longer lists it, which confirms it stopped.
    box, log = other_daemon(monkeypatch, hang=True, kill="refused", listed=b"")
    with pytest.raises(container.RunError, match=r"^tool did not finish in 7 seconds and was killed$") as raised:
        box.run(PROF, ARGV, "knight-nmap:test", GUARDED, name=NAME, timeout=7)
    assert not isinstance(raised.value, container.UnstoppedError)


# --- Docker's record of a memory kill, read before the container is removed ---------------------
# Each test below failed before its fix. The container ran with --rm, so Docker removed it, and its State with it,
# the moment it exited: nothing could read whether the daemon saw an out-of-memory kill in it, and a tool whose child
# the kernel killed for memory while it exited 0 read as a clean success.

HOST = ["/usr/bin/docker", "--host", OTHER.host]
INSPECT = ("inspect", HOST, ["inspect", "--format", "{{json .State}}", "--", NAME])
RM = ("rm", HOST, ["rm", "-f", "--", NAME])


def test_a_tool_container_is_no_longer_started_with_rm():
    cmd = container.container_argv(UNWRAPPED, ARGV, "container:g", NAME, "r1", "lab-001", "scout", "knight-nmap:test", daemon=OTHER)
    assert "--rm" not in cmd
    # The log driver still follows run, which scripts/check_repo.py holds every docker run to.
    assert dockerargv.args(cmd)[:3] == ["run", "--log-driver", "none"]


def test_a_finished_tool_has_its_state_read_and_then_its_container_removed_on_its_own_daemon(monkeypatch):
    box, log = other_daemon(monkeypatch)
    outcome = box.run(UNWRAPPED, ARGV, "knight-nmap:test", GUARDED, name=NAME, timeout=7)
    assert log == [("start", f"{NAME}-guard", OTHER.host), ("run", HOST), INSPECT, RM, ("remove", f"{NAME}-guard", OTHER.host)]
    assert outcome.memory == container.MemoryRecord(False)
    assert outcome.proc.returncode == 0 and not outcome.unstopped and outcome.cleanup is None


@pytest.mark.parametrize(("code", "oom"), [(137, True), (0, True), (3, True), (137, False)], ids=["case-a", "case-b", "case-c", "137-clean"])
def test_the_record_says_what_docker_recorded_beside_the_exit_the_run_gave(monkeypatch, code, oom):
    box, log = other_daemon(monkeypatch, code=code, state=dockerinfo.state(code, oom=oom))
    outcome = box.run(UNWRAPPED, ARGV, "knight-nmap:test", GUARDED, name=NAME, timeout=7)
    assert outcome.proc.returncode == code and outcome.memory == container.MemoryRecord(oom)
    assert log[2:4] == [INSPECT, RM]


@pytest.mark.parametrize(("inspect", "state", "why"), [
    ("refused", None, "docker inspect exited with 1"),
    ("hang", None, "docker inspect did not finish in {seconds} seconds"),
    ("oserror", None, "docker inspect could not run: [Errno 13] Permission denied"),
    ("ok", b"not json", "docker inspect did not print JSON"),
    ("ok", b"[]", "docker inspect did not print a State object"),
    ("ok", b'{"Status":"exited","ExitCode":0}', "the State names no OOMKilled true or false"),
    ("ok", b'{"Status":"exited","OOMKilled":"false","ExitCode":0}', "the State names no OOMKilled true or false"),
    # The State's own value is never quoted: the daemon's words do not reach a record (knight-re's daemon is not trusted).
    ("ok", dockerinfo.state(3), "the State's exit code is not the 0 docker run gave"),
    ("ok", b'{"Status":"exited","OOMKilled":false,"ExitCode":false}', "the State's exit code is not the 0 docker run gave"),
    ("ok", b'{"Status":"exited","OOMKilled":false}', "the State's exit code is not the 0 docker run gave"),
    # A State past the cap: read here from the module, so the parameters hold no name the module may lack.
    ("ok", "over-cap", "docker inspect wrote more than {cap} bytes"),
], ids=["inspect-fails", "inspect-hangs", "no-command-line", "not-json", "not-an-object", "field-missing", "field-not-bool", "exit-mismatch",
        "exit-not-int", "exit-missing", "over-cap"])
def test_a_record_knight_cannot_read_is_unreadable_and_the_container_is_still_removed(monkeypatch, inspect, state, why):
    seconds, cap = getattr(container, "INSPECT_SECONDS", None), getattr(container, "MAX_STATE", 0)
    # Far past the cap, so a reader that kept more than MAX_STATE + 1 bytes would never cut it.
    box, log = other_daemon(monkeypatch, inspect=inspect, state=b" " * (cap * 4) if state == "over-cap" else state)
    # The inspect's own time limit and size limits, and the process it ran, as the bounded reader was handed them.
    bounds, procs = [], []
    real_bounded, fake_popen = daemons.bounded, subprocess.Popen

    def bounded(cmd, timeout, limits, over, env, **kw):
        if dockerargv.sub(cmd) == "inspect":
            bounds.append((timeout, limits))
        return real_bounded(cmd, timeout, limits, over, env, **kw)

    def popen(cmd, **kwargs):
        proc = fake_popen(cmd, **kwargs)
        if dockerargv.sub(cmd) == "inspect":
            procs.append(proc)
        return proc

    monkeypatch.setattr(daemons, "bounded", bounded)
    monkeypatch.setattr(subprocess, "Popen", popen)
    outcome = box.run(UNWRAPPED, ARGV, "knight-nmap:test", GUARDED, name=NAME, timeout=7)
    assert log[-3:] == [INSPECT, RM, ("remove", f"{NAME}-guard", OTHER.host)]
    assert outcome.memory == container.MemoryRecord(None, why.format(seconds=seconds, cap=cap))
    assert not outcome.unstopped
    # A pin: the inspect has a short time limit of its own, never the tool's 7 seconds, and reads at
    # most one byte past MAX_STATE, so a daemon that stalls or answers at length never holds the call.
    assert bounds == [(container.INSPECT_SECONDS, (container.MAX_STATE + 1, container.MAX_STATE))]
    if inspect == "hang":
        (proc,) = procs
        assert proc.waited == container.INSPECT_SECONDS and proc.killed
    if state == "over-cap":
        # The reader cut the reply at its cap: the inspect was killed, not read to its end.
        (proc,) = procs
        assert proc.killed


def test_a_runsc_shaped_clean_record_reads_as_a_runc_one():
    # The reader judges the record and never the runtime: a clean gVisor container is never refused for being one.
    done = subprocess.CompletedProcess([], 0, b"", b"")
    for runtime in ("runc", "runsc"):
        reply = subprocess.CompletedProcess([], 0, dockerinfo.state(0, runtime=runtime), b"")
        assert container.memory_record(reply, done.returncode) == container.MemoryRecord(False)


@pytest.mark.parametrize("path", ["timeout", "kill-unconfirmed", "keyboard-interrupt", "system-exit", "run-oserror", "inspect-interrupt"])
def test_the_container_is_removed_on_every_path_out_of_its_run(monkeypatch, path):
    # docker rm -f runs in a finally around the capture and the inspect, so a tool killed at its timeout, a run that
    # raised, and Knight itself interrupted all leave no container behind once the daemon confirms the removal.
    raises = {"keyboard-interrupt": KeyboardInterrupt(), "system-exit": SystemExit(3), "run-oserror": PermissionError(13, "Permission denied")}.get(path)
    box, log = other_daemon(
        monkeypatch, hang=path in ("timeout", "kill-unconfirmed"), kill="hang" if path == "kill-unconfirmed" else "ok", listed=b"0123456789ab\n",
        raises=raises, inspect="interrupt" if path == "inspect-interrupt" else "ok",
    )
    expected = {
        "timeout": container.RunError, "kill-unconfirmed": container.UnstoppedError, "keyboard-interrupt": KeyboardInterrupt, "system-exit": SystemExit,
        "run-oserror": PermissionError, "inspect-interrupt": KeyboardInterrupt,
    }[path]
    with pytest.raises(expected):
        box.run(UNWRAPPED, ARGV, "knight-nmap:test", GUARDED, name=NAME, timeout=7)
    # Only a capture that returned has its State read; every path removes the container, and then the guard.
    assert (INSPECT in log) is (path == "inspect-interrupt")
    assert log[-2:] == [RM, ("remove", f"{NAME}-guard", OTHER.host)]


@pytest.mark.parametrize(("rm", "left"), [("refused", True), ("gone", False)])
def test_a_removal_the_daemon_does_not_confirm_marks_the_call_unstopped(monkeypatch, rm, left):
    # A container whose removal failed may still stand with the call's labels on it; the call is marked unstopped, as
    # for a guard, so the chain keeps its start open until knight reconcile removes it. One already gone is removed.
    box, log = other_daemon(monkeypatch, rm=rm)
    outcome = box.run(UNWRAPPED, ARGV, "knight-nmap:test", GUARDED, name=NAME, timeout=7)
    # The removal was sent, after the State read, so the "gone" case is answered by the daemon's own
    # No such container and not by a removal that never ran.
    assert log[2:4] == [INSPECT, RM]
    assert outcome.memory == container.MemoryRecord(False) and outcome.proc.returncode == 0
    assert outcome.unstopped is left
    assert outcome.cleanup == (f"container {NAME} may not have been removed: Error response from daemon: cannot remove container" if left else None)


def test_both_backends_say_a_hung_tool_whose_kill_is_not_confirmed_may_still_run(backend):
    # The fake killed every hung tool, so the run loop's tests could never see a kill Docker did not confirm.
    box, log, switch = backend
    switch()
    switch.kill_unconfirmed()
    with pytest.raises(container.UnstoppedError, match=rf"^tool did not finish in 7 seconds and Knight could not confirm its kill: {re.escape(UNCONFIRMED)}; its container {NAME} may still run$") as raised:
        box.run(PROF, ARGV, "knight-nmap:test", GUARDED, name=NAME, timeout=7, stopped=lambda guard_up: None)
    assert isinstance(raised.value.__cause__, subprocess.TimeoutExpired)
    assert log == [("start", f"{NAME}-guard"), ("start", NAME), ("kill_name", NAME), ("remove", f"{NAME}-guard")]


def test_both_backends_keep_a_stop_that_came_before_the_tool_when_its_guard_cannot_be_removed(backend):
    # A raise in Docker.run's finally replaced the stop it was returning, so a call a halt stopped before its tool
    # started was recorded as a harness failure, as if its tool had run. The stop stands, with the guard's fate added.
    box, log, switch = backend
    switch.remove_fails("docker rm did not finish in 60 seconds")
    outcome = box.run(PROF, ARGV, "knight-nmap:test", GUARDED, name=NAME, stopped=lambda guard_up: "drill stop" if guard_up else None)
    assert outcome.stopped == f"drill stop; egress guard {NAME}-guard may not have been removed: docker rm did not finish in 60 seconds"
    assert outcome.guarded and outcome.unstopped and outcome.proc is None
    assert log == [("start", f"{NAME}-guard"), ("remove", f"{NAME}-guard")]


def test_both_backends_keep_a_timeout_as_knights_when_its_guard_cannot_be_removed(backend):
    # The new RunError's cause was the GuardError, so a tool that hit its timeout was recorded as a harness failure and
    # its timeout's reason was lost.
    box, log, switch = backend
    switch()
    switch.remove_fails("docker rm did not finish in 60 seconds")
    with pytest.raises(container.UnstoppedError) as raised:
        box.run(PROF, ARGV, "knight-nmap:test", GUARDED, name=NAME, timeout=7, stopped=lambda guard_up: None)
    assert str(raised.value) == f"tool did not finish in 7 seconds and was killed; egress guard {NAME}-guard may not have been removed: docker rm did not finish in 60 seconds"
    assert isinstance(raised.value.__cause__, subprocess.TimeoutExpired)


def test_both_backends_keep_the_output_of_a_tool_whose_guard_cannot_be_removed_after_it(backend):
    # Pinned on both backends: the tool finished, so its output stands, and the outcome is marked unstopped with the
    # removal's failure in `cleanup`, so the call's start stays open. This once pinned an UnstoppedError
    # that dropped the output.
    box, log, switch = backend
    switch.remove_fails("docker rm did not finish in 60 seconds")
    outcome = box.run(PROF, ARGV, "knight-nmap:test", GUARDED, name=NAME, stopped=lambda guard_up: None)
    assert outcome.proc is not None and outcome.stopped is None and outcome.guarded and outcome.unstopped
    assert outcome.cleanup == f"egress guard {NAME}-guard may not have been removed: docker rm did not finish in 60 seconds"
    assert log == [("start", f"{NAME}-guard"), ("start", NAME), ("remove", f"{NAME}-guard")]


def test_the_lab_subnets_time_limit_reaches_the_docker_command_line(monkeypatch):
    # A pin: the hang case above builds its text from NETWORK_SECONDS, so a lab_subnets that passed no limit to the
    # bounded reader, or a reader that dropped it, stayed green. The limit is read where the process is waited on.
    answer = Inspect(hang=True)
    monkeypatch.setattr(subprocess, "Popen", answer)
    monkeypatch.setattr(shutil, "which", lambda cmd, *a, **k: "/usr/bin/docker" if cmd == "docker" else REAL_WHICH(cmd, *a, **k))
    with pytest.raises(daemons.DaemonError, match="did not finish in 10 seconds"):
        container.Docker(daemons.lanes()).lab_subnets()
    assert [p.waited for p in answer.processes] == [container.NETWORK_SECONDS]


# The lanes daemon as conftest names it, behind the docker command line fake.
TEST_HOST = dockerinfo.HOST


def engine_at_the_cap(monkeypatch, count: int, ids_per_reply: int = 3, **quirks):
    """A daemon running `count` containers of lab-001, whose docker ps replies are cut after `ids_per_reply` ids."""
    engine = dockercli.Engine(TEST_HOST, "test-daemon", **quirks)
    docker = dockercli.DockerCLI(engine).install(monkeypatch)
    ids = [engine.start(engagement="lab-001", lane="scout", run="r1") for _ in range(count)]
    # Ids as docker ps -q prints them, 13 bytes each, and the start of one more.
    monkeypatch.setattr(daemons, "MAX_PS", ids_per_reply * 13 + 5)
    return engine, docker, ids


def subs(docker, sub):
    return [dockerargv.args(c) for c in docker.argvs if dockerargv.sub(c) == sub]


def test_a_kill_that_fails_while_the_listing_is_cut_goes_on_to_the_containers_past_the_cut(monkeypatch):
    # One container exits between the docker ps and its batch's kill, so that docker kill fails as a whole. Docker.kill
    # treated every doubted id as running while the relisting was cut and gave up at once: the containers the first
    # cut reply left out were never told to die, and a lane stop sweeps once.
    engine, docker, ids = engine_at_the_cap(monkeypatch, 10)
    real = docker.popen
    listed = []

    def exits_after_first_ps(cmd, **kwargs):
        proc = real(cmd, **kwargs)
        if dockerargv.sub(cmd) == "ps" and not listed:
            listed.append(cmd)
            engine.running.pop(ids[1])
        return proc

    monkeypatch.setattr(subprocess, "Popen", exits_after_first_ps)
    killed = container.Docker(daemons.lanes()).kill("lab-001")
    assert engine.running == {} and sorted(killed) == sorted(ids)
    assert len(subs(docker, "ps")) == 4 and [len(k) - 2 for k in subs(docker, "kill")] == [3, 3, 3, 1]


def test_a_container_whose_kill_failed_stays_in_doubt_while_a_cut_listing_leaves_it_out(monkeypatch):
    # The rule the test above leans on: an id a failed kill named, missing from a listing cut at the cap, may run past
    # the cut, so it is never counted killed until a whole listing leaves it out, while the kill goes on to the rest.
    # This daemon lists the containers its kill refused last, as a daemon VM root controls may.
    engine, docker, ids = engine_at_the_cap(monkeypatch, 6, kill_fails="Error response from daemon: permission denied")
    real = docker.popen

    def refused_listed_last(cmd, **kwargs):
        proc = real(cmd, **kwargs)
        if dockerargv.sub(cmd) == "kill":
            named = [a for a in dockerargv.args(cmd)[1:] if a != "--"]
            for cid in [c for c in named if c in engine.running]:
                engine.running[cid] = engine.running.pop(cid)
            # Only the first kill is refused; the rest take.
            engine.kill_fails = None
        return proc

    monkeypatch.setattr(subprocess, "Popen", refused_listed_last)
    with pytest.raises(daemons.UnconfirmedError) as raised:
        container.Docker(daemons.lanes()).kill("lab-001")
    assert sorted(engine.running) == sorted(ids[:3]) and raised.value.left == ids[:3] and raised.value.done == ids[3:]
    assert str(raised.value).startswith(f"the Docker daemon test at {TEST_HOST} did not kill {', '.join(ids[:3])}: Error response from daemon: permission denied")


def test_a_cut_listing_that_never_shrinks_is_unconfirmed_after_the_rounds_that_ran(monkeypatch):
    # A daemon that keeps listing the same cut reply after a kill that exits 0 was said to have been listed and killed
    # four times when it was killed once, and the ids it still listed were cut to MAX_IDS without a word.
    engine, docker, ids = engine_at_the_cap(monkeypatch, 5, kill_lies=True)
    monkeypatch.setattr(daemons, "MAX_IDS", 2)
    with pytest.raises(daemons.UnconfirmedError) as raised:
        container.Docker(daemons.lanes()).kill("lab-001")
    assert len(subs(docker, "ps")) == 2 and len(subs(docker, "kill")) == 2
    assert raised.value.done == [] and raised.value.left == ids[:2]
    assert str(raised.value) == (
        f"the Docker daemon test at {TEST_HOST} still listed 3 containers, the first 2 of them {ids[0]}, {ids[1]}; listed more running "
        f"containers than the {daemons.MAX_PS} bytes of docker ps Knight reads, after 2 listings and 1 round of kills"
    )


def test_a_daemon_that_lists_more_than_the_rounds_can_kill_is_unconfirmed(monkeypatch):
    # Rounds spent with containers still listed: what was killed is kept, what is listed is unconfirmed, and the
    # message counts the rounds that ran. A return here would read a daemon still running containers as stopped.
    engine, docker, ids = engine_at_the_cap(monkeypatch, 20)
    with pytest.raises(daemons.UnconfirmedError) as raised:
        container.Docker(daemons.lanes()).kill("lab-001")
    assert raised.value.done == ids[:12] and raised.value.left == ids[12:15] and len(engine.running) == 8
    assert str(raised.value) == (
        f"the Docker daemon test at {TEST_HOST} still listed {', '.join(ids[12:15])}; listed more running containers than the "
        f"{daemons.MAX_PS} bytes of docker ps Knight reads, after 5 listings and 4 rounds of kills"
    )


def test_a_kill_that_cannot_list_again_after_a_cut_reply_is_unconfirmed(monkeypatch):
    # A pin: the ids read were killed, and the daemon went down before it could list the rest.
    engine, docker, ids = engine_at_the_cap(monkeypatch, 5)
    real = docker.popen

    def down_after_the_kill(cmd, **kwargs):
        if dockerargv.sub(cmd) == "ps" and subs(docker, "kill"):
            engine.up = False
        return real(cmd, **kwargs)

    monkeypatch.setattr(subprocess, "Popen", down_after_the_kill)
    with pytest.raises(daemons.UnconfirmedError, match=r"listed more running containers than the 44 bytes of docker ps Knight reads, and listing them again failed: .*did not answer") as raised:
        container.Docker(daemons.lanes()).kill("lab-001")
    assert raised.value.done == ids[:3] and raised.value.left == []


def test_a_failed_kill_that_cannot_list_again_names_what_it_did_not_kill(monkeypatch):
    # A pin: a kill the daemon refused, then a daemon that does not answer the docker ps that would show what runs.
    engine, docker, ids = engine_at_the_cap(monkeypatch, 2, ids_per_reply=5, kill_fails="Error response from daemon: permission denied")
    real = docker.popen

    def down_after_the_kill(cmd, **kwargs):
        if dockerargv.sub(cmd) == "ps" and subs(docker, "kill"):
            engine.up = False
        return real(cmd, **kwargs)

    monkeypatch.setattr(subprocess, "Popen", down_after_the_kill)
    with pytest.raises(daemons.UnconfirmedError, match=rf"^the Docker daemon test at {re.escape(TEST_HOST)} did not kill {ids[0]}, {ids[1]}: Error response from daemon: permission denied; listing them again: ") as raised:
        container.Docker(daemons.lanes()).kill("lab-001")
    assert raised.value.done == [] and raised.value.left == ids


def test_a_cut_listing_holding_no_container_id_is_never_read_as_a_daemon_running_nothing(monkeypatch, real_drop_all):
    # The deleted byte cap assertion, restored: running() returns no id with `more` set, and Docker.kill returned [] as a
    # confirmed sweep with no kill sent, while drop_all raised. A knight-re guest could pad its reply so, and a halt
    # would close the work recorded there and exit 0.
    flood = []

    def popen(cmd, **kwargs):
        if dockerargv.sub(cmd) != "ps":
            pytest.fail(f"nothing but docker ps should run: {cmd!r}")
        proc = dockerinfo.Process(list(cmd), NO_IDS, b"", 0, False)
        flood.append(proc)
        return proc

    monkeypatch.setattr(shutil, "which", lambda cmd, *a, **k: "/usr/bin/docker" if cmd == "docker" else REAL_WHICH(cmd, *a, **k))
    monkeypatch.setattr(subprocess, "Popen", popen)
    listed = daemons.running(daemons.lanes(), "--filter", "label=knight.engagement=lab-001")
    assert list(listed) == [] and listed.more is True
    with pytest.raises(daemons.UnconfirmedError) as raised:
        container.Docker(daemons.lanes()).kill("lab-001")
    assert raised.value.done == [] and raised.value.left == []
    assert str(raised.value) == (
        f"the Docker daemon test at {TEST_HOST} listed more running containers than the {daemons.MAX_PS} bytes of docker ps Knight reads, "
        "with no container id in what it read, after 1 listing and 0 rounds of kills"
    )
    # The guard drop reads the same reply the same way.
    with pytest.raises(daemons.UnconfirmedError) as raised:
        guard.drop_all("lab-001", daemon=daemons.lanes())
    assert raised.value.done == [] and all(p.killed for p in flood)


# --- A guard removal the daemon refuses keeps the call unstopped ------
# Each test below failed before its fix, except where it says it is a pin.

REFUSED_RM = "Error response from daemon: cannot remove container: permission denied"


def refused_removal(monkeypatch, listed: bytes) -> list[list[str]]:
    """container.Docker's run on the lanes daemon with the real guard.stop: the tool exits 0, the daemon refuses the
    guard's `docker rm -f` with exit 1, and a docker ps for the guard's name prints `listed`. Returns the docker commands sent."""
    sent = []
    monkeypatch.setattr(shutil, "which", lambda cmd, *a, **k: "/usr/bin/docker" if cmd == "docker" else REAL_WHICH(cmd, *a, **k))
    monkeypatch.setattr(guard, "start", lambda *a, **k: a[2])
    monkeypatch.setattr(container, "_capture", lambda cmd, name, timeout, **_: subprocess.CompletedProcess(cmd, 0, b"<nmaprun/>", b""))

    def run(cmd, **kwargs):
        if cmd[0] != "/usr/bin/docker":
            return REAL_RUN(cmd, **kwargs)
        sent.append(dockerargv.args(cmd))
        if dockerargv.args(cmd) != ["rm", "-f", f"{NAME}-guard"]:
            pytest.fail(f"only the guard's removal goes through subprocess.run here, not {cmd!r}")
        return subprocess.CompletedProcess(cmd, 1, "", f"{REFUSED_RM}\n")

    def popen(cmd, **kwargs):
        # The tool container's State read and removal, which this guard test does not count.
        answered = dockerinfo.after_run(list(cmd))
        if answered is not None:
            return answered
        sent.append(dockerargv.args(cmd))
        if dockerargv.sub(cmd) != "ps":
            pytest.fail(f"only the docker ps that checks the removal goes through Popen here, not {cmd!r}")
        return dockerinfo.Process(list(cmd), listed, b"", 0, False)

    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(subprocess, "Popen", popen)
    return sent


def test_a_guard_removal_the_daemon_refuses_marks_the_run_unstopped(monkeypatch):
    # guard.stop dropped the exit code of `docker rm -f`, so Docker._remove returned None for a removal the daemon
    # refused and the run ended as done: no UnstoppedError, no `unstopped` on the record, and the call entry closed the
    # start a halt dials the daemon by, while the guard could still stand open to the call's address.
    # (NEW-1.6-3) the finished tool keeps its output and the removal's failure is the outcome's `cleanup`.
    sent = refused_removal(monkeypatch, b"0123456789ab\n")
    outcome = container.Docker(daemons.lanes()).run(PROF, ARGV, "knight-nmap:test", GUARDED, name=NAME, timeout=7)
    assert outcome.proc is not None and outcome.proc.returncode == 0 and outcome.unstopped
    assert outcome.cleanup == f"egress guard {NAME}-guard may not have been removed: docker rm exited with 1, and docker ps still lists it"
    assert sent == [["rm", "-f", f"{NAME}-guard"], ["ps", "-q", "--filter", f"name=^/?{NAME}-guard$"]]


def test_a_refused_guard_removal_docker_ps_no_longer_lists_ends_the_run_as_done(monkeypatch):
    # A pin beside the test above: a guard gone by the time its `rm -f` came is confirmed gone by docker ps.
    refused_removal(monkeypatch, b"")
    outcome = container.Docker(daemons.lanes()).run(PROF, ARGV, "knight-nmap:test", GUARDED, name=NAME, timeout=7)
    assert outcome.proc.returncode == 0 and not outcome.unstopped


# --- Knight's own egress network, read for the screen of a name off the lab ---------------
# Each test below failed before its fix.


@pytest.mark.parametrize(("answer", "subnets"), [
    (Inspect(b"172.19.0.0/16 ", network="knight-egress"), ["172.19.0.0/16"]),
    # A network still missing once Docker was asked to create it refuses (below), so no "not found" case.
    (Inspect(b"172.19.0.0/16 fd00:19::/64 ", network="knight-egress"), ["172.19.0.0/16", "fd00:19::/64"]),
], ids=["one-subnet", "two-subnets"])
def test_both_backends_name_the_egress_networks_subnets(backend, monkeypatch, answer, subnets):
    # An answer inside knight-egress reaches the bridge's gateway, the daemon host itself, so the screen of a name off
    # the lab reads that network's subnets on the call's own daemon, as it reads the lab's.
    box, _, _ = backend
    monkeypatch.setattr(subprocess, "Popen", answer)
    if isinstance(box, fakebackend.FakeBackend):
        box.egress = [ipaddress.ip_network(s) for s in subnets]
    else:
        # Docker makes the network exist before it reads it (below); here only the read is under test.
        monkeypatch.setattr(guard, "ensure_egress_network", lambda *, daemon: None)
    assert [str(n) for n in box.egress_subnets()] == subnets


# --- The egress network exists before the screen reads it --------------------------
# Each test below failed before its fix.


class EgressDaemon:
    """A daemon with no knight-egress until `docker network create` makes one, with the subnet Docker would pick from its
    free pools then. `run` answers the guard's inspect and create (guard._docker), `popen` the bounded subnet read.
    With `create_fails` every create exits 1 and the network never exists: the one with --ipv6 in the daemon's words
    for a network it will not give IPv6, the IPv4 only one for spent pools. With `other_failure` the one with --ipv6
    fails for spent pools too."""

    MISSING = "Error response from daemon: network knight-egress not found\n"
    NO_POOL = "Error response from daemon: all predefined address pools have been fully subnetted\n"
    NO_V6_POOL = "Error response from daemon: could not find an available, non-overlapping IPv6 address pool among the defaults to assign to the network\n"

    def __init__(self, hang: bool = False, create_fails: bool = False, other_failure: bool = False) -> None:
        self.created, self.hang, self.create_fails, self.other_failure = False, hang, create_fails, other_failure
        self.asked: list[str] = []

    def run(self, cmd, **kwargs):
        args = dockerargv.args(cmd)
        if self.hang:
            raise subprocess.TimeoutExpired(cmd, kwargs.get("timeout"))
        if args[:3] == ["network", "inspect", "knight-egress"]:
            self.asked.append("inspect")
            return subprocess.CompletedProcess(cmd, 0 if self.created else 1, "[]" if self.created else "", "" if self.created else self.MISSING)
        if args[:2] == ["network", "create"] and args[-1] == "knight-egress":
            # 3.7a PR2: the guard asks for both families first and, refused, for IPv4 alone under the fallback label.
            self.asked.append(" ".join(args[2:-1]) or "create")
            if self.create_fails or self.other_failure:
                v6_said = self.NO_POOL if self.other_failure else self.NO_V6_POOL
                return subprocess.CompletedProcess(cmd, 1, "", v6_said if "--ipv6" in args else self.NO_POOL)
            self.created = True
            return subprocess.CompletedProcess(cmd, 0, "0123abcd\n", "")
        pytest.fail(f"the egress daemon fake answers the network's inspect and create, not {list(cmd)!r}")

    def popen(self, cmd, **kwargs):
        if dockerargv.args(cmd)[:3] != ["network", "inspect", "knight-egress"]:
            pytest.fail(f"the egress daemon fake reads knight-egress's subnets, not {list(cmd)!r}")
        self.asked.append("subnets")
        if self.created:
            return dockerinfo.Process(list(cmd), b"172.18.0.0/16 ", b"", 0, False)
        return dockerinfo.Process(list(cmd), b"", self.MISSING.encode(), 1, False)


def test_the_egress_network_exists_before_its_subnets_are_read(monkeypatch):
    # The guard creates knight-egress only after the claim, and Docker gives a new network the next free pool then. Read
    # before that, the network had no subnet, so the screen passed an answer inside the one the guard was about to
    # create, its gateway on the Docker host included.
    daemon = EgressDaemon()
    monkeypatch.setattr(shutil, "which", lambda cmd, *a, **k: "/usr/bin/docker" if cmd == "docker" else REAL_WHICH(cmd, *a, **k))
    monkeypatch.setattr(subprocess, "run", daemon.run)
    monkeypatch.setattr(subprocess, "Popen", daemon.popen)
    assert [str(n) for n in container.Docker(daemons.lanes()).egress_subnets()] == ["172.18.0.0/16"]
    assert daemon.asked == ["inspect", "--ipv6", "subnets"]
    # A daemon that cannot say whether the network exists is one that does not answer, and the screen refuses on it.
    monkeypatch.setattr(subprocess, "run", EgressDaemon(hang=True).run)
    with pytest.raises(daemons.DaemonError, match=rf"^{re.escape(WHERE)} did not answer: cannot tell whether 'knight-egress' exists: docker network inspect did not finish in 60 seconds$"):
        container.Docker(daemons.lanes()).egress_subnets()


def test_an_egress_create_that_fails_for_another_reason_refuses_the_screen_in_the_daemons_words(monkeypatch):
    # Failed before its fix: an --ipv6 create that failed for any reason was followed by an
    # IPv4 only create under the fallback label. Only the daemon's refusal of IPv6 is now; spent pools leave the network
    # missing and the screen refuses in the daemon's words, before any subnet read.
    daemon = EgressDaemon(other_failure=True)
    monkeypatch.setattr(shutil, "which", lambda cmd, *a, **k: "/usr/bin/docker" if cmd == "docker" else REAL_WHICH(cmd, *a, **k))
    monkeypatch.setattr(subprocess, "run", daemon.run)
    monkeypatch.setattr(subprocess, "Popen", daemon.popen)
    said = f"{WHERE} did not answer: cannot create 'knight-egress': {EgressDaemon.NO_POOL.strip()}"
    with pytest.raises(daemons.DaemonError, match=rf"^{re.escape(said)}$"):
        container.Docker(daemons.lanes()).egress_subnets()
    assert daemon.asked == ["inspect", "--ipv6", "inspect"]


def test_both_backends_say_whether_the_egress_network_carries_the_fallback_label(backend, monkeypatch):
    # Failed before its fix: nothing read the label, so a family 6 refusal on a labelled IPv4
    # only knight-egress could not say why it stays IPv4 only or how to clear it. Docker reads it on its own daemon, and
    # a read that fails is the daemon not answering.
    box, _, _ = backend
    seen = []

    def labelled(*, daemon):
        seen.append(daemon)
        return True

    monkeypatch.setattr(guard, "egress_fallback", labelled)
    if isinstance(box, fakebackend.FakeBackend):
        assert box.egress_fallback() is False
        box.egress_labelled = True
    assert box.egress_fallback() is True
    if isinstance(box, fakebackend.FakeBackend):
        return
    assert seen == [box.daemon]

    def unread(*, daemon):
        raise guard.GuardError("cannot read the labels of 'knight-egress': docker network inspect did not finish in 60 seconds")

    monkeypatch.setattr(guard, "egress_fallback", unread)
    with pytest.raises(daemons.DaemonError, match=rf"^{re.escape(WHERE)} did not answer: cannot read the labels of 'knight-egress'"):
        box.egress_fallback()


# --- An egress network the daemon did not create ---------------------------------
# Each test below failed before its fix.


def test_an_egress_network_the_daemon_did_not_create_refuses_the_screen(monkeypatch):
    # guard.ensure_egress_network ignores a create that exits non-zero, and the subnet read takes Docker's "not found"
    # for no subnets, so the screen read no egress network at all and passed an answer inside the subnet Docker gives
    # the network when the guard's own create succeeds after the claim, its gateway on the Docker host included.
    daemon = EgressDaemon(create_fails=True)
    monkeypatch.setattr(shutil, "which", lambda cmd, *a, **k: "/usr/bin/docker" if cmd == "docker" else REAL_WHICH(cmd, *a, **k))
    monkeypatch.setattr(subprocess, "run", daemon.run)
    monkeypatch.setattr(subprocess, "Popen", daemon.popen)
    missing = f"{WHERE} has no 'knight-egress' network after Knight asked it to create one, so the subnet Docker will give it cannot be read"
    with pytest.raises(daemons.DaemonError, match=rf"^{re.escape(missing)}$"):
        container.Docker(daemons.lanes()).egress_subnets()
    assert daemon.asked == ["inspect", "--ipv6", "--label knight.egress=ipv4-only", "subnets"]
    # The screen refuses an answer in 172.16.0.0/12, which the scope lists, since it cannot read Knight's own networks.
    four = authorize.Family(["172.18.0.1"], ["172.18.0.1"], "172.18.0.1", "validated", "picked", connected=True)
    found = authorize.TargetAddress("172.18.0.1", None, None, families={4: four}, name="app.example.test", answered=True)
    scope = {"targets": ["app.example.test", "172.16.0.0/12"], "excluded": [], "flagged_decoys": []}
    assert authorize.screen(found, scope, lambda: authorize.own_networks(daemons.lanes())) == (f"cannot check 'app.example.test' against Knight's own networks: {missing}", False)


# --- A name off the lab is never looked up in a container ----------------------------------
# Each test below failed before its fix.


def test_the_fake_fails_a_list_scan_on_any_network_but_the_lab():
    # Names off the lab are looked up by the harness over DNS over HTTPS, so a list scan on another network, even in
    # guarded mode, means the run loop took a path it must not; the fake fails the test there instead of answering.
    fake = fakebackend.FakeBackend(default_address="203.0.113.7")
    spec = container.Isolation("knight-egress", "r1", "lab-001", "scout", allowed="203.0.113.7", guard_image="knight-guard:test")
    with pytest.raises(pytest.fail.Exception, match="looked up over DNS over HTTPS"):
        fake.run(PROF, PROF.resolve_argv("app.example.test"), "knight-nmap:test", spec, name=NAME, stopped=lambda guard_up: None)
    assert fake.events == []


# --- Docker.kill_call against the docker command line, as knight reconcile reaches it ---
# Every reconcile unit test reached FakeBackend's own kill_call; these run the production one behind the docker
# command line fake, so the listing, the rounds of docker rm -f and the final listing are each held by a test.

CALL_A, CALL_B = "a" * 32, "b" * 32


def call_engine(monkeypatch):
    """A daemon with call A's tool running and its guard created, call B's tool running, and one container with no call."""
    engine = dockercli.Engine(TEST_HOST, "test-daemon")
    docker = dockercli.DockerCLI(engine).install(monkeypatch)
    a = [engine.start(engagement="lab-001", call=CALL_A), engine.create(engagement="lab-001", call=CALL_A)]
    b = engine.start(engagement="lab-001", call=CALL_B)
    loose = engine.start(engagement="lab-001")
    return engine, docker, a, b, loose


def test_kill_call_removes_every_container_of_its_call_in_any_state_and_lists_again_before_it_returns(monkeypatch):
    engine, docker, a, b, loose = call_engine(monkeypatch)
    assert container.Docker(daemons.lanes()).kill_call(CALL_A) == a
    assert engine.removed == a and sorted(engine.running) == sorted([b, loose]) and engine.created == {}
    listing = ["ps", "-a", "--format", dockercli.CALL_FORMAT, "--filter", f"label=knight.call={CALL_A}"]
    # One listing, one docker rm -f of what it named after `--`, and the listing that confirms none is left.
    assert [dockerargv.args(c) for c in docker.argvs] == [listing, ["rm", "-f", "--", *a], listing]


def test_kill_call_on_a_call_with_no_container_lists_once_and_removes_nothing(monkeypatch):
    engine, docker, a, b, loose = call_engine(monkeypatch)
    assert container.Docker(daemons.lanes()).kill_call("c" * 32) == []
    assert [dockerargv.sub(c) for c in docker.argvs] == ["ps"] and engine.removed == []


def test_kill_call_whose_docker_rm_fails_is_unconfirmed_naming_what_went_and_what_stays(monkeypatch):
    engine, docker, a, b, loose = call_engine(monkeypatch)
    engine.rm_stuck[a[1]] = "Error response from daemon: permission denied"
    with pytest.raises(daemons.UnconfirmedError) as raised:
        container.Docker(daemons.lanes()).kill_call(CALL_A)
    assert raised.value.done == [a[0]] and raised.value.left == [a[1]] and a[1] in engine.created
    assert str(raised.value) == (
        f"the Docker daemon test at {TEST_HOST} still listed {a[1]} of call {CALL_A} after {daemons.ROUNDS} rounds of docker rm -f: "
        "Error response from daemon: permission denied"
    )
    # Every round listed again and tried again; the last listing is the one that still named it.
    assert [dockerargv.sub(c) for c in docker.argvs] == ["ps", "rm"] * daemons.ROUNDS + ["ps"]


def test_kill_call_whose_docker_rm_exits_0_while_the_container_stays_is_unconfirmed(monkeypatch):
    # A docker rm -f that says it removed a container is not believed until a listing leaves it out.
    engine, docker, a, b, loose = call_engine(monkeypatch)
    engine.rm_stuck[a[0]] = None
    with pytest.raises(daemons.UnconfirmedError) as raised:
        container.Docker(daemons.lanes()).kill_call(CALL_A)
    assert raised.value.done == [a[1]] and raised.value.left == [a[0]] and a[0] in engine.running
    assert str(raised.value) == f"the Docker daemon test at {TEST_HOST} still listed {a[0]} of call {CALL_A} after {daemons.ROUNDS} rounds of docker rm -f"


@pytest.mark.parametrize("call_id", ["", "A" * 32, "a" * 31, f"{'a' * 31}=", "--all"])
def test_kill_call_refuses_a_call_id_run_execute_never_mints_before_any_docker_command(monkeypatch, call_id):
    engine, docker, a, b, loose = call_engine(monkeypatch)
    with pytest.raises(container.RunError, match="is not one run.execute mints"):
        container.Docker(daemons.lanes()).kill_call(call_id)
    assert docker.argvs == []


# --- A wrapped call --------------------------------------------------------------
# A call whose profile declares `output` and whose spec is not a resolve lookup runs under the in-image wrapper: the
# container starts with stdin open and the wrapper as its entrypoint, and the harness sends the control header and
# heartbeats on that stdin. Every other call keeps its argv byte for byte.

WRAPPED = profile.Profile({**PROF.data, "output": {"scan.xml": {"max_bytes": 1024}}})


def fed(monkeypatch, out: bytes):
    """daemons.bounded as Docker.run reaches it: each call kept with its feed, which runs at once with the process ended."""
    calls = []

    real = daemons.bounded

    def bounded(cmd, timeout, limits, over, env, **kw):
        if dockerargv.sub(cmd) != "run":
            # The State read and the removal after the tool reach the daemon fake as they would.
            return real(cmd, timeout, limits, over, env, **kw)
        sent = None
        if "feed" in kw:
            pipe, ended = io.BytesIO(), threading.Event()
            ended.set()
            kw["feed"](pipe, ended)
            sent = pipe.getvalue()
        calls.append({"cmd": list(cmd), "timeout": timeout, "keywords": sorted(kw), "sent": sent})
        return subprocess.CompletedProcess(cmd, 0, out, b"")

    monkeypatch.setattr(daemons, "bounded", bounded)
    return calls


def test_a_wrapped_call_runs_with_stdin_open_and_the_wrapper_as_entrypoint(monkeypatch):
    # The argv names the docker command line, so it is looked up where other_daemon puts it, whatever PATH holds.
    monkeypatch.setattr(shutil, "which", lambda cmd, *a, **k: "/usr/bin/docker" if cmd == "docker" else REAL_WHICH(cmd, *a, **k))
    assert container.wrapped(WRAPPED, GUARDED)
    plain = container_argv_words(daemons.lanes())
    words = dockerargv.args(container.container_argv(WRAPPED, ARGV, f"container:{NAME}-guard", NAME, "r1", "lab-001", "scout", "knight-nmap:test", daemon=daemons.lanes(), wrapped=True))
    # Every hardening word stays; --init=false keeps the wrapper process 1, -i keeps stdin open, the wrapper is the
    # entrypoint and nothing follows the image.
    at = plain.index("--entrypoint")
    assert words == [*plain[:at], "--init=false", "-i", "--entrypoint", container.WRAPPER, "knight-nmap:test"]
    assert "--log-driver" in words and words[words.index("--log-driver") + 1] == "none"
    # Through Docker.run the bounded reader is handed a feed, which sends the control header for the tool's own argv.
    box, _ = other_daemon(monkeypatch)
    calls = fed(monkeypatch, fakebackend.framed([("scan.xml", b"<nmaprun/>")]))
    box.run(WRAPPED, ARGV, "knight-nmap:test", GUARDED, name=NAME, timeout=7)
    (call,) = calls
    assert dockerargv.args(call["cmd"])[-4:] == ["-i", "--entrypoint", container.WRAPPER, "knight-nmap:test"]
    assert call["keywords"] == ["feed"]
    sent = call["sent"]
    (deadline_ms,) = struct.unpack(">Q", sent[4:12])
    assert sent == wire.header(WRAPPED.binary, ARGV[1:], deadline_ms, [("scan.xml", 1024)])


@pytest.mark.parametrize(
    ("keep", "cap"),
    [(None, 1024), (binding.MIB, 1024), (1024, 1024 - frames.largest_stream({"scan.xml": 0})), (frames.largest_stream({"scan.xml": 1024}), 1024)],
    ids=["harness-cap", "room-to-spare", "cut", "exactly"],
)
def test_the_control_header_carries_the_member_cap_the_calls_own_cap_leaves(monkeypatch, keep, cap):
    # A member whose cap and framing come to more than the call keeps runs under the cap that fits: the header hands
    # the wrapper that cap, so the wrapper kills a tool past it before the container's own cap is reached.
    assert container.member_caps({"scan.xml": 1024}, keep or container.MAX_OUTPUT) == {"scan.xml": cap}
    box, _ = other_daemon(monkeypatch)
    calls = fed(monkeypatch, fakebackend.framed([("scan.xml", b"<nmaprun/>")]))
    box.run(WRAPPED, ARGV, "knight-nmap:test", replace(GUARDED, max_output=keep), name=NAME, timeout=7)
    (deadline_ms,) = struct.unpack(">Q", calls[0]["sent"][4:12])
    assert calls[0]["sent"] == wire.header(WRAPPED.binary, ARGV[1:], deadline_ms, [("scan.xml", cap)])


def test_several_members_are_never_cut():
    # A manifest of several members over the call's cap is refused before the tool starts (run.check_output_manifest),
    # since no one member is the one to cut; member_caps hands it back as declared.
    manifest = {"a": 600_000, "b-2.txt": 600_000}
    assert container.member_caps(manifest, binding.MIB) == manifest


def test_the_wrappers_deadline_comes_after_the_harness_kill(monkeypatch):
    # The harness kills a tool at its timeout (container._container) and the call ends as Knight's timeout. The
    # wrapper's deadline is a second enforcement only: were it first, the tool would exit 137 and the call would read
    # as the tool's own failure, counted. So it lands past the timeout and past the kill's own bound.
    box, _ = other_daemon(monkeypatch)
    calls = fed(monkeypatch, b"")
    before = time.time()
    box.run(WRAPPED, ARGV, "knight-nmap:test", GUARDED, name=NAME, timeout=7)
    after = time.time()
    (deadline_ms,) = struct.unpack(">Q", calls[0]["sent"][4:12])
    assert container.WRAPPER_GRACE_SECONDS > container.KILL_SECONDS
    assert before + 7 + container.KILL_SECONDS < deadline_ms / 1000
    assert int((before + 7 + container.WRAPPER_GRACE_SECONDS) * 1000) <= deadline_ms <= int((after + 7 + container.WRAPPER_GRACE_SECONDS) * 1000) + 1


def test_a_resolve_lookup_keeps_the_tool_as_its_entrypoint(monkeypatch):
    # The lab name lookup hands the nmap profile to the backend in resolve mode and reads plain XML, so even once
    # nmap declares `output` it runs the tool itself, with no stdin and no control stream.
    spec = container.Isolation("knight-lab", "r1", "lab-001", "scout", allowed=guard.EMBEDDED_RESOLVER, guard_image="knight-guard:test", mode=container.RESOLVE)
    assert not container.wrapped(WRAPPED, spec)
    box, _ = other_daemon(monkeypatch)
    calls = fed(monkeypatch, b"<nmaprun/>")
    box.run(WRAPPED, LOOKUP, "knight-nmap:test", spec, name=NAME, timeout=7)
    (call,) = calls
    words = dockerargv.args(call["cmd"])
    assert words[-(len(LOOKUP) + 2):] == ["--entrypoint", WRAPPED.binary, "knight-nmap:test", *LOOKUP[1:]]
    assert "-i" not in words and call["keywords"] == [] and call["sent"] is None
    fake = fakebackend.FakeBackend()
    fake.answers = {"nmap.service_scan": lambda r: b"<nmaprun/>"}
    fake.run(WRAPPED, LOOKUP, "knight-nmap:test", spec, name=NAME)
    assert fake.runs[-1].header is None


def test_an_unwrapped_call_argv_is_unchanged(monkeypatch):
    # A profile with no `output` key keeps today's argv byte for byte, and the bounded reader gets no feed, so its
    # Popen keeps no stdin pipe (tests/test_daemons.py pins that call).
    monkeypatch.setattr(shutil, "which", lambda cmd, *a, **k: "/usr/bin/docker" if cmd == "docker" else REAL_WHICH(cmd, *a, **k))
    assert not container.wrapped(UNWRAPPED, GUARDED)
    for spec in (GUARDED, none_spec()):
        assert not container.wrapped(UNWRAPPED, spec)
    words = container_argv_words(daemons.lanes())
    assert dockerargv.args(container.container_argv(UNWRAPPED, ARGV, f"container:{NAME}-guard", NAME, "r1", "lab-001", "scout", "knight-nmap:test", daemon=daemons.lanes(), wrapped=False)) == words
    assert words[-(len(ARGV) + 2):] == ["--entrypoint", UNWRAPPED.binary, "knight-nmap:test", *ARGV[1:]] and "-i" not in words
    box, _ = other_daemon(monkeypatch)
    calls = fed(monkeypatch, b"<nmaprun/>")
    box.run(UNWRAPPED, ARGV, "knight-nmap:test", GUARDED, name=NAME, timeout=7)
    (call,) = calls
    assert dockerargv.args(call["cmd"]) == words and call["keywords"] == [] and call["sent"] is None
    fake = fakebackend.FakeBackend()
    fake.answers = {"nmap.service_scan": lambda r: b"<nmaprun/>"}
    assert fake.run(UNWRAPPED, ARGV, "knight-nmap:test", GUARDED, name=NAME).proc.stdout == b"<nmaprun/>"
    assert fake.runs[-1].header is None


def test_a_wrapped_call_turns_the_daemons_init_off_and_an_unwrapped_call_names_no_init(monkeypatch):
    # The wrapper's kills and its sweep run only as process 1. A daemon whose daemon.json sets "init": true starts
    # docker-init as process 1 and the wrapper as process 2, so a wrapped call says --init=false itself, which overrides
    # the daemon's default. An unwrapped call names no init flag at all, so its argv is unchanged.
    monkeypatch.setattr(shutil, "which", lambda cmd, *a, **k: "/usr/bin/docker" if cmd == "docker" else REAL_WHICH(cmd, *a, **k))
    wrapped = dockerargv.args(container.container_argv(WRAPPED, ARGV, f"container:{NAME}-guard", NAME, "r1", "lab-001", "scout", "knight-nmap:test", daemon=daemons.lanes(), wrapped=True))
    plain = dockerargv.args(container.container_argv(UNWRAPPED, ARGV, f"container:{NAME}-guard", NAME, "r1", "lab-001", "scout", "knight-nmap:test", daemon=daemons.lanes(), wrapped=False))
    assert wrapped.count("--init=false") == 1 and wrapped.index("--init=false") < wrapped.index("knight-nmap:test")
    assert not any(word == "--init" or word.startswith("--init=") for word in plain)


# --- The docker run a call waits on is named in flight ------------------------------
# Each test below failed before its fix: Docker.run named nothing, so a call stuck in its tool showed no line.


def _seen_at_the_run(monkeypatch):
    """What the in-flight files say while the bounded reader runs, per docker run, with no guard and no Docker."""
    seen = []
    monkeypatch.setattr(shutil, "which", lambda cmd, *a, **k: "/usr/bin/docker" if cmd == "docker" else REAL_WHICH(cmd, *a, **k))
    monkeypatch.setattr(guard, "start", lambda *a, **k: a[2])
    monkeypatch.setattr(guard, "stop", lambda name, **_: None)

    def capture(cmd, name, timeout, **_):
        seen.append([(r["call_id"], r["stage"], r["label"]) for r in observe.read().records])
        return subprocess.CompletedProcess(cmd, 0, b"<nmaprun/>", b"")

    monkeypatch.setattr(container, "_capture", capture)
    return seen


def test_the_docker_run_is_named_in_flight_for_a_bound_thread_and_gone_after(monkeypatch):
    # A tool's container is the call's start stage, with its docker run in flight; a name lookup's container is a
    # docker run in flight and no stage, since the call has not committed yet. The file is gone once each returns.
    seen = _seen_at_the_run(monkeypatch)
    box = container.Docker(daemons.lanes())
    lookup = container.Isolation("knight-lab", "r1", "lab-001", "scout", allowed=guard.EMBEDDED_RESOLVER, guard_image="knight-guard:test", mode=container.RESOLVE)
    observe.bind(CALL_ID, "lab-001")
    try:
        tool = box.run(PROF, ARGV, "knight-nmap:test", GUARDED, name=NAME)
        assert observe.read() == observe.Found([], 0)
        named = box.run(PROF, LOOKUP, "knight-nmap:test", lookup, name=NAME, timeout=60)
        assert observe.read() == observe.Found([], 0)
    finally:
        observe.unbind()
    assert tool.proc.returncode == 0 and named.proc.returncode == 0
    assert seen == [[(CALL_ID, "start", "docker run")], [(CALL_ID, None, "docker run")]]


def test_an_unbound_docker_run_writes_no_file(monkeypatch):
    seen = _seen_at_the_run(monkeypatch)
    writes = inflight_writes(monkeypatch)
    outcome = container.Docker(daemons.lanes()).run(PROF, ARGV, "knight-nmap:test", GUARDED, name=NAME)
    assert outcome.proc.returncode == 0
    assert seen == [[]] and writes == []


# --- A call handed a broker runs it between its guard and its tool ---------------------------------
# Each test below failed before the fix: knight.broker had no Launch and Docker.run took no `broker`. The Docker
# variants fake only what Docker.run calls, as the contract tests above do: broker.start is stubbed to log in the
# fake's event shape, or, in the tests on a fake docker command line, the real broker.start runs a script on PATH that
# logs each docker command in order and keeps what each was sent on its standard input.

CANARY = b"KNIGHTCONTAINERCANARY+5d1e/a07c=93fb"
KEY_ID = "0123456789abcdef"
BROKER_IMAGE = "knight-broker:test"
BROKER_NAME = f"{NAME}-broker"
GUARD_NAME = f"{NAME}-guard"
REPORT = kbroker.Report(requests=1, refused={"path": 1}, complete=True, unstopped=False)


def a_launch(address: str | None = None, key: bytes = CANARY) -> kbroker.Launch:
    spec = kbroker.Spec(
        source="censys", key_id=KEY_ID, host="api.example.test", address=address or GUARDED.allowed, method="GET",
        paths=("/v3/global/asset/host/192.0.2.1",), header="Authorization", scheme="Bearer", accept="application/json",
        max_requests=1, max_reply=1 << 20, until=2_000_000_000,
    )
    return kbroker.Launch(spec, kbroker.Credential(KEY_ID, bytearray(key)), BROKER_IMAGE)


def stub_broker(box, log, monkeypatch, *, report=REPORT, fails=None):
    """The broker on either backend, with `report` as what it says at its close and `fails` as why it does not start.

    On Docker, broker.start is stubbed: it logs ("start", <name>-broker), keeps what it was handed, zeroes the
    credential as the real one does, and returns a handle whose close logs ("close", <name>-broker). The fake logs the
    same events itself. Returns a function that gives what the last broker was handed: its spec, key bytes and image.
    """
    if isinstance(box, fakebackend.FakeBackend):
        box.broker_report, box.broker_fails = report, fails

        def fake_seen():
            run = box.runs[-1]
            return run.broker_spec, run.broker_key, run.broker_image

        return fake_seen
    got = []

    class Handle:
        def __init__(self, name):
            self.name = name

        def close(self, seconds=kbroker.CLOSE_SECONDS):
            log.append(("close", self.name))
            return report

    def start(spec, credential, *, daemon, name, image, guard_name, run_id, engagement, lane, call_id=None, attempt=None, deadline=None):
        log.append(("start", f"{name}-broker"))
        assert guard_name == f"{name}-guard" and daemon == box.daemon
        got.append((spec, bytes(credential.key), image))
        credential.zero()
        if fails:
            raise kbroker.BrokerError(fails)
        return Handle(f"{name}-broker")

    monkeypatch.setattr(kbroker, "start", start)
    return lambda: got[-1]


def asking(log, halt_when=lambda log, guard_up: False):
    def stopped(guard_up):
        log.append(("asked", guard_up))
        return "halted" if halt_when(log, guard_up) else None

    return stopped


def test_the_fake_backend_keeps_dockers_broker_order(backend, monkeypatch):
    # The order both backends keep: the guard, the stop asked, the commit, the stop asked again, the broker started and
    # ready, the stop asked once more, the tool, `ran`, the broker closed, the guard removed. Each hands the broker the
    # spec, key and image of its launch, and the key is zeroed once the broker has it.
    box, log, _ = backend
    seen = stub_broker(box, log, monkeypatch)
    launch = a_launch()
    outcome = box.run(
        PROF, ARGV, "knight-nmap:test", GUARDED, name=NAME, stopped=asking(log), ran=lambda: log.append(("ran",)),
        commit=lambda **_: log.append(("commit",)), broker=launch,
    )
    assert log == [
        ("asked", False), ("start", GUARD_NAME), ("asked", True), ("commit",), ("asked", True), ("start", BROKER_NAME), ("asked", True),
        ("start", NAME), ("ran",), ("close", BROKER_NAME), ("remove", GUARD_NAME),
    ]
    assert seen() == (launch.spec, CANARY, BROKER_IMAGE)
    assert launch.credential.key == bytearray(len(CANARY))
    assert outcome.broker == REPORT and outcome.proc.returncode == 0 and not outcome.unstopped
    assert CANARY.decode() not in repr(outcome) + repr(launch)


@pytest.mark.parametrize("tool", ["finishes", "hangs"])
def test_the_broker_is_closed_before_the_guard_is_removed_and_never_outlives_the_tool(backend, monkeypatch, tool):
    box, log, hang = backend
    stub_broker(box, log, monkeypatch)
    middle = [("start", NAME)]
    if tool == "hangs":
        hang()
        middle.append(("kill_name", NAME))
        with pytest.raises(container.RunError, match=r"^tool did not finish in 7 seconds and was killed$") as info:
            box.run(PROF, ARGV, "knight-nmap:test", GUARDED, name=NAME, timeout=7, ran=lambda: log.append(("ran",)), broker=a_launch())
        # The broker was closed and its report read before the run raised, so the RunError carries that report.
        assert info.value.broker == REPORT
    else:
        outcome = box.run(PROF, ARGV, "knight-nmap:test", GUARDED, name=NAME, timeout=7, ran=lambda: log.append(("ran",)), broker=a_launch())
        assert outcome.broker == REPORT
    assert log == [("start", GUARD_NAME), ("start", BROKER_NAME), *middle, ("ran",), ("close", BROKER_NAME), ("remove", GUARD_NAME)]


@pytest.mark.parametrize("guard_stays", [False, True])
def test_a_broker_that_fails_to_start_runs_no_tool_and_removes_the_guard(backend, monkeypatch, guard_stays):
    box, log, switch = backend
    said = f"the broker for censys key {KEY_ID} did not say it was ready within 15 seconds and was killed"
    stub_broker(box, log, monkeypatch, fails=said)
    if guard_stays:
        switch.remove_fails("the daemon did not answer")
    launch = a_launch()
    # A guard whose removal the daemon did not confirm is named in the BrokerError itself, in its text and its
    # `left`, so the caller still reads that no tool started, and marks the call unstopped.
    with pytest.raises(kbroker.BrokerError) as info:
        box.run(PROF, ARGV, "knight-nmap:test", GUARDED, name=NAME, ran=lambda: log.append(("ran",)), broker=launch)
    assert type(info.value) is kbroker.BrokerError
    assert str(info.value).startswith(said) and CANARY.decode() not in str(info.value)
    if guard_stays:
        assert "the daemon did not answer" in info.value.left and str(info.value).endswith(info.value.left)
    else:
        assert info.value.left is None and str(info.value) == said
    # No tool started, `ran` was never called, no broker is left to close, and the guard was removed as today.
    assert log == [("start", GUARD_NAME), ("start", BROKER_NAME), ("remove", GUARD_NAME)]
    assert launch.credential.key == bytearray(len(CANARY))


HALTS = {
    "before-the-guard": lambda log, guard_up: not guard_up,
    "once-the-guard-is-up": lambda log, guard_up: guard_up,
    "once-the-broker-is-ready": lambda log, guard_up: ("start", BROKER_NAME) in log,
}


@pytest.mark.parametrize("at", HALTS)
def test_a_halt_before_the_tool_closes_the_broker(backend, monkeypatch, at):
    # A halt that lands while the broker starts keeps the tool from starting, as one that lands while the guard
    # starts does: the stop is asked once more when the broker is ready, and the broker is closed before its guard is
    # removed. A halt before the broker starts starts none, and its key is zeroed all the same.
    box, log, _ = backend
    stub_broker(box, log, monkeypatch)
    launch = a_launch()
    outcome = box.run(PROF, ARGV, "knight-nmap:test", GUARDED, name=NAME, stopped=asking(log, HALTS[at]), ran=lambda: log.append(("ran",)), broker=launch)
    full = {
        "before-the-guard": [("asked", False)],
        "once-the-guard-is-up": [("asked", False), ("start", GUARD_NAME), ("asked", True), ("remove", GUARD_NAME)],
        "once-the-broker-is-ready": [
            ("asked", False), ("start", GUARD_NAME), ("asked", True), ("start", BROKER_NAME), ("asked", True), ("close", BROKER_NAME), ("remove", GUARD_NAME),
        ],
    }
    assert log == full[at]
    assert outcome.stopped == "halted" and outcome.proc is None
    assert outcome.broker == (REPORT if at == "once-the-broker-is-ready" else None)
    assert launch.credential.key == bytearray(len(CANARY))


def test_a_window_that_ends_while_the_broker_starts_runs_no_tool(backend, monkeypatch):
    # The tool's timeout is cut again once the broker is ready, since its start takes time: a deadline that passed
    # meanwhile starts no tool, closes the broker and removes the guard.
    box, log, _ = backend
    stub_broker(box, log, monkeypatch)
    now = [datetime(2026, 11, 5, 12, 0, 0, tzinfo=UTC)]
    deadline = now[0] + timedelta(seconds=60)

    def stopped(guard_up):
        if ("start", BROKER_NAME) in log:
            now[0] = deadline
        return None

    outcome = box.run(PROF, ARGV, "knight-nmap:test", GUARDED, name=NAME, timeout=300, stopped=stopped, deadline=deadline, clock=lambda: now[0], broker=a_launch())
    assert log == [("start", GUARD_NAME), ("start", BROKER_NAME), ("close", BROKER_NAME), ("remove", GUARD_NAME)]
    assert outcome.closed and outcome.proc is None and outcome.stopped == "the engagement window ended before the tool started"


def resolve_spec():
    return container.Isolation("knight-lab", "r1", "lab-001", "scout", allowed=guard.EMBEDDED_RESOLVER, guard_image="knight-guard:test", mode=container.RESOLVE)


@pytest.mark.parametrize(("spec", "address", "why"), [
    ("none", None, r"^a broker runs only beside a guarded call, in its guard's network; a 'none' spec takes none$"),
    ("resolve", None, r"^a broker runs only beside a guarded call, in its guard's network; a 'resolve' spec takes none$"),
    ("guarded", "192.0.2.77", r"^the broker would connect to 192\.0\.2\.77, and the call's guard opens only 172\.18\.0\.2$"),
], ids=["none", "resolve", "another-address"])
def test_a_broker_on_a_none_or_resolve_spec_is_refused(backend, monkeypatch, spec, address, why):
    box, log, _ = backend
    stub_broker(box, log, monkeypatch)
    isolation = {"none": none_spec, "resolve": resolve_spec, "guarded": lambda: GUARDED}[spec]()
    launch = a_launch(address=address)
    with pytest.raises(container.RunError, match=why):
        box.run(PROF, ARGV, "knight-nmap:test", isolation, name=NAME, stopped=asking(log), broker=launch)
    # Refused before anything is asked or started, and the key is zeroed all the same.
    assert log == []
    assert launch.credential.key == bytearray(len(CANARY))


def test_a_broker_that_is_not_a_launch_is_refused(backend, monkeypatch):
    box, log, _ = backend
    with pytest.raises(container.RunError, match=r"^a call's broker is a broker\.Launch, not str$"):
        box.run(PROF, ARGV, "knight-nmap:test", GUARDED, name=NAME, stopped=asking(log), broker="censys")
    assert log == []


@pytest.mark.parametrize("guard_stays", [False, True])
def test_both_backends_mark_a_call_whose_broker_may_still_run_unstopped(backend, monkeypatch, guard_stays):
    # A broker whose kill the daemon did not confirm may still hold its key: the call is marked unstopped, as one whose
    # guard may still stand is, and the tool's output stands beside that mark.
    box, log, switch = backend
    stub_broker(box, log, monkeypatch, report=replace(REPORT, complete=False, unstopped=True))
    if guard_stays:
        switch.remove_fails("the daemon did not answer")
    outcome = box.run(PROF, ARGV, "knight-nmap:test", GUARDED, name=NAME, broker=a_launch())
    assert outcome.unstopped and outcome.proc.returncode == 0 and outcome.broker.unstopped
    assert f"the broker {BROKER_NAME} may still run" in outcome.cleanup
    assert ("the daemon did not answer" in outcome.cleanup) is guard_stays


# A fake docker command line for the tests below: guard.start and guard.stop are stubbed to log into the same file, so
# the log is the order of every docker command of the call.
FAKE_CLI = """#!{python}
import json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
args = sys.argv[1:]
while args and args[0] == "--host":
    args = args[2:]
def log(event):
    with open(os.path.join(HERE, "log.jsonl"), "a") as f:
        f.write(json.dumps({{"event": event, "argv": sys.argv, "env": dict(os.environ)}}) + "\\n")
def keep(name, data):
    with open(os.path.join(HERE, name), "ab") as f:
        f.write(data)
def take(n):
    got = b""
    while len(got) < n:
        chunk = os.read(0, n - len(got))
        if not chunk:
            break
        got += chunk
    return got
def say(text):
    os.write(1, text.encode() + b"\\n")
if args[0] == "kill":
    log("kill")
    sys.exit(0)
if args[0] == "ps":
    sys.exit(0)
if args[0] != "run":
    sys.exit(125)
if "knight.role=broker" in args:
    log("broker_run")
    head = take(4)
    keep("broker_stdin.bin", head + take(int.from_bytes(head, "big") if len(head) == 4 else 0))
    say('{{"ready": true}}')
    while chunk := os.read(0, 65536):
        keep("broker_stdin.bin", chunk)
    log("broker_eof")
    say('{{"request": 1}}')
    say('{{"done": true}}')
    sys.exit(0)
log("tool_run")
if "-i" in args:
    keep("tool_stdin.bin", os.read(0, 65536))
    if os.path.exists(os.path.join(HERE, "tool_reads_to_eof")):
        while chunk := os.read(0, 65536):
            keep("tool_stdin.bin", chunk)
        log("tool_stdin_eof")
out = os.path.join(HERE, "tool_out.bin")
os.write(1, open(out, "rb").read() if os.path.exists(out) else b"<nmaprun/>")
log("tool_end")
sys.exit(0)
"""


class Cli:
    def __init__(self, folder):
        self.folder = folder

    def events(self):
        path = self.folder / "log.jsonl"
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def names(self):
        return [e["event"] for e in self.events()]

    def argv(self, event):
        (found,) = [e["argv"] for e in self.events() if e["event"] == event]
        return found

    def sent(self, name):
        path = self.folder / name
        return path.read_bytes() if path.exists() else b""


@pytest.fixture
def cli(tmp_path, monkeypatch):
    folder = tmp_path / "cli"
    folder.mkdir()
    script = folder / "docker"
    script.write_text(FAKE_CLI.format(python=sys.executable))
    script.chmod(0o755)
    monkeypatch.setenv("PATH", f"{folder}{os.pathsep}{os.environ['PATH']}")

    def note(event, name):
        with (folder / "log.jsonl").open("a") as f:
            f.write(json.dumps({"event": event, "argv": [name], "env": {}}) + "\n")

    monkeypatch.setattr(guard, "start", lambda *a, **k: note("guard_start", a[2]) or a[2])
    monkeypatch.setattr(guard, "stop", lambda name, **k: note("guard_remove", name))
    return Cli(folder)


def test_a_brokered_call_starts_guard_then_broker_then_tool(cli):
    launch = a_launch()
    outcome = container.Docker(daemons.lanes()).run(UNWRAPPED, ARGV, "knight-nmap:test", GUARDED, name=NAME, timeout=30, stopped=lambda guard_up: None, broker=launch)
    # The broker's docker run comes after the guard and before the tool, and its standard input closes only once the
    # tool has ended and before the guard is removed.
    assert cli.names() == ["guard_start", "broker_run", "tool_run", "tool_end", "broker_eof", "guard_remove"]
    words = dockerargv.args(cli.argv("broker_run"))
    assert words[:2] == ["run", "-i"] and words[words.index("--name") + 1] == BROKER_NAME
    assert words[words.index("--network") + 1] == f"container:{GUARD_NAME}" and "knight.role=broker" in words
    # The tool's command line is the one a call with no broker gets.
    assert dockerargv.args(cli.argv("tool_run")) == dockerargv.args(
        container.container_argv(UNWRAPPED, ARGV, f"container:{GUARD_NAME}", NAME, "r1", "lab-001", "scout", "knight-nmap:test", daemon=daemons.lanes())
    )
    # The key went to the broker's standard input, and nowhere else: no argument, no environment, no outcome.
    assert cli.sent("broker_stdin.bin") == struct.pack(">I", len(CANARY)) + CANARY
    for event in cli.events():
        assert CANARY.decode() not in json.dumps(event)
    assert cli.sent("tool_stdin.bin") == b""
    assert launch.credential.key == bytearray(len(CANARY))
    assert outcome.broker == kbroker.Report(requests=1, refused={}, complete=True, unstopped=False)
    assert outcome.proc.stdout == b"<nmaprun/>" and CANARY.decode() not in repr(outcome)


def test_a_wrapped_brokered_call_keeps_the_key_off_the_tools_control_stream(cli):
    # A wrapped tool's standard input is the wrapper's control stream; the broker's is a pipe of its own docker run.
    launch = a_launch()
    (cli.folder / "tool_out.bin").write_bytes(fakebackend.framed([("scan.xml", b"<nmaprun/>")]))
    container.Docker(daemons.lanes()).run(WRAPPED, ARGV, "knight-nmap:test", GUARDED, name=NAME, timeout=30, broker=launch)
    assert cli.names() == ["guard_start", "broker_run", "tool_run", "tool_end", "broker_eof", "guard_remove"]
    assert dockerargv.args(cli.argv("tool_run"))[-4:] == ["-i", "--entrypoint", container.WRAPPER, "knight-nmap:test"]
    control = cli.sent("tool_stdin.bin")
    assert control and CANARY not in control
    assert cli.sent("broker_stdin.bin") == struct.pack(">I", len(CANARY)) + CANARY


def test_a_call_with_no_broker_runs_the_same_commands_as_before(cli):
    box = container.Docker(daemons.lanes())
    first = box.run(UNWRAPPED, ARGV, "knight-nmap:test", GUARDED, name=NAME, timeout=30)
    second = box.run(UNWRAPPED, ARGV, "knight-nmap:test", GUARDED, name=NAME, timeout=30, broker=None)
    assert cli.names() == ["guard_start", "tool_run", "tool_end", "guard_remove"] * 2
    tools = [e["argv"] for e in cli.events() if e["event"] == "tool_run"]
    assert tools[0] == tools[1] == container.container_argv(
        UNWRAPPED, ARGV, f"container:{GUARD_NAME}", NAME, "r1", "lab-001", "scout", "knight-nmap:test", daemon=daemons.lanes()
    )
    assert first.broker is None and second.broker is None
    fake = fakebackend.FakeBackend()
    fake.answers = {"nmap.service_scan": lambda r: b"<nmaprun/>"}
    assert fake.run(UNWRAPPED, ARGV, "knight-nmap:test", GUARDED, name=NAME).broker is None
    assert [e[1] for e in fake.events] == [GUARD_NAME, NAME, GUARD_NAME] and fake.runs[-1].broker_spec is None
# --- Mutant pass: a capture with a consumer hands it stdout, and a stand-in capture's stdout is
# handed on and dropped. Each test below fails on a mutant of the line it names.


def test_a_capture_with_a_consumer_hands_it_stdout_and_keeps_none():
    got: list[bytes] = []

    def consume(stream) -> None:
        while chunk := stream.read():
            got.append(chunk)

    proc = container._capture(["/bin/sh", "-c", "printf abc"], "c", 10, kill=lambda name: None, consume=consume)
    assert (proc.returncode, proc.stdout, b"".join(got)) == (0, b"", b"abc")


def test_a_stand_in_capture_that_keeps_stdout_whole_has_it_handed_on_and_left_out_of_the_outcome(monkeypatch):
    monkeypatch.setattr(container, "_capture", lambda cmd, name, timeout, **_: subprocess.CompletedProcess(cmd, 0, b"abc", b"err"))
    got: list[bytes] = []

    def consume(stream) -> None:
        while chunk := stream.read():
            got.append(chunk)

    proc = container._container(["x"], "c", 10, kill=lambda name: None, consume=consume)
    assert (proc.returncode, proc.stdout, proc.stderr, b"".join(got)) == (0, b"", b"err", b"abc")


# --- A non-HTTP tool takes its key once on its standard input ----------------------
# The owner's fallback for a tool that speaks no HTTP: the key goes to the tool itself, once, over a pipe it reads once
# and zeroes. No catalog tool uses it yet, so the tool here is nmap's unwrapped profile with the two keys set. Each
# test below failed before the fix: Docker.run and the fake took no `credential`, and container had no key_feed.

STDIN_TOOL = profile.Profile({**UNWRAPPED.data, "credential_delivery": "stdin", "reads_key_once": True})
FRAME = struct.pack(">I", len(CANARY)) + CANARY


def a_key(key: bytes = CANARY) -> kbroker.Credential:
    return kbroker.Credential(KEY_ID, bytearray(key))


def test_a_stdin_delivery_writes_the_key_once_and_closes_the_pipe(cli):
    profile.validate(dict(STDIN_TOOL.data), "scout", "nmap")
    # The fake tool reads its standard input to the end before it ends, so a pipe left open would hang the call.
    (cli.folder / "tool_reads_to_eof").touch()
    key = a_key()
    outcome = container.Docker(daemons.lanes()).run(STDIN_TOOL, ARGV, "knight-nmap:test", GUARDED, name=NAME, timeout=30, credential=key)
    assert cli.names() == ["guard_start", "tool_run", "tool_stdin_eof", "tool_end", "guard_remove"]
    # The frame the broker takes, written once, and the end of the input right after it.
    assert cli.sent("tool_stdin.bin") == FRAME
    # The tool's command line is an unwrapped call's with -i before its entrypoint, every other word where it was.
    plain = dockerargv.args(
        container.container_argv(UNWRAPPED, ARGV, f"container:{GUARD_NAME}", NAME, "r1", "lab-001", "scout", "knight-nmap:test", daemon=daemons.lanes())
    )
    at = plain.index("--entrypoint")
    assert dockerargv.args(cli.argv("tool_run")) == [*plain[:at], "-i", *plain[at:]]
    # Nowhere else: no word, label or environment of any docker command the call ran (the guard's, any inspect, the
    # tool's), nothing the outcome holds, and nothing Docker.run could hand the run loop for its chain entries.
    for event in cli.events():
        assert CANARY.decode() not in json.dumps(event)
    assert CANARY not in outcome.proc.stdout and CANARY not in outcome.proc.stderr
    assert CANARY.decode() not in repr(outcome) + repr(key) + str(key)
    assert key.key == bytearray(len(CANARY))


def test_the_fake_backend_writes_a_stdin_tools_key_as_docker_does():
    # The fake runs container.key_feed through daemons' writer into a pipe and reads it to its end, so a feed that
    # left the pipe open would fail here as it hangs a real call.
    fake = fakebackend.FakeBackend()
    fake.answers = {"nmap.service_scan": lambda r: b"<nmaprun/>"}
    key = a_key()
    outcome = fake.run(STDIN_TOOL, ARGV, "knight-nmap:test", GUARDED, name=NAME, credential=key)
    run = fake.runs[-1]
    assert run.key_stdin == FRAME and run.header is None and run.stdin is None
    assert key.key == bytearray(len(CANARY)) and outcome.proc.returncode == 0
    # A call with no key keeps no stdin at all.
    fake.run(UNWRAPPED, ARGV, "knight-nmap:test", GUARDED, name=NAME)
    assert fake.runs[-1].key_stdin is None


WRAPPED_STDIN_TOOL = profile.Profile({**STDIN_TOOL.data, "output": {"scan.xml": {"max_bytes": 1024}}})
REFUSED_KEYS = {
    "not-a-stdin-tool": (UNWRAPPED, a_key, False, r"^nmap\.service_scan names no credential_delivery: stdin, so its tool takes no key on its standard input$"),
    "no-key": (STDIN_TOOL, lambda: None, False, r"^nmap\.service_scan takes its key on its standard input, and the call was handed none$"),
    "with-a-broker": (STDIN_TOOL, a_key, True, r"^a call takes its key from a broker or on its tool's standard input, not both$"),
    "wrapped": (WRAPPED_STDIN_TOOL, a_key, False, r"^a wrapped tool's standard input is its control stream and takes no key$"),
    "not-a-credential": (STDIN_TOOL, lambda: CANARY, False, r"^a call's key on standard input is a broker\.Credential, not bytes$"),
}


@pytest.mark.parametrize("case", sorted(REFUSED_KEYS))
def test_a_key_on_stdin_goes_only_to_a_tool_that_reads_it_once(backend, monkeypatch, case):
    box, log, _ = backend
    prof, make, brokered, why = REFUSED_KEYS[case]
    key = make()
    launch = a_launch() if brokered else None
    with pytest.raises(container.RunError, match=why):
        box.run(prof, ARGV, "knight-nmap:test", GUARDED, name=NAME, stopped=asking(log), credential=key, broker=launch)
    # Refused before anything is asked or started, and every key it was handed is zeroed all the same.
    assert log == []
    if isinstance(key, kbroker.Credential):
        assert key.key == bytearray(len(CANARY))
    if launch is not None:
        assert launch.credential.key == bytearray(len(CANARY))


def test_a_key_whose_write_fails_is_zeroed_all_the_same():
    # A tool that closed its standard input before the frame went out: the write raises BrokenPipeError, and the key
    # is zeroed in the feed's own `finally`.
    key = a_key()
    r, w = os.pipe()
    os.close(r)
    pipe = os.fdopen(w, "wb")
    with pytest.raises(BrokenPipeError):
        container.key_feed(key)(pipe, threading.Event())
    assert key.key == bytearray(len(CANARY))
    pipe.close()
    # Through daemons' writer, as Docker.run runs it: the closed pipe is the tool's business, the pipe is closed and
    # the key zeroed.
    key = a_key()
    r, w = os.pipe()
    os.close(r)
    pipe = os.fdopen(w, "wb")
    daemons._fed(container.key_feed(key), pipe, threading.Event())
    assert pipe.closed and key.key == bytearray(len(CANARY))


def test_both_left_names_the_tool_container_and_the_guard_and_keeps_the_guard_as_its_cause():
    container_left = container.RunError("container knight-tool-1 may not have been removed: busy")
    guard_left = container.RunError("the guard knight-guard-1 may still stand")
    both = container.both_left(container_left, guard_left)
    assert isinstance(both, container.RunError)
    assert str(both) == f"{container_left}; {guard_left}"
    assert both.__cause__ is guard_left
    assert container.both_left(None, guard_left) is guard_left
    assert container.both_left(container_left, None) is container_left
    assert container.both_left(None, None) is None


def test_a_tool_container_removal_the_daemon_cannot_answer_says_why_it_may_stand(monkeypatch):
    def unreachable(daemon, *argv):
        raise daemons.DaemonError("the daemon at unix:///knight-test/other.sock did not answer")

    monkeypatch.setattr(container.daemons, "failure", unreachable)
    left = container.Docker(OTHER)._discard("knight-tool-1")
    assert isinstance(left, container.RunError)
    assert str(left) == ("container knight-tool-1 may not have been removed:"
                         " the daemon at unix:///knight-test/other.sock did not answer")
