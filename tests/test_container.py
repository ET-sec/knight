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

import ast
import hashlib
import io
import ipaddress
import json
import math
import os
import re
import shutil
import stat
import subprocess
import struct
import sys
import threading
import time
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import NamedTuple

import pytest

import dockerargv
import dockercli
import dockerinfo
import fakebackend
from knight import authorize, binding, confine, container, daemons, frames, guard, images, layout, observe, profile, wire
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
    # The out-of-memory (OOM) holder (OOM-FC): its image is a tag, not a build, so _holder_start reaches the fake daemon.
    monkeypatch.setattr(container.Docker, "holder_image", lambda self, engagement=None, **k: "knight-holder:test")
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
        # The State read before the tool container's removal, and that removal: the fake's log has neither, so neither is
        # logged here. The capture above exits 0, and the record says so. The holder's own run and removal are logged
        # (the fake logs them too), so the order contract covers the holder's place in the sequence.
        holder_cmd = any(isinstance(w, str) and w.endswith("-holder") for w in cmd)
        if dockerargv.sub(cmd) == "inspect":
            return dockerinfo.Process(list(cmd), dockerinfo.state(0), b"", 0, False)
        if dockerargv.sub(cmd) == "rm":
            if holder_cmd:
                log.append(("remove", cmd[-1]))
                return dockerinfo.Process(list(cmd), cmd[-1].encode() + b"\n", b"", 0, False)
            return dockerinfo.Process(list(cmd), NAME.encode() + b"\n", b"", 0, False)
        # The out-of-memory (OOM) holder (OOM-FC): a call that carries a call id runs its tool under a holder, which reads the cgroup driver (docker
        # info), starts (docker run, not through _capture), and is read by docker exec. The default is a clean, fresh
        # parent: one scope, no kill, hierarchical counting, so a clean tool reads counted False.
        if dockerargv.sub(cmd) == "info":
            # The cgroup driver (_driver) and the default runtime (_default_runtime) are two
            # docker info reads; this daemon's default runtime is runc, so a holder-path call is not refused on it.
            fmt = cmd[cmd.index("--format") + 1] if "--format" in cmd else ""
            return dockerinfo.Process(list(cmd), (b"runc\n" if "DefaultRuntime" in fmt else b"systemd\n"), b"", 0, False)
        if dockerargv.sub(cmd) == "run":
            if holder_cmd:
                log.append(("start", cmd[cmd.index("--name") + 1]))
            return dockerinfo.Process(list(cmd), b"", b"", 0, False)
        if dockerargv.sub(cmd) == "exec":
            return dockerinfo.Process(list(cmd), b"oom_kill 0\noom 0\nprocs 1\nlocalevents 0\n", b"", 0, False)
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


def test_both_backends_run_and_remove_the_holder_in_the_same_order(backend):
    # OOM-FC: a call that carries an id runs a holder; both backends must start it after the guard is up and the stop
    # asked again, before the tool, and remove it last, after the tool and the guard. The fake's holder event order is
    # held to Docker.run's here, so a fake whose holder start or removal drifts (started before the commit, or removed
    # before the guard) is caught, which no GUARDED contract test, running no holder, can show.
    box, log, _ = backend

    def stopped(guard_up):
        log.append(("asked", guard_up))
        return None

    outcome = box.run(PROF, ARGV, "knight-nmap:test", GUARDED_CALL, name=NAME, stopped=stopped, ran=lambda: log.append(("ran",)))
    guard_name, holder_name = f"{NAME}-guard", f"{NAME}-holder"
    assert log == [
        ("asked", False), ("start", guard_name), ("asked", True),
        ("start", holder_name), ("asked", True), ("start", NAME), ("ran",),
        ("remove", guard_name), ("remove", holder_name),
    ]
    assert outcome.stopped is None and outcome.guarded and outcome.proc.returncode == 0
    # A clean fresh parent and no Docker kill: the two sources agree on counted False.
    assert outcome.memory == container.MemoryRecord(False, counted=False)


def test_the_fake_counts_a_kill_docker_recorded_as_the_hierarchical_parent_would():
    # OOM-FC: the fake must not report the impossible oom_killed True with counted False. When Docker's record
    # holds a kill, the call's own parent counted it too (the kernel counts a kill in every ancestor), so the fake
    # derives counted True from its memory record, not a hard-coded False; a knob still forces the lost (True),
    # unchanged (False) or unreadable (None) count. This is the one combination the earlier hard-coded False could not
    # model, so a later verdict test on the fake could assert a state the real backend never produces.
    fake = fakebackend.FakeBackend()
    fake.answers = {"nmap.service_scan": lambda r: b"<nmaprun/>"}
    fake.memory = lambda run, code: container.MemoryRecord(True)
    outcome = fake.run(PROF, ARGV, "knight-nmap:test", GUARDED_CALL, name=NAME, stopped=lambda guard_up: None)
    assert outcome.memory.oom_killed is True and outcome.memory.counted is True and outcome.memory.count_why is None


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
    assert box.identity() == {"name": "test", "host": dockerinfo.HOST, "id": dockerinfo.ENGINE_ID, "rootless": False, "userns": False, "version": "28.5.1", "runtimes": {}, "desktop": False}
    assert info.calls == [(dockerinfo.ARGV, daemons.lanes().env())]
    monkeypatch.setattr(subprocess, "Popen", dockerinfo.Info(dockerinfo.reply(options=dockerinfo.ROOTLESS)))
    assert box.identity()["rootless"] is True
    # 17B's relay wiring, W3b: the daemon's own word on a user namespace remap, which
    # run.relay_held reads; a reply with no list of options, or an empty one, says nothing, which it holds.
    for said, userns in ((dockerinfo.reply(options=[*dockerinfo.ROOTFUL, "name=userns"]), True), (dockerinfo.reply(options=[]), None),
                         (dockerinfo.reply(SecurityOptions=None), None)):
        monkeypatch.setattr(subprocess, "Popen", dockerinfo.Info(said))
        assert box.identity()["userns"] is userns, said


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
    (b"[" * 500_000, "answered docker info with something other than a JSON object"),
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
    want = {"name": "test", "host": dockerinfo.HOST, "id": "test-daemon", "rootless": False, "userns": False, "version": "28.5.1", "runtimes": {"runc": {"path": "runc", "args": []}}, "desktop": False}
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
    ({"mode": "open"}, "isolation mode 'open' is not one of 'guarded', 'resolve', 'none', 'sensor'"),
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
    spec = container.Isolation("knight-lab", "r1", "lab-001", "scout", allowed="172.18.0.2", holder_image="knight-holder:test", call_id=CALL_ID, attempt=1, deadline=datetime(2026, 10, 29, 12, 0, tzinfo=UTC))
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

NONE_SPEC = {"network": "none", "run_id": "r1", "engagement": "lab-001", "lane": "scout", "mode": "none", "holder_image": "knight-holder:test"}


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


# --- A capture call's spec, on its sensor host's own network behind no guard ------------------------------
# Each test below failed before: there was no sensor mode, so every container with a network ran behind a guard.
SENSOR_SPEC = {"network": "host", "run_id": "r1", "engagement": "lab-001", "lane": "capture", "mode": "sensor", "call_id": CALL_ID, "attempt": 1,
               "holder_image": "knight-holder:test"}


def sensor_spec(**change):
    return container.Isolation(**{**SENSOR_SPEC, **change})


def test_both_backends_run_the_capture_profile_with_no_guard_and_say_so_to_its_commit(backend, monkeypatch):
    # The stop is asked and the commit written in a guarded call's order, but no guard starts, and the outcome and the
    # commit's own words say none did, so no record of a capture call names an egress or a guarded source address.
    box, log, _ = backend
    cmds = recorded(box, monkeypatch)
    monkeypatch.setattr(container, "_seccomp_copy", lambda prof, bound: Path("/srv/copy/tshark-capture.json"))
    if isinstance(box, fakebackend.FakeBackend):
        box.answers["tshark.capture"] = lambda r: b""
    handed = []
    outcome = box.run(_recording(), ARGV, "knight-tshark:test", sensor_spec(), name=NAME, commit=lambda **kw: handed.append(kw))
    assert handed == [{"source": {"address": None, "reason": container.SENSOR_SOURCE}}] and container.SENSOR_SOURCE != container.NO_SOURCE
    assert outcome.stopped is None and outcome.proc.returncode == 0 and not outcome.guarded
    assert not any("-guard" in str(part) for row in log for part in row)
    for cmd in cmds:
        assert _after(cmd, "--network") == ["host"] and _after(cmd, "--cap-add") == ["NET_RAW"] and "knight.call=" + CALL_ID in cmd


@pytest.mark.parametrize("prof", [PROF, UNWRAPPED], ids=["wrapped", "unwrapped"])
def test_both_backends_refuse_a_sensor_spec_for_any_other_profile(backend, prof):
    box, log, _ = backend
    with pytest.raises(container.RunError, match=r"only the capture profile runs in mode 'sensor', and it runs in no other \(decision 0007\)$"):
        box.run(prof, ARGV, "knight-nmap:test", sensor_spec(), name=NAME, stopped=lambda guard_up: log.append(("asked", guard_up)))
    assert log == []


def test_both_backends_run_a_profile_that_reads_a_recording_with_no_network_and_no_other_way(backend):
    # Failed before: nothing in the container layer held such a call to a network of its own kind.
    box, log, _ = backend
    data = {**PROF.data, "inputs": {**PROF.data["inputs"], "capture": {"type": "capture_ref", "max_bytes": 4096}}}
    assert profile.reads_recording(data) and profile.unguarded(data) and not profile.records_traffic(data)
    assert not profile.reads_recording(PROF.data) and not profile.unguarded(PROF.data)
    # Failed before: a profile with no inputs, as two live test files hand a backend, was a KeyError.
    for none in ({k: v for k, v in PROF.data.items() if k != "inputs"}, {**PROF.data, "inputs": None}):
        assert not profile.reads_recording(none) and not profile.unguarded(none)
        container.check_delivery(profile.Profile(none), GUARDED, None)
    with pytest.raises(container.RunError, match="a call that reads a stored recording runs with no network at all$"):
        box.run(profile.Profile(data), ARGV, "knight-nmap:test", GUARDED, name=NAME, stopped=lambda guard_up: log.append(("asked", guard_up)))
    assert log == []


def test_both_backends_refuse_a_name_lookup_by_a_profile_that_reads_a_recording(backend):
    # The lookup's guard opens Docker's resolver alone, and a container that may hold other people's
    # traffic is given not even that. Such a profile names no lookup of its own, and the scout lane's nmap resolves for it.
    box, log, _ = backend
    data = {**PROF.data, "inputs": {**PROF.data["inputs"], "capture": {"type": "capture_ref", "max_bytes": 4096}}}
    spec = container.Isolation("knight-lab", "r1", "lab-001", "scout", allowed=guard.EMBEDDED_RESOLVER, guard_image="knight-guard:test", mode=container.RESOLVE)
    with pytest.raises(container.RunError, match="in mode 'resolve': a call that reads a stored recording runs with no network at all$"):
        box.run(profile.Profile(data), LOOKUP, "knight-nmap:test", spec, name=NAME, stopped=lambda guard_up: log.append(("asked", guard_up)))
    assert log == []


@pytest.mark.parametrize("spec", [lambda: GUARDED, lambda: none_spec()], ids=["guarded", "none"])
def test_both_backends_refuse_the_capture_profile_in_any_other_mode(backend, spec):
    box, log, _ = backend
    with pytest.raises(container.RunError, match="only the capture profile runs in mode 'sensor', and it runs in no other"):
        box.run(_recording(), ARGV, "knight-tshark:test", spec(), name=NAME, stopped=lambda guard_up: log.append(("asked", guard_up)))
    assert log == []


@pytest.mark.parametrize(("change", "why"), [
    ({"network": "bridge"}, "a sensor spec runs on its host's own network 'host' alone; not on 'bridge'"),
    ({"network": "none"}, "a sensor spec runs on its host's own network 'host' alone; not on 'none'"),
    ({"allowed": "172.18.0.2"}, "a sensor spec runs behind no guard and takes no address"),
    ({"port": 443}, "a sensor spec runs behind no guard and takes no port"),
    ({"guard_image": "knight-guard:test"}, "a sensor spec runs behind no guard and takes no guard image"),
    ({"until": datetime(2026, 10, 29, 12, 0, tzinfo=UTC)}, "a sensor spec runs behind no guard and takes no guard's until"),
    ({"callback": "172.18.0.9"}, "a sensor spec runs behind no guard and takes no callback address"),
    ({"call_id": None, "attempt": None}, "a sensor spec names its call, so a halt finds the one container no guard holds"),
], ids=["bridge", "none", "address", "port", "guard-image", "until", "callback", "no-call"])
def test_a_sensor_spec_takes_nothing_a_guard_would_use_and_names_its_call(backend, change, why):
    box, log, _ = backend
    with pytest.raises(container.RunError, match=rf"^{re.escape(why)}$"):
        box.run(_recording(), ARGV, "knight-tshark:test", sensor_spec(**change), name=NAME, stopped=lambda guard_up: log.append(("asked", guard_up)))
    assert log == []


@pytest.mark.parametrize("isolation", ["gvisor", "vm"])
def test_a_sensor_spec_runs_under_runc_alone(backend, isolation):
    # The class rule is older than the sensor mode and judges a spec before its mode's own checks, so this one held before
    # 5.2 too. It wants that rule's own words, so a refusal for any other reason does not pass for it.
    box, log, _ = backend
    why = {"gvisor": GUARDED_GVISOR.format("sensor"), "vm": VM}[isolation]
    with pytest.raises(container.RunError, match=rf"^{re.escape(why)}$"):
        box.run(_recording(), ARGV, "knight-tshark:test", sensor_spec(isolation=isolation), name=NAME)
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
        # OOM-FC: the holder carries the same engagement, lane and call labels (plus knight.role=holder), so the halt
        # finds and kills it beside the tool, and reconcile would reach it; it is started before the tool, so it leads.
        assert run.holder_box.labels["knight.role"] == "holder" and {k: run.holder_box.labels[k] for k in want} == want
        assert found == {"labelled": {run.holder_box.id: CALL_ID, run.tool_box.id: CALL_ID}, "dropped": [], "killed": [run.holder_box.id, run.tool_box.id]}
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


def test_a_profile_naming_seccomp_runs_with_its_file_and_no_other_word_moves(monkeypatch, tmp_path):
    # A profile that names a seccomp profile runs with --security-opt seccomp=<its file>, named
    # after the runtime words, so every other word stays where it was. A profile that names none runs as before.
    # The file Docker reads is a private copy of the bytes the call's
    # exec_sha256 bound (test_a_seccomp_file_is_read_once_and_held_to_the_hash_its_call_bound).
    named = profile.Profile({**PROF.data, "seccomp": "zap-active"})
    path = Path(__file__).resolve().parents[1] / "sandbox/seccomp" / "zap-active.json"
    assert path.is_file() and "seccomp" not in PROF.data
    bound = hashlib.sha256(path.read_bytes()).hexdigest()
    copy = Path(os.environ["KNIGHT_HOME"]) / "seccomp" / f"{bound}.json"
    plain = container_argv_words(daemons.lanes())
    assert not any(word.startswith("seccomp=") for word in plain)
    # Docker.run makes the checked copy before the commit and hands container_argv its path.
    assert container._seccomp_copy(named, bound) == copy
    words = dockerargv.args(container.container_argv(named, ARGV, f"container:{NAME}-guard", NAME, "r1", "lab-001", "scout", "knight-nmap:test", daemon=daemons.lanes(),
                                                     seccomp=copy))
    at = plain.index("--cpus") + 2
    assert words == [*plain[:at], "--security-opt", f"seccomp={copy}", *plain[at:]]
    bare = container_argv_words(daemons.lanes(), network=container.NONE, runtime="runsc")
    after = bare.index("--runtime") + 2
    runsc = dockerargv.args(container.container_argv(named, ARGV, container.NONE, NAME, "r1", "lab-001", "scout", "knight-nmap:test", daemon=daemons.lanes(), runtime="runsc",
                                                     seccomp=copy))
    assert runsc == [*bare[:after], "--security-opt", f"seccomp={copy}", *bare[after:]]
    # A profile that names a seccomp file is never built without the checked copy, so it never runs under Docker's default.
    # The reason is the fixed container.SECCOMP_NO_COPY, so the Joust reads this after-commit refusal as a tool that never
    # started (see tests/test_joust_match.py).
    why = container.SECCOMP_NO_COPY
    with pytest.raises(container.SeccompError, match=rf"^{re.escape(why)}$"):
        container.container_argv(named, ARGV, f"container:{NAME}-guard", NAME, "r1", "lab-001", "scout", "knight-nmap:test", daemon=daemons.lanes())
    # A file that is missing when the copy is made is refused, never run with Docker's own default in its place.
    monkeypatch.setattr(profile, "repo_root", lambda: tmp_path)
    why = f"profile {PROF.data['id']!r} names seccomp 'zap-active', and {tmp_path / 'sandbox' / 'seccomp' / 'zap-active.json'} is not a file"
    with pytest.raises(container.SeccompError, match=rf"^{re.escape(why)}$"):
        container._seccomp_copy(named, bound)


# --- The seccomp file Docker reads is the one exec_sha256 bound ------
# container_argv handed Docker the repository's path, which binding.members had hashed earlier: a file that changed
# between the two ran unbound. The test below failed before its fix, as container_argv took no bound hash.


def test_a_seccomp_file_is_read_once_and_held_to_the_hash_its_call_bound(monkeypatch, tmp_path):
    named = profile.Profile({**PROF.data, "seccomp": "zap-active"})
    root = tmp_path / "repo"
    (root / "sandbox/seccomp").mkdir(parents=True)
    source = root / "sandbox/seccomp" / "zap-active.json"
    data = (Path(__file__).resolve().parents[1] / "sandbox/seccomp" / "zap-active.json").read_bytes()
    source.write_bytes(data)
    bound = hashlib.sha256(data).hexdigest()
    monkeypatch.setattr(profile, "repo_root", lambda: root)
    reads: list[Path] = []
    real = Path.read_bytes
    monkeypatch.setattr(Path, "read_bytes", lambda self: reads.append(self) or real(self))

    def build(bound_hash):
        # As Docker.run builds a call: the checked copy first, before the commit, then the argv that names it.
        return dockerargv.args(container.container_argv(named, ARGV, f"container:{NAME}-guard", NAME, "r1", "lab-001", "scout", "knight-nmap:test",
                                                        daemon=daemons.lanes(), seccomp=container._seccomp_copy(named, bound_hash)))

    words = build(bound)
    # The file is read once, and Docker gets an owner-only copy of those bytes in an owner-only folder of the Knight home.
    assert reads.count(source) == 1
    (said,) = [w.removeprefix("seccomp=") for w in words if w.startswith("seccomp=")]
    copy = Path(said)
    assert copy != source and copy.parent == Path(os.environ["KNIGHT_HOME"]) / "seccomp"
    assert real(copy) == data and (copy.stat().st_mode & 0o777, copy.parent.stat().st_mode & 0o777) == (0o600, 0o700)
    # A file that changed after the call was bound is refused, and so is a call that bound no hash.
    source.write_bytes(data + b"\n")
    moved = hashlib.sha256(data + b"\n").hexdigest()
    why = (f"profile {PROF.data['id']!r} names seccomp 'zap-active', and sandbox/seccomp/zap-active.json has SHA-256 {moved}, not {bound}, "
           f"the one the call's exec_sha256 bound; nothing was run")
    with pytest.raises(container.SeccompError, match=rf"^{re.escape(why)}$"):
        build(bound)
    with pytest.raises(container.SeccompError, match=r"bound no seccomp file"):
        build(None)
    # The copy a call hands Docker is rewritten from the bytes it read, so a copy another writer changed never reaches it.
    source.write_bytes(data)
    copy.write_bytes(b"{}")
    build(bound)
    assert real(copy) == data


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
    # a runc call (no runtime) on a guard's network is untouched. A host's own network is the capture profile's alone
    # (decision 0007), so there this recon call is refused without a runtime too, in that rule's words.
    why = (f"runtime 'runsc' runs only on network 'none': a guard's rules live in the network namespace, and a gVisor tool's"
           f" frames and loopback never pass through it, so a gVisor tool behind a guard would be an unguarded tool;"
           f" network {network!r} is refused (decision 0020, as amended)")
    with pytest.raises(container.RunError, match=rf"^{re.escape(why)}$"):
        container_argv_words(daemons.lanes(), network=network, runtime="runsc")
    words = container_argv_words(daemons.lanes(), network=container.NONE, runtime="runsc")
    assert words[words.index("--network") + 1] == "none" and words[words.index("--runtime") + 1] == "runsc"
    if network == "host":
        with pytest.raises(container.RunError, match="may not join its host's network: only the capture profile does"):
            container_argv_words(daemons.lanes(), network=network)
    else:
        assert "--runtime" not in container_argv_words(daemons.lanes(), network=network)


def test_container_argv_joins_the_cgroup_parent_when_given_and_omits_it_otherwise():
    # OOM-FC: the tool joins the call's own parent cgroup when Docker.run names one, and nothing changes when it does not.
    with_parent = container_argv_words(daemons.lanes(), cgroup_parent="knight-abc123def456.slice")
    assert with_parent[with_parent.index("--cgroup-parent") + 1] == "knight-abc123def456.slice"
    assert "--cgroup-parent" not in container_argv_words(daemons.lanes())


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
    assert box.identity() == {"name": "test", "host": dockerinfo.HOST, "id": "test-daemon", "rootless": False, "userns": False, "version": "28.5.1", "runtimes": KEPT, "desktop": False}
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
            assert cmd[:3] == ["/usr/bin/docker", "--host", other], cmd
            if dockerargv.args(cmd)[:2] == ["image", "ls"]:
                # The missing image's question (images._unlisted), asked of the same daemon.
                # `lacked` is pinned by digest, so its repository is listed with the digest column.
                assert dockerargv.args(cmd) == ["image", "ls", "--digests", "--no-trunc", "--filter", "reference=example.test/check", "--format", "{{.Digest}}"], cmd
                return subprocess.CompletedProcess(cmd, 0, "", "")
            asked.append(cmd)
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


FRESH_READ = b"oom_kill 0\noom 0\nprocs 1\nlocalevents 0\n"  # the holder's clean "before"/"after": one scope, no kill, hierarchical


def other_daemon(
    monkeypatch, out: bytes = b"<nmaprun/>", hang: bool = False, kill: str = "ok", listed: bytes | None = b"", state: bytes | None = None, inspect: str = "ok",
    rm: str = "ok", code: int = 0, raises: BaseException | None = None,
    driver: str = "systemd", default_runtime: str = "runc", default_runtime_exit: int = 0, holder: str = "ok", holder_reads: tuple[bytes, ...] = (FRESH_READ, FRESH_READ),
    holder_exec: str = "ok", holder_rm: str = "ok",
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
    # holder_image (images.ensure) hands back a tag; the fake daemon never builds the holder image (OOM-FC).
    monkeypatch.setattr(container.Docker, "holder_image", lambda self, engagement=None, **k: "knight-holder:test")

    reads = iter(holder_reads)

    def popen(cmd, **kwargs):
        holder_cmd = any(isinstance(w, str) and w.endswith("-holder") for w in cmd)
        if dockerargv.sub(cmd) == "info":
            # The holder's driver read (_driver) and the default-runtime read (_default_runtime).
            log.append(("info", cmd[:3]))
            fmt = cmd[cmd.index("--format") + 1] if "--format" in cmd else ""
            if "DefaultRuntime" in fmt:
                # A non-zero exit on the default-runtime read is a failed read, taken as not runc.
                return dockerinfo.Process(list(cmd), b"" if default_runtime_exit else default_runtime.encode() + b"\n", b"", default_runtime_exit, False)
            return dockerinfo.Process(list(cmd), driver.encode() + b"\n", b"", 0, False)
        if dockerargv.sub(cmd) == "exec":
            # The holder's read (OOM-FC _holder_read): the next of holder_reads, before then after; or a failed exec.
            log.append(("holder-read", cmd[:3], dockerargv.args(cmd)))
            if holder_exec == "oserror":
                raise PermissionError(13, "Permission denied")
            if holder_exec == "nonzero":
                return dockerinfo.Process(list(cmd), b"", b"holder is gone\n", 1, False)
            return dockerinfo.Process(list(cmd), next(reads, b""), b"", 0, holder_exec == "hang")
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
            log.append(("holder-rm" if holder_cmd else "rm", cmd[:3], dockerargv.args(cmd)))
            if holder_cmd:
                if holder_rm == "ok":
                    return dockerinfo.Process(list(cmd), cmd[-1].encode() + b"\n", b"", 0, False)
                said = b"Error response from daemon: No such container: knight-contract-holder\n" if holder_rm == "gone" else b"Error response from daemon: cannot remove container\n"
                return dockerinfo.Process(list(cmd), b"", said, 1, False)
            if rm == "ok":
                return dockerinfo.Process(list(cmd), b"knight-contract\n", b"", 0, False)
            said = b"Error response from daemon: No such container: knight-contract\n" if rm == "gone" else b"Error response from daemon: cannot remove container\n"
            return dockerinfo.Process(list(cmd), b"", said, 1, False)
        if holder_cmd:
            # The holder's docker run (OOM-FC _holder_start): ok, or exit 1 with a reason when holder != "ok".
            log.append(("holder-run", cmd[:3], dockerargv.args(cmd)))
            return dockerinfo.Process(list(cmd), b"", b"" if holder == "ok" else b"the holder image is not here\n", 0 if holder == "ok" else 1, False)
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


def _answering(monkeypatch, *said):
    """The daemon's id each time Docker.identity asks for it, in order: an id, or an exception it raises."""
    asked, answers = [], iter(said)

    def identity(self):
        asked.append(self.daemon.host)
        found = next(answers)
        if isinstance(found, Exception):
            raise found
        return {"id": found}

    monkeypatch.setattr(container.Docker, "identity", identity)
    return asked


@pytest.mark.parametrize("rm", ["ok", "gone"])
def test_a_removal_answered_by_another_daemon_confirms_nothing(monkeypatch, rm):
    # Docker answers docker rm -f of a container it does not have with exit 0, and "No such container" counted as gone
    # too, so a daemon that took over the socket during the call confirmed the removal of a tool it never had.
    box, _ = other_daemon(monkeypatch, rm=rm)
    asked = _answering(monkeypatch, "another-1")
    outcome = box.run(PROF, ARGV, "knight-nmap:test", replace(GUARDED, daemon_id="test-daemon"), name=NAME, timeout=7)
    assert outcome.unstopped and outcome.proc is not None and outcome.proc.returncode == 0
    assert outcome.cleanup == f"the call's containers may not have been removed: the Docker daemon other at {OTHER.host} is no longer the daemon the call started on"
    assert asked == [OTHER.host]


def test_a_daemon_that_gives_the_starts_id_again_confirms_its_removals(monkeypatch):
    # A pin: the same id leaves the outcome as it was, and it is asked once, after the last removal.
    box, log = other_daemon(monkeypatch)
    asked = _answering(monkeypatch, "test-daemon")
    outcome = box.run(PROF, ARGV, "knight-nmap:test", replace(GUARDED, daemon_id="test-daemon"), name=NAME, timeout=7)
    assert not outcome.unstopped and outcome.cleanup is None and asked == [OTHER.host]
    assert log[-1] == ("remove", f"{NAME}-guard", OTHER.host)


def test_a_daemon_that_does_not_say_who_removed_the_containers_confirms_nothing(monkeypatch):
    box, _ = other_daemon(monkeypatch)
    asked = _answering(monkeypatch, OSError("no docker"), daemons.DaemonError("docker info did not finish"))
    outcome = box.run(PROF, ARGV, "knight-nmap:test", replace(GUARDED, daemon_id="test-daemon"), name=NAME, timeout=7)
    assert outcome.unstopped
    assert outcome.cleanup == "the call's containers may not have been removed: Knight could not ask which daemon answered their removal: docker info did not finish"
    assert len(asked) == 2


@pytest.mark.parametrize(("second", "unstopped"), [("test-daemon", False), ("another-1", True)])
def test_a_daemon_that_gave_no_answer_is_asked_a_second_time(monkeypatch, second, unstopped):
    # One slow answer after a heavy tool would spend a whole VM, and the second answer still has to be the start's id.
    box, _ = other_daemon(monkeypatch)
    asked = _answering(monkeypatch, daemons.DaemonError("docker info did not finish"), second)
    outcome = box.run(PROF, ARGV, "knight-nmap:test", replace(GUARDED, daemon_id="test-daemon"), name=NAME, timeout=7)
    assert outcome.unstopped is unstopped and (outcome.cleanup is not None) is unstopped and len(asked) == 2


def test_a_tool_cut_at_its_timeout_on_a_replaced_daemon_is_unstopped(monkeypatch):
    box, _ = other_daemon(monkeypatch, hang=True)
    _answering(monkeypatch, "another-1")
    with pytest.raises(container.UnstoppedError, match="did not finish in 7 seconds and was killed; .* no longer the daemon the call started on"):
        box.run(UNWRAPPED, ARGV, "knight-nmap:test", replace(GUARDED, daemon_id="test-daemon"), name=NAME, timeout=7)


def test_the_id_is_not_asked_when_a_removal_was_refused_or_the_spec_names_none(monkeypatch):
    # Pins: a removal not confirmed has marked the call already, and a name lookup's spec names no daemon id.
    box, _ = other_daemon(monkeypatch, rm="refused")
    asked = _answering(monkeypatch)
    outcome = box.run(PROF, ARGV, "knight-nmap:test", replace(GUARDED, daemon_id="test-daemon"), name=NAME, timeout=7)
    assert outcome.unstopped and outcome.cleanup.startswith(f"container {NAME} may not have been removed: ")
    box, _ = other_daemon(monkeypatch)
    outcome = box.run(PROF, ARGV, "knight-nmap:test", GUARDED, name=NAME, timeout=7)
    assert not outcome.unstopped and asked == []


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
INSPECT = ("inspect", HOST, ["inspect", "--format", container.STATE_FORMAT, "--", NAME])
RM = ("rm", HOST, ["rm", "-f", "--", NAME])


# --- The one container that records traffic (decision 0007, the note of 2026-12-22) ------------------------
# Each test below failed before: container_argv took any network word, "host" included, for any profile, and knew no
# capture profile. No capture profile is built yet (5.3), so this one is nmap's with the three words that name it.


def _recording(**change):
    data = {**profile.load("scout", "nmap").data, "id": "tshark.capture", "lane": "capture", "tool": "tshark", "class": "capture",
            "seccomp": "tshark-capture", "capabilities": []}
    return profile.Profile({**data, **change})


def _capture_argv(prof=None, network="host", daemon=OTHER, **more):
    more = {"seccomp": Path("/srv/copy/tshark-capture.json"), **more}
    return container.container_argv(prof or _recording(), ARGV, network, NAME, "r1", "lab-001", "capture", "knight-tshark:test", daemon=daemon, **more)


def _after(cmd, flag):
    return [cmd[i + 1] for i, word in enumerate(cmd) if word == flag]


def test_the_capture_container_adds_net_raw_and_no_other_capability_and_keeps_every_other_wall():
    cmd = _capture_argv()
    assert _after(cmd, "--network") == ["host"] and _after(cmd, "--cap-add") == ["NET_RAW"] and _after(cmd, "--cap-drop") == ["ALL"]
    assert _after(cmd, "--user") == [container.CAPTURE_USER]
    assert _after(cmd, "--security-opt") == ["no-new-privileges:true", "seccomp=/srv/copy/tshark-capture.json"]
    # Word for word every other tool's container but for those three and the seccomp file its own profile names.
    plain = container.container_argv(profile.Profile({**_recording().data, "lane": "scout"}), ARGV, "container:g", NAME, "r1", "lab-001", "capture",
                                     "knight-tshark:test", daemon=OTHER, seccomp=Path("/srv/copy/tshark-capture.json"))
    assert _after(plain, "--user") == ["65534:65534"] and "--cap-add" not in plain
    at = cmd.index("--cap-add")
    # One core limit and no second: it was started with every tool's core=0 and then its own (failed before).
    assert _after(cmd, "--ulimit") == ["core=1"] and _after(plain, "--ulimit") == ["core=0"]
    # Neither swap nor a core file on the sensor host takes a packet from its memory (failed before).
    # The limit is 1 byte and not 0: a kernel that hands its dumps to a program ignores a limit of 0.
    kept_in = ["--memory-swap", _after(cmd, "--memory")[0], "--ulimit", "core=1"]
    assert cmd[at - 4:at] == kept_in and "--memory-swap" not in plain
    same = [*cmd[:at - 4], *cmd[at + 2:]]
    core = plain.index("--ulimit")
    plain = [*plain[:core], *plain[core + 2:]]
    same[same.index("--network") + 1], same[same.index("--user") + 1] = "container:g", "65534:65534"
    assert same == plain
    for word in ("--privileged", "--volume", "-v", "--mount", "--pid", "--ipc", "--device", "docker.sock"):
        assert not any(word == w or word == "docker.sock" and word in w and w != OTHER.host for w in cmd), word


def test_only_the_capture_profile_may_join_its_hosts_network():
    # Each word of the three that name it counts: another lane, tool or class is no capture profile.
    for change in ({"lane": "scout"}, {"tool": "zeek"}, {"class": "analyze"}):
        with pytest.raises(container.RunError, match=r"may not join its host's network: only the capture profile does, on its sensor \(decision 0007\)$"):
            _capture_argv(_recording(**change))
    with pytest.raises(container.RunError, match="may not join its host's network"):
        container.container_argv(UNWRAPPED, ARGV, "host", NAME, "r1", "lab-001", "scout", "knight-nmap:test", daemon=OTHER)
    # And it runs nowhere else, so it never starts half allowed.
    for network in ("container:g", container.NONE, "bridge", "knight-lab"):
        with pytest.raises(container.RunError, match="the capture profile records its sensor's own network"):
            _capture_argv(network=network)


def test_a_capture_container_is_refused_on_a_vms_daemon_and_with_anything_handed_to_it():
    for name in (daemons.KNIGHT_NET, daemons.KNIGHT_RE):
        with pytest.raises(container.RunError, match="a capture call never runs on knight-net or knight-re"):
            _capture_argv(daemon=daemons.Daemon(name, "unix:///run/some.sock"))
    for more in ({"stdin": True}, {"trust": "/srv/trust.pem"}, {"bundle": "/srv/bundle.pem"}):
        with pytest.raises(container.RunError, match="with no key, trust file or bundle handed to it"):
            _capture_argv(**more)
    with pytest.raises(container.RunError, match=r"runs only on network 'none'"):
        _capture_argv(runtime="runsc")
    for caps in (["NET_ADMIN"], ["NET_RAW"], ["SYS_ADMIN"]):
        with pytest.raises(container.RunError, match="names no capability of its own"):
            _capture_argv(_recording(capabilities=caps))
    bare = {k: v for k, v in _recording().data.items() if k != "seccomp"}
    with pytest.raises(container.RunError, match="names no seccomp file"):
        _capture_argv(profile.Profile(bare))


def test_the_capture_container_runs_as_root_inside_it_with_net_raw_alone_and_no_other_container_does():
    # Failed before the measurement of 2026-12-22: the constant was the powerless user, to whom NET_RAW gives nothing under
    # no-new-privileges, so dumpcap could have opened no packet socket.
    cmd = _capture_argv()
    assert _after(cmd, "--user") == ["0:0"] and _after(cmd, "--cap-add") == ["NET_RAW"] and _after(cmd, "--cap-drop") == ["ALL"]
    assert "no-new-privileges:true" in _after(cmd, "--security-opt") and "--read-only" in cmd and "--privileged" not in cmd
    plain = _capture_argv(profile.load("scout", "nmap"), network="none", seccomp=None)
    assert _after(plain, "--user") == ["65534:65534"] and "--cap-add" not in plain


def test_the_capture_user_is_one_line_and_the_packet_capabilities_have_one_home_each():
    named: dict[str, list[str]] = {}
    for path in sorted((Path(container.__file__).parent).rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Constant) and node.value in ("NET_RAW", "NET_ADMIN", "SYS_ADMIN"):
                named.setdefault(node.value, []).append(path.name)
    # The egress guard holds both, as before; the capture container's NET_RAW is container.CAPTURE_CAPABILITY's alone,
    # and nothing but the guard names NET_ADMIN.
    assert named == {"NET_RAW": ["container.py", "guard.py"], "NET_ADMIN": ["guard.py"]}
    assert container.capture_mode() == {"kind": "host", "capability": "NET_RAW", "user": container.CAPTURE_USER, "kept_in": ["--memory-swap", "{memory}", "--ulimit", "core=1"]}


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
    ("ok", b'{"runtime":"runc"}', "docker inspect did not print a State object"),
    ("ok", b'{"state":{"Status":"exited","ExitCode":0},"runtime":"runc"}', "the State names no OOMKilled true or false"),
    ("ok", b'{"state":{"Status":"exited","OOMKilled":"false","ExitCode":0},"runtime":"runc"}', "the State names no OOMKilled true or false"),
    # The State's own value is never quoted: the daemon's words do not reach a record (knight-re's daemon is not trusted).
    ("ok", dockerinfo.state(3), "the State's exit code is not the 0 docker run gave"),
    ("ok", b'{"state":{"Status":"exited","OOMKilled":false,"ExitCode":false},"runtime":"runc"}', "the State's exit code is not the 0 docker run gave"),
    ("ok", b'{"state":{"Status":"exited","OOMKilled":false},"runtime":"runc"}', "the State's exit code is not the 0 docker run gave"),
    # A State past the cap: read here from the module, so the parameters hold no name the module may lack.
    ("ok", "over-cap", "docker inspect wrote more than {cap} bytes"),
], ids=["inspect-fails", "inspect-hangs", "no-command-line", "not-json", "not-an-object", "state-missing", "field-missing", "field-not-bool",
        "exit-mismatch", "exit-not-int", "exit-missing", "over-cap"])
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


@pytest.mark.parametrize(("inner", "want"), [
    # A real StartedAt and a Status that agrees: the tool ran and exited 127 by itself.
    ({"Status": "exited", "OOMKilled": False, "ExitCode": 127, "StartedAt": "2026-11-27T10:00:00.1Z"}, True),
    # A real StartedAt with a Status that gives no verdict (not "created" or "exited"): the StartedAt decides, True.
    ({"Status": "running", "OOMKilled": False, "ExitCode": 127, "StartedAt": "2026-11-27T10:00:00.1Z"}, True),
    # The zero StartedAt Docker writes when the container runtime refused the command, and its "created" Status agrees.
    ({"Status": "created", "OOMKilled": False, "ExitCode": 127, "StartedAt": "0001-01-01T00:00:00Z"}, False),
    # A zero time Docker did not spell "0001-01-01..." is still never-ran - any year 0000 or 0001.
    ({"Status": "created", "OOMKilled": False, "ExitCode": 127, "StartedAt": "0001-01-01T00:00:00.000000000Z"}, False),
    ({"Status": "created", "OOMKilled": False, "ExitCode": 127, "StartedAt": "0000-01-01T00:00:00Z"}, False),
    # The daemon named no StartedAt: only "exited" reads True, "created" reads False, any other Status is no verdict.
    ({"Status": "created", "OOMKilled": False, "ExitCode": 127}, False),
    ({"Status": "exited", "OOMKilled": False, "ExitCode": 127}, True),
    ({"Status": "running", "OOMKilled": False, "ExitCode": 127}, None),
    # A real StartedAt with a "created" Status disagree, and the tool may or may not have run, so the
    # record never guesses "ran": None. A zero StartedAt is a definitive never-ran, so even an "exited" Status
    # reads False (the zero time is authoritative over the Status), never None.
    ({"Status": "created", "OOMKilled": False, "ExitCode": 127, "StartedAt": "2026-11-27T10:00:00.1Z"}, None),
    ({"Status": "exited", "OOMKilled": False, "ExitCode": 127, "StartedAt": "0001-01-01T00:00:00Z"}, False),
    # An empty (unreadable) StartedAt with a readable Status falls to the Status, "exited" True, "created" False.
    ({"Status": "exited", "OOMKilled": False, "ExitCode": 127, "StartedAt": ""}, True),
    ({"Status": "created", "OOMKilled": False, "ExitCode": 127, "StartedAt": ""}, False),
    # Neither field readable: unknown, so the caller keeps today's class and never guesses the tool ran.
    ({"OOMKilled": False, "ExitCode": 127}, None),
    # Row 14: a StartedAt that is not a readable RFC 3339 time (no 4-digit year and dash) is no verdict, never a guessed
    # "ran" - the fail-open direction `_started_at`'s format guard forbids. With a Status that gives no verdict, each is
    # None. "2026" (too short) also pins the length guard, where a dropped `< 5` would index out of range.
    ({"Status": "running", "OOMKilled": False, "ExitCode": 127, "StartedAt": "abcd-01-01T00:00:00Z"}, None),
    ({"Status": "running", "OOMKilled": False, "ExitCode": 127, "StartedAt": "20261127T100000Z"}, None),
    ({"Status": "running", "OOMKilled": False, "ExitCode": 127, "StartedAt": "2026"}, None),
    # An empty StartedAt and an empty Status both read as no verdict, so the record is None.
    ({"Status": "", "OOMKilled": False, "ExitCode": 127, "StartedAt": ""}, None),
    # A non-string Status is no verdict: an unhashable one (a list) must not reach `dict.get` and raise; a real StartedAt
    # then decides. A hashable non-string (5) also reads as no verdict.
    ({"Status": [], "OOMKilled": False, "ExitCode": 127, "StartedAt": "2026-11-27T10:00:00.1Z"}, True),
    ({"Status": 5, "StartedAt": 5, "OOMKilled": False, "ExitCode": 127}, None),
], ids=["ran", "ran-status-running", "never-ran-zero-start", "zero-start-nanos", "zero-start-year-0000", "created-no-start",
        "exited-no-start", "running-no-start", "ran-but-created-disagrees", "zero-but-exited-false", "empty-start-exited-true",
        "empty-start-created-false", "no-fields", "garbage-year", "no-dash", "too-short", "empty-both", "unhashable-status",
        "wrong-types"])
def test_memory_record_reads_whether_the_container_ever_started(inner, want):
    # Tightened by Row 14: a docker run exit of 125 to 127 is Docker's own only when
    # the container never ran. The State carries that - a real StartedAt once the tool ran, the zero time (year 0000 or
    # 0001) Docker writes when it could not start the process - and the Status agrees or is set aside. True only when the
    # StartedAt is a real time and the Status does not contradict it; None when they disagree; in the Status-only
    # fallback only "exited" is True. memory_record reads it; ExitCode matches the 127 docker run gave, so each reaches
    # memory_record's readable path.
    reply = subprocess.CompletedProcess([], 0, json.dumps({"state": inner, "runtime": "runc"}).encode(), b"")
    rec = container.memory_record(reply, 127)
    assert rec.oom_killed is False and rec.started is want


def test_an_unreadable_memory_record_leaves_started_unknown():
    # When the State cannot be read at all (the inspect failed), started is None, so the caller keeps today's class and
    # never guesses the tool ran.
    rec = container.memory_record(subprocess.CompletedProcess([], 1, b"", b""), 127)
    assert rec.oom_killed is None and rec.started is None


def test_dockerinfo_state_started_false_is_a_create_that_never_ran():
    # The fixture a never-started docker run exit uses: Status "created" and the zero StartedAt, read as started False.
    reply = subprocess.CompletedProcess([], 0, dockerinfo.state(127, started=False), b"")
    assert container.memory_record(reply, 127).started is False
    assert container.memory_record(subprocess.CompletedProcess([], 0, dockerinfo.state(127), b""), 127).started is True


def test_the_started_field_is_not_compared_so_a_record_reads_equal_whatever_the_state_said():
    # `started` is compare=False, so two records that differ only in it are equal, as ran_runtime is.
    # This keeps a record made against a real daemon equal to one a test builds with the default, as the parity and
    # OOM-FC tests rely on; a compared `started` would break record equality for every readable State.
    assert container.MemoryRecord(False, started=True) == container.MemoryRecord(False)
    assert container.MemoryRecord(False, started=True) == container.MemoryRecord(False, started=False)
    assert container.MemoryRecord(None, "why") == container.MemoryRecord(None, "why", started=True)


def test_the_inspect_template_asks_for_the_runtime_beside_the_state():
    # The one inspect _memory runs must ask Docker for the runtime (`.HostConfig.Runtime`) beside the
    # State, as one JSON object, or the runtime check has nothing to read. The fakes match this argv and hard-code
    # their own "runtime" reply key, so a template that dropped or renamed the runtime key would leave every unit test
    # green while, against a real daemon, ran_runtime was always None and a runsc run's count was trusted again - caught
    # only by the live runsc test. Pinning the literal here fails that silent regression in the unit suite.
    assert container.STATE_FORMAT == '{"state":{{json .State}},"runtime":{{json .HostConfig.Runtime}}}'


GOOD_HOLDER_ANSWER = b"oom_kill 3\noom 1\nprocs 1\nlocalevents 0\n"


def test_the_holder_grammar_reads_four_counts():
    # The four lines, in order, each a decimal count: oom_kill and oom from the parent memory.events, procs the parent's
    # child-scope count, localevents whether the parent counts only its own kills.
    assert container.holder_answer(GOOD_HOLDER_ANSWER) == container.HolderAnswer(3, 1, 1, 0)
    # The largest count the grammar admits, 2**63 - 1, still reads, and localevents is 0 or 1.
    big = f"oom_kill {2**63 - 1}\noom 0\nprocs 1\nlocalevents 1\n".encode()
    assert container.holder_answer(big) == container.HolderAnswer(2**63 - 1, 0, 1, 1)


@pytest.mark.parametrize(("raw", "why"), [
    (b"", "the holder wrote nothing"),
    (b"oom_kill x\noom 1\nprocs 1\nlocalevents 0\n", "the holder's answer did not match the fixed grammar"),
    (b"oom_kill -1\noom 1\nprocs 1\nlocalevents 0\n", "the holder's answer did not match the fixed grammar"),
    (b"oom_kill 3\noom 1\nprocs 1\nlocalevents 0\nextra 9\n", "the holder's answer did not match the fixed grammar"),
    (b"oom_kill 3\noom 1\nprocs 1\n", "the holder's answer did not match the fixed grammar"),
    (b'["oom_kill", 3]', "the holder's answer did not match the fixed grammar"),
    (b"null\n", "the holder's answer did not match the fixed grammar"),
    (b"oom_kill 3\noom 1\nlocalevents 0\nprocs 1\n", "the holder's answer did not match the fixed grammar"),
    (b"localevents 0\noom_kill 3\noom 1\nprocs 1\n", "the holder's answer did not match the fixed grammar"),
    (b"oom_kill 3\noom 1\nprocs 1\nlocalevents 2\n", "the holder's answer did not match the fixed grammar"),
    (b"oom_kill 3\noom 1\nprocs 1\nlocalevents 0\x80\n", "the holder's answer did not match the fixed grammar"),
    (b"oom_kill 3 \noom 1\nprocs 1\nlocalevents 0\n", "the holder's answer did not match the fixed grammar"),
])
def test_a_holder_answer_that_is_not_the_grammar_is_unreadable_and_keeps_no_text(raw, why):
    answer = container.holder_answer(raw)
    assert answer == container.HolderAnswer(why=why)
    # Every count is None: nothing the holder wrote is carried, only Knight's own fixed why.
    assert (answer.oom_kill, answer.oom, answer.procs, answer.localevents) == (None, None, None, None)


def test_a_holder_answer_above_two_to_the_sixty_three_is_unreadable():
    raw = f"oom_kill {2**64}\noom 1\nprocs 1\nlocalevents 0\n".encode()
    assert container.holder_answer(raw) == container.HolderAnswer(why="the holder's answer named a count above 2**63 - 1")


def test_a_holder_answer_past_the_cap_is_unreadable_before_it_is_parsed():
    raw = GOOD_HOLDER_ANSWER + b"#" * container.HOLDER_ANSWER_MAX
    assert len(raw) > container.HOLDER_ANSWER_MAX
    assert container.holder_answer(raw) == container.HolderAnswer(why=f"the holder wrote more than {container.HOLDER_ANSWER_MAX} bytes")


def test_a_holder_answer_is_immutable():
    import dataclasses
    answer = container.holder_answer(GOOD_HOLDER_ANSWER)
    with pytest.raises(dataclasses.FrozenInstanceError):
        answer.oom_kill = 99


@pytest.mark.parametrize("field", ["oom_kill", "oom", "procs"])
def test_each_free_count_accepts_the_largest_int64_and_rejects_above_it(field):
    def answer(value):
        counts = {"oom_kill": 0, "oom": 0, "procs": 1, field: value}
        return f"oom_kill {counts['oom_kill']}\noom {counts['oom']}\nprocs {counts['procs']}\nlocalevents 0\n".encode()
    ok = container.holder_answer(answer(2**63 - 1))
    assert ok.why is None and getattr(ok, field) == 2**63 - 1
    for over in (2**63, 2**64):
        assert container.holder_answer(answer(over)) == container.HolderAnswer(why="the holder's answer named a count above 2**63 - 1")


def test_the_cap_is_256_bytes_and_the_boundary_is_exact():
    assert container.HOLDER_ANSWER_MAX == 256
    # A grammar-valid answer of exactly 256 bytes (the first count zero-padded) still parses; one byte more does not.
    at = b"oom_kill " + b"0" * 218 + b"\noom 0\nprocs 1\nlocalevents 0\n"
    assert len(at) == 256
    assert container.holder_answer(at) == container.HolderAnswer(0, 0, 1, 0)
    over = b"oom_kill " + b"0" * 219 + b"\noom 0\nprocs 1\nlocalevents 0\n"
    assert len(over) == 257
    assert container.holder_answer(over) == container.HolderAnswer(why="the holder wrote more than 256 bytes")


@pytest.mark.parametrize("raw", [
    b"oom_kill \noom 1\nprocs 1\nlocalevents 0\n",             # a blank count: [0-9]+ needs a digit
    b"oom_kill 3\noom 1\nprocs 1\nlocalevents 0",              # no final newline
    b"oom_kill 3\r\noom 1\r\nprocs 1\r\nlocalevents 0\r\n",    # a carriage return before each newline
    b"oom_kill  3\noom 1\nprocs 1\nlocalevents 0\n",           # a double space
    b"oom_kill\t3\noom 1\nprocs 1\nlocalevents 0\n",           # a tab for the space
    b" oom_kill 3\noom 1\nprocs 1\nlocalevents 0\n",           # a leading space
    b'"oom_kill 3"',                                           # a JSON string
    b"oom_kill \xef\xbc\x93\noom 1\nprocs 1\nlocalevents 0\n", # a UTF-8 fullwidth digit, not ASCII
])
def test_the_grammar_is_strict_about_separators_newlines_and_digits(raw):
    assert container.holder_answer(raw) == container.HolderAnswer(why="the holder's answer did not match the fixed grammar")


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


# OOM-FC C2: a call that carries an id runs its tool under a per-call parent cgroup held by a holder.
GUARDED_CALL = container.Isolation("knight-lab", "r1", "lab-001", "scout", allowed="172.18.0.2", guard_image="knight-guard:test", holder_image="knight-holder:test", call_id=CALL_ID, attempt=1)
KILL_READ = b"oom_kill 1\noom 1\nprocs 1\nlocalevents 0\n"  # the parent's oom_kill rose: a tool's child was killed for memory


def test_a_call_with_an_id_runs_the_holder_around_its_tool_which_joins_the_parent(monkeypatch):
    box, log = other_daemon(monkeypatch)
    cmds: list[list[str]] = []
    real = container._capture
    monkeypatch.setattr(container, "_capture", lambda cmd, *a, **k: cmds.append(list(cmd)) or real(cmd, *a, **k))
    outcome = box.run(UNWRAPPED, ARGV, "knight-nmap:test", GUARDED_CALL, name=NAME, timeout=7)
    parent = container.holder_parent(NAME, systemd=True)
    kinds = [e[0] for e in log]
    reads = [i for i, k in enumerate(kinds) if k == "holder-read"]
    # The holder is read "before" the tool runs, and "after" the tool's own container is removed; it is removed last,
    # after the tool and the guard. These orderings kill the "read before _discard" and "remove holder first" mutants.
    assert len(reads) == 2
    assert kinds.index("holder-run") < reads[0] < kinds.index("run")
    assert kinds.index("rm") < reads[1] < kinds.index("holder-rm")
    assert kinds.index("remove") < kinds.index("holder-rm")
    # The holder's own docker run: the call labels and the role, no network, and hold <parent>.
    (holder_run,) = [e for e in log if e[0] == "holder-run"]
    hr = holder_run[2]
    assert "knight.role=holder" in hr and f"knight.call={CALL_ID}" in hr
    assert hr[hr.index("--cgroup-parent") + 1] == parent and hr[hr.index("--network") + 1] == "none" and hr[-2:] == ["hold", parent]
    # Each read names the parent, so holder.sh checks its own parent.
    assert all(e[2][-1] == parent for e in log if e[0] == "holder-read")
    # The tool joins the same parent (killing a cgroup_parent=None mutant), and a clean fresh parent reads counted False.
    (tool,) = cmds
    assert tool[tool.index("--cgroup-parent") + 1] == parent
    assert outcome.memory == container.MemoryRecord(False, counted=False) and outcome.memory.count_why is None


def test_the_holders_run_read_and_rm_all_go_to_the_call_s_own_daemon(monkeypatch):
    # The holder's docker run (_holder_start), its read (_holder_read exec) and its removal (_holder_stop rm)
    # must each name the call's own daemon, the one the backend was built on, never the lanes daemon. A mis-route reads a
    # FRESH slice on the wrong daemon both before and after, so the two reads agree and the call records counted False
    # while a real memory kill on the tool's own daemon goes uncounted, a silent false clean; the holder is also left on
    # and removed from the wrong daemon, so reconcile cannot clean the leak. The backend is built on OTHER (a non-lanes
    # daemon) and carries a call id, so all three holder commands run. Each log entry's e[1] is its docker --host triple.
    box, log = other_daemon(monkeypatch)
    box.run(UNWRAPPED, ARGV, "knight-nmap:test", GUARDED_CALL, name=NAME, timeout=7)
    host = ["/usr/bin/docker", "--host", OTHER.host]
    holder_cmds = [e for e in log if e[0] in ("holder-run", "holder-read", "holder-rm")]
    assert {e[0] for e in holder_cmds} == {"holder-run", "holder-read", "holder-rm"}
    for e in holder_cmds:
        assert e[1] == host, f"the {e[0]} went to {e[1]}, not the call's own daemon {host}"


def test_a_clean_call_reads_its_parent_count_as_unchanged(monkeypatch):
    box, _ = other_daemon(monkeypatch, holder_reads=(FRESH_READ, FRESH_READ))
    outcome = box.run(UNWRAPPED, ARGV, "knight-nmap:test", GUARDED_CALL, name=NAME, timeout=7)
    assert outcome.memory == container.MemoryRecord(False, counted=False)


def test_a_parent_whose_count_rose_reads_counted_true(monkeypatch):
    # The lost case: Docker records no kill (OOMKilled false, exit 0), but the parent's oom_kill rose, so the call's own
    # cgroup counted a memory kill Docker's watcher missed.
    box, _ = other_daemon(monkeypatch, holder_reads=(FRESH_READ, KILL_READ))
    outcome = box.run(UNWRAPPED, ARGV, "knight-nmap:test", GUARDED_CALL, name=NAME, timeout=7)
    assert outcome.memory.oom_killed is False and outcome.memory.counted is True and outcome.memory.count_why is None


@pytest.mark.parametrize(("before", "why"), [
    (b"oom_kill 0\noom 0\nprocs 2\nlocalevents 0\n", "the call's cgroup was not empty and zeroed before the tool ran"),
    (b"oom_kill 1\noom 0\nprocs 1\nlocalevents 0\n", "the call's cgroup was not empty and zeroed before the tool ran"),
    (b"not a grammar\n", "the call's cgroup could not be read before the tool ran"),
    (b"oom_kill 0\noom 0\nprocs 1\nlocalevents 1\n", "the call's cgroup counts only its own kills, so a tool's kill would not show"),
])
def test_a_before_read_that_dooms_the_count_does_not_run_the_tool(monkeypatch, before, why):
    # A "before" read that already dooms the count to unknown (the parent was not
    # empty and zeroed, could not be read, or counts only its own kills: cgroup v1, a memory_localevents mount) is known
    # before the tool runs. Since C3 makes such a call end unknown and never done, the tool is not run at all, and the
    # call fails closed with the reason; the holder that did start is still removed.
    box, log = other_daemon(monkeypatch, holder_reads=(before, FRESH_READ))
    cmds: list[list[str]] = []
    real = container._capture
    monkeypatch.setattr(container, "_capture", lambda cmd, *a, **k: cmds.append(list(cmd)) or real(cmd, *a, **k))
    with pytest.raises(container.RunError, match=rf"^{re.escape(why)}; its tool was not run$"):
        box.run(UNWRAPPED, ARGV, "knight-nmap:test", GUARDED_CALL, name=NAME, timeout=7)
    assert cmds == []  # the tool's own container was never started
    assert any(e[0] == "holder-rm" for e in log)  # the started holder is removed


def test_an_after_read_that_cannot_be_told_leaves_the_count_unknown(monkeypatch):
    # The "before" read was usable, so the tool ran; only the "after" read could not be told, so the count is unknown
    # with its own fixed why and the verdict (run.memory_verdict) fails the call closed.
    box, _ = other_daemon(monkeypatch, holder_reads=(FRESH_READ, b"garbage not a grammar"))
    outcome = box.run(UNWRAPPED, ARGV, "knight-nmap:test", GUARDED_CALL, name=NAME, timeout=7)
    assert outcome.memory.counted is None and outcome.memory.count_why == "the call's cgroup could not be read after the tool ran"


def test_a_tool_that_ran_under_a_non_runc_runtime_gives_an_unknown_count(monkeypatch):
    # The default runtime is read and refused before the tool (second_source_unavailable), but a
    # daemon reload could change it inside one call, across the lookup, the holder start and the chain-lock wait. The
    # runtime the container actually ran under is read from its own inspect (`.HostConfig.Runtime`); a clean State under
    # a runtime that is not runc gives an unknown count, in Knight's own fixed words, never a clean count that would let
    # a memory kill go uncounted. Before the fix the inspect read only the State, so a runsc container read counted. The
    # daemon's own runtime string is never printed into the reason (sanitized tier): the record keeps it on
    # ran_runtime for Knight to compare, but count_why names no runtime, so a daemon's word never reaches a reason.
    box, _ = other_daemon(monkeypatch, state=dockerinfo.state(0, runtime="runsc"), holder_reads=(FRESH_READ, FRESH_READ))
    outcome = box.run(UNWRAPPED, ARGV, "knight-nmap:test", GUARDED_CALL, name=NAME, timeout=7)
    assert outcome.memory.oom_killed is False and outcome.memory.ran_runtime == "runsc"
    assert outcome.memory.counted is None
    assert outcome.memory.count_why == "the tool ran under a runtime that is not runc, so the call's cgroup count cannot be trusted"
    assert "runsc" not in outcome.memory.count_why  # the daemon's runtime string never reaches the reason (sanitized tier)


def test_a_stop_during_the_holder_start_records_the_stop_not_an_infra_fault(monkeypatch):
    # A halt, run stop or lane stop after the guard is up kills the holder by its labels, so its
    # start fails here. The recorded stop wins over the holder fault, so the call names the stop and nothing is spent,
    # as a stop before the holder does. Before the fix the holder fault raised before the stop was asked, so the call
    # read a raised RunError (recorded infra_transient) with no stop.
    box, log = other_daemon(monkeypatch, holder="fail")

    def stopped(final: bool) -> str | None:
        # The stop is keyed on what has happened, not on a call count. It lands only once the holder
        # start has been attempted (its docker run is in the log) and only with the guard up, which is how the
        # holder-fault branch asks (stopped(True)). Keying on the log, not "the second True", keeps the test from
        # passing if a future refactor inserts another stop check before the holder.
        return "the lane was stopped" if final and any(e[0] == "holder-run" for e in log) else None

    outcome = box.run(UNWRAPPED, ARGV, "knight-nmap:test", GUARDED_CALL, name=NAME, timeout=7, stopped=stopped)
    assert outcome.stopped == "the lane was stopped" and outcome.proc is None
    assert any(e[0] == "holder-run" for e in log)  # the holder start was attempted, so the stop won over its fault


def test_a_stop_while_the_holder_before_read_faults_records_the_stop_not_the_fault(monkeypatch):
    # The fault sub-branch (container.py:1618): the holder started and its "before" read came
    # back, but that read already dooms the count (localevents 1: the parent counts only its own kills, so a tool's kill
    # would not show). A halt, run stop or lane stop that landed while the read ran wins over the holder fault, exactly
    # as it does over a holder whose start failed: the call names the stop and nothing is spent, instead of the infra
    # close the bare fault raises. Without the stop check in this branch the fault raised whatever had been stopped; with
    # stopped(False) in its place the stop went unrecorded and the fault raised just the same.
    box, log = other_daemon(monkeypatch, holder_reads=(b"oom_kill 0\noom 0\nprocs 1\nlocalevents 1\n", FRESH_READ))

    def stopped(final: bool) -> str | None:
        # Keyed on what has happened, not a call count. It lands only once the "before" read has run
        # (holder-read is in the log) and only with the guard up, which is how the fault branch asks (stopped(True)).
        # Keying on the log keeps the test from passing if a future refactor inserts another stop check before the
        # holder read.
        return "the lane was stopped" if final and any(e[0] == "holder-read" for e in log) else None

    outcome = box.run(UNWRAPPED, ARGV, "knight-nmap:test", GUARDED_CALL, name=NAME, timeout=7, stopped=stopped)
    assert outcome.stopped == "the lane was stopped" and outcome.proc is None
    assert any(e[0] == "holder-run" for e in log) and any(e[0] == "holder-read" for e in log)  # the holder started and was read before the stop won


def test_holder_start_refuses_a_spec_with_no_holder_image(monkeypatch):
    # A holder-path spec (a call id and attempt) must carry the holder image the caller readied and
    # bound before the claim, as the guard image is; _holder_start refuses one that names none, as container_argv
    # refuses a tool whose image was not made ready, instead of quietly ensuring an unbound holder at call time. No
    # caller in src hands it such a spec; before the fix it fell back to an unbound ensure here.
    box, _ = other_daemon(monkeypatch)
    spec = replace(GUARDED_CALL, holder_image=None)
    with pytest.raises(container.RunError, match="no holder image was made ready for this call"):
        box._holder_start("knight.slice/knight-abc123def456.slice", f"{NAME}-holder", spec)


def test_box_run_reports_the_generic_holder_reason_for_a_spec_with_no_holder_image(monkeypatch):
    # The direct _holder_start test above pins the specific "no holder image" wording, but through
    # Docker._run that RunError is caught by the holder except and re-raised as the generic "the holder did not start"
    # reason the call actually ends with, the specific wording kept only as the cause. This pins what box.run reports,
    # so a fake that surfaced the specific wording would be shown not to match the real backend. The tool never runs.
    box, log = other_daemon(monkeypatch)
    spec = replace(GUARDED_CALL, holder_image=None)
    with pytest.raises(container.RunError, match=r"^the holder did not start, so the call's cgroup could not be read; its tool was not run$") as ei:
        box.run(UNWRAPPED, ARGV, "knight-nmap:test", spec, name=NAME, timeout=7)
    assert "no holder image was made ready for this call" in str(ei.value.__cause__)
    assert not any(e[0] == "run" for e in log)  # the tool never started


def test_a_holder_that_will_not_start_does_not_run_the_tool_and_fails_closed(monkeypatch):
    # Once C3 makes an untellable count end unknown and never done, a holder that
    # cannot start is known to doom the verdict, so the tool is not run (it would send its full traffic against the
    # target for a result that can only be unknown) and the call fails closed. A container a failed start may have left
    # is still removed.
    box, log = other_daemon(monkeypatch, holder="fail")
    cmds: list[list[str]] = []
    real = container._capture
    monkeypatch.setattr(container, "_capture", lambda cmd, *a, **k: cmds.append(list(cmd)) or real(cmd, *a, **k))
    with pytest.raises(container.RunError, match=r"^the holder did not start, so the call's cgroup could not be read; its tool was not run$"):
        box.run(UNWRAPPED, ARGV, "knight-nmap:test", GUARDED_CALL, name=NAME, timeout=7)
    assert cmds == []  # the tool never started
    assert any(e[0] == "holder-rm" for e in log)


def test_the_holder_is_removed_even_when_the_guard_removal_raises(monkeypatch):
    # _remove catches only GuardError and DaemonError, so any other exception
    # from guard.stop (the read names a KeyboardInterrupt) would leave the holder standing, since the holder stop sat
    # after the guard removal in the same finally. The holder stop now sits in a finally of its own, so it runs whatever
    # the guard's own removal raised, and a holder is never leaked because its guard's removal failed hard.
    box, log = other_daemon(monkeypatch)

    def interrupt(name, *, daemon):
        log.append(("guard-stop-raised", name))
        raise KeyboardInterrupt

    monkeypatch.setattr(guard, "stop", interrupt)
    with pytest.raises(KeyboardInterrupt):
        box.run(UNWRAPPED, ARGV, "knight-nmap:test", GUARDED_CALL, name=NAME, timeout=7)
    # The guard removal raised, yet the holder was still removed: its rm ran in the finally after the raise.
    assert any(e[0] == "guard-stop-raised" for e in log)
    assert any(e[0] == "holder-rm" for e in log)


def test_ended_keeps_the_fatal_mark_across_a_leftover():
    # A `fatal` run error (a proxied call's trust-file misconfiguration, which no
    # retry mends) raised together with a guard or holder whose removal the daemon did not confirm (`left`) must stay
    # infra_fatal, not fall to failed_run. `ended` raises a FRESH UnstoppedError for the leftover, so it has to carry the
    # fatal mark across, or run._execute (which files infra_fatal only on exc.fatal) reads it as a plain harness failure.
    left = container.RunError("the guard may still stand")
    fatal = container.fatal("a proxied call's trust file could not be written here")
    with pytest.raises(container.UnstoppedError) as fatal_raised:
        container.ended(None, None, fatal, left, 0.0)
    assert fatal_raised.value.fatal is True
    # A plain (non-fatal) failure with the same leftover stays non-fatal, so the mark is carried, never forced on.
    plain = container.RunError("the tool exited 1")
    with pytest.raises(container.UnstoppedError) as plain_raised:
        container.ended(None, None, plain, left, 0.0)
    assert plain_raised.value.fatal is False
    # The run body catches any Exception (not only a RunError), so a failure that carries no `fatal` member at all must
    # still read as non-fatal: the mark is only ever carried from the failure, never invented when it is absent.
    bare = OSError("the daemon socket vanished")
    with pytest.raises(container.UnstoppedError) as bare_raised:
        container.ended(None, None, bare, left, 0.0)
    assert bare_raised.value.fatal is False


FRESH = container.HolderAnswer(0, 0, 1, 0)  # oom_kill, oom, procs, localevents: the holder's clean, fresh read


@pytest.mark.parametrize(("before", "after", "counted", "why"), [
    (FRESH, FRESH, False, None),                                                        # unchanged
    (FRESH, container.HolderAnswer(3, 1, 1, 0), True, None),                            # oom_kill rose: a kill
    (container.HolderAnswer(why="x"), FRESH, None, "could not be read before the tool ran"),
    (container.HolderAnswer(0, 0, 2, 0), FRESH, None, "was not empty and zeroed before the tool ran"),  # procs 2
    (container.HolderAnswer(1, 0, 1, 0), FRESH, None, "was not empty and zeroed before the tool ran"),  # before oom_kill 1
    (container.HolderAnswer(0, 1, 1, 0), FRESH, None, "was not empty and zeroed before the tool ran"),  # before oom 1
    (container.HolderAnswer(0, 0, 1, 1), FRESH, None, "counts only its own kills"),                     # before localevents 1
    (FRESH, container.HolderAnswer(why="y"), None, "could not be read after the tool ran"),
    (FRESH, container.HolderAnswer(0, 0, 1, 1), None, "counts only its own kills"),                     # after localevents 1
    (container.HolderAnswer(), FRESH, None, "could not be read before the tool ran"),                   # before: no counts and no why is unreadable
    (FRESH, container.HolderAnswer(), None, "could not be read after the tool ran"),                    # after: no counts and no why, past a clean before
])
def test_holder_counted_truth_table(before, after, counted, why):
    got_counted, got_why = container.holder_counted(before, after)
    assert got_counted is counted
    assert got_why is None if why is None else (got_why is not None and why in got_why)


def test_holder_argv_locks_the_holders_run():
    argv = container.holder_argv(
        "knight-p.slice", f"{NAME}-holder", "r1", "lab-001", "scout", "knight-holder:test",
        daemon=daemons.lanes(), call_id=CALL_ID, attempt=1, deadline=datetime(2026, 10, 29, 12, 0, tzinfo=UTC),
    )
    words = dockerargv.args(argv)
    assert words[0] == "run" and "--detach" in words
    for flag, value in [("--cgroup-parent", "knight-p.slice"), ("--network", "none"), ("--user", "65534:65534"),
                        ("--memory", container.HOLDER_MEMORY), ("--pids-limit", str(container.HOLDER_PIDS)), ("--cgroupns", "host")]:
        assert words[words.index(flag) + 1] == value
    assert "--read-only" in words and words[words.index("--cap-drop") + 1] == "ALL"
    assert words[words.index("--security-opt") + 1] == "no-new-privileges:true"
    labels = [words[i + 1] for i, w in enumerate(words) if w == "--label"]
    # OOM-FC M2: the real holder carries the full call label set, not only role/call/engagement. A sweep by any one of
    # these reaches a leftover holder; a lane-scoped halt (Docker.kill filters on knight.lane) only reaches it with the
    # lane label, so every label the tool and guard carry is pinned here too.
    assert {"knight.role=holder", f"knight.call={CALL_ID}", "knight.engagement=lab-001", "knight.lane=scout",
            "knight.run=r1", "knight.attempt=1", "knight.deadline=2026-10-29T12:00:00Z"} <= set(labels)
    assert words[-2:] == ["hold", "knight-p.slice"]


def test_holder_argv_takes_the_calls_until_so_the_holder_ends_itself():
    # The holder is told when to give up, the call's own until (the guard's too), as
    # the guard is; a dead Knight then does not leave it holding the parent past the call, and reconcile stays the
    # backstop. Without an until the holder waits with no end, as before.
    until = datetime(2026, 10, 29, 12, 2, tzinfo=UTC)
    with_until = dockerargv.args(container.holder_argv(
        "knight-p.slice", f"{NAME}-holder", "r1", "lab-001", "scout", "knight-holder:test",
        daemon=daemons.lanes(), call_id=CALL_ID, attempt=1, deadline=datetime(2026, 10, 29, 12, 0, tzinfo=UTC), until=until,
    ))
    assert with_until[-4:] == ["hold", "knight-p.slice", "--until", str(int(until.timestamp()))]
    without = dockerargv.args(container.holder_argv(
        "knight-p.slice", f"{NAME}-holder", "r1", "lab-001", "scout", "knight-holder:test", daemon=daemons.lanes(),
    ))
    assert without[-2:] == ["hold", "knight-p.slice"] and "--until" not in without


def test_the_holder_run_carries_the_calls_until_plus_the_end_margin(monkeypatch):
    # The holder's docker run (not only holder_argv) carries the call's own until,
    # plus the end margin that keeps the holder's own end from failing a clean call. A mutant dropping until from
    # _holder_start drops --until from the run and fails here.
    until = datetime(2026, 10, 29, 12, 5, tzinfo=UTC)
    box, log = other_daemon(monkeypatch)
    box.run(UNWRAPPED, ARGV, "knight-nmap:test", replace(GUARDED_CALL, until=until), name=NAME, timeout=7)
    (holder_run,) = [e for e in log if e[0] == "holder-run"]
    expected = str(int((until + timedelta(seconds=container.HOLDER_END_MARGIN_SECONDS)).timestamp()))
    assert holder_run[2][-2:] == ["--until", expected]


def test_the_holder_end_margin_covers_the_post_until_steps():
    # The margin exists so the holder outlives its until long enough for every bounded
    # step between the tool's end and the after-read, a clean call among them: the tool killed at the wrapper's grace
    # past its timeout, its container's kill confirmed, the memory record read, the container discarded, and the holder
    # read, now retried up to HOLDER_READ_TRIES times a HOLDER_RETRY_SECONDS apart on a transient runtime failure. A
    # margin under their sum would let the holder end while a clean call's after-read is still pending, failing it. Tying
    # the constant to every bound catches dropping the margin and bounds the tries and backoff from above (raising any of
    # them, or any step's own bound, past what the margin covers fails here, so the margin is raised, never a bound shortened).
    after_read = container.HOLDER_READ_TRIES * container.HOLDER_READ_SECONDS + (container.HOLDER_READ_TRIES - 1) * container.HOLDER_RETRY_SECONDS
    post_until = container.WRAPPER_GRACE_SECONDS + container.KILL_SECONDS + container.INSPECT_SECONDS + daemons.PS_SECONDS + after_read
    assert container.HOLDER_END_MARGIN_SECONDS >= post_until
    # At least two tries, or a transient flake would never be retried at all, which is the whole point of the fix.
    assert container.HOLDER_READ_TRIES >= 2 and container.HOLDER_START_TRIES >= 2


def test_the_holder_pid_limit_leaves_room_for_runc_init():
    # Runc's exec init joins the holder's leaf for a read and needs its own threads beside
    # the holder's two tasks. A limit of 8 refused them on GitHub's runner (the real cause of the read flake); the fifth
    # measurement showed 32 clears it with memory unchanged, so the limit is at least 32 and the read almost never retries.
    assert container.HOLDER_PIDS >= 32 and container.HOLDER_MEMORY == "16m"


def test_second_source_unavailable_names_runsc_a_non_runc_default_and_knight_re(monkeypatch):
    monkeypatch.setattr(confine, "MEMORY_RECORD", None)
    # The holder's second source cannot watch a tool under gVisor (runsc), nor under
    # a daemon default runtime that is not runc (a runc-class call names no runtime, so it runs under the default), and
    # cannot exist on knight-re. gVisor (the sandbox that actually runs the tool) is named first; then the reasons no
    # retry can fix, knight-re ahead of an unread runtime read, so the "run again" hint is given only where a retry
    # could succeed; a plain runc call on a runc-default daemon is the only one that is fine.
    assert "under gVisor" in container.second_source_unavailable(False, "gvisor", "runc")
    assert "default runtime is not runc" in container.second_source_unavailable(False, "runc", "runsc")
    assert "knight-re" in container.second_source_unavailable(True, "runc", "runc")
    # gVisor is named even on a non-runc default or knight-re (the runtime that runs the tool comes first).
    assert "under gVisor" in container.second_source_unavailable(True, "gvisor", "kata")
    # The default runtime's own string is never printed (sanitized tier): a hostile name reaches no reason. Asserted on
    # the bare word, not "evil\n" (repr would render the newline as backslash-n and pass vacuously).
    assert "evil" not in container.second_source_unavailable(False, "runc", "evil\nruntime")
    assert container.second_source_unavailable(False, "runc", "runc") is None
    # A default runtime that could not be read is refused with a "run the call again" hint.
    unread = container.second_source_unavailable(False, "runc", container.RUNTIME_UNREAD)
    assert unread is not None and "could not be read" in unread and "run the call again" in unread
    # On knight-re a retry can never succeed, so its permanent reason is named ahead of the unread hint: a failed
    # runtime read there does not tell the operator to run the call again.
    on_re = container.second_source_unavailable(True, "runc", container.RUNTIME_UNREAD)
    assert "knight-re" in on_re and "run the call again" not in on_re


def test_knight_trusts_the_record_of_a_memory_kill_that_the_probe_on_knight_re_gave():
    # The word is the maintainer's to set, on the memory probe run inside knight-re. A change here is that choice.
    assert confine.MEMORY_RECORD == "exit_137" and confine.MEMORY_RECORDS == ("exit_137",)


@pytest.mark.parametrize("ruled", [None, "", "holder", "oom_killed", "exit_137"])
def test_only_a_gvisor_call_on_knight_re_is_let_through_by_the_ruled_record(monkeypatch, ruled):
    # The class and the daemon decide together. Every other case keeps its refusal word for word whatever is ruled.
    kept = [(on_re, cls, default) for on_re in (False, True) for cls in ("runc", "gvisor", "vm")
            for default in ("runc", "runsc", "kata", container.RUNTIME_UNREAD) if not (on_re and cls == "gvisor")]
    before = {case: container.second_source_unavailable(*case) for case in kept}
    monkeypatch.setattr(confine, "MEMORY_RECORD", ruled)
    assert {case: container.second_source_unavailable(*case) for case in kept} == before
    said = container.second_source_unavailable(True, "gvisor", "runc")
    assert (said is None) is (ruled == "exit_137") and said in (None, container.MEMORY_UNRULED)


@pytest.mark.parametrize("ruled", ["exit_137"])
def test_a_gvisor_call_on_knight_re_runs_beside_no_holder_once_a_record_is_ruled(monkeypatch, ruled, real_identity):
    # The real backend: no holder is started or read and no daemon is asked for its default runtime, since no image
    # can be loaded there to hold the call's cgroup. The tool runs under runsc on Docker's none network.
    box, log = other_daemon(monkeypatch, state=b'{"state":{"OOMKilled":false,"ExitCode":0,"Status":"exited","StartedAt":"2026-12-25T00:00:00Z"},"runtime":"runsc"}')
    box = container.Docker(daemons.Daemon(daemons.KNIGHT_RE, box.daemon.host))
    monkeypatch.setattr(container, "check_runtime", lambda isolation, identity: None)
    cmds: list[list[str]] = []
    real = container._capture
    monkeypatch.setattr(container, "_capture", lambda cmd, *a, **k: cmds.append(list(cmd)) or real(cmd, *a, **k))
    spec = none_spec(isolation="gvisor", call_id=CALL_ID, attempt=1, deadline=datetime(2026, 10, 29, 12, 0, tzinfo=UTC))
    monkeypatch.setattr(confine, "MEMORY_RECORD", None)
    with pytest.raises(container.RunError, match=r"^no record of a memory kill is trusted for a call under gVisor on knight-re yet .*its tool was not run$"):
        box.run(UNWRAPPED, ARGV, "knight-nmap:test", spec, name=NAME, timeout=7)
    assert cmds == []
    monkeypatch.setattr(confine, "MEMORY_RECORD", ruled)
    outcome = box.run(UNWRAPPED, ARGV, "knight-nmap:test", spec, name=NAME, timeout=7)
    (cmd,) = cmds
    assert cmd[cmd.index("--runtime") + 1] == "runsc" and cmd[cmd.index("--network") + 1] == "none" and "--cgroup-parent" not in cmd
    assert not any("holder" in str(word) for event in log for word in event) and not any(event[0] == "info" for event in log)
    assert outcome.memory == container.MemoryRecord(False) and outcome.memory.ran_runtime == "runsc" and outcome.memory.counted is None


def test_a_runsc_holder_path_call_is_refused_before_its_tool_runs(monkeypatch):
    # A holder-path call whose tool runs under runsc, where the second source cannot watch it, is
    # refused before the tool starts, as a doomed before-read is. runsc is registered and the daemon rootful,
    # so the call clears the runtime judge and reaches the holder decision; nothing runs and the call fails closed.
    fake = fakebackend.FakeBackend()
    fake.answers = {"nmap.service_scan": lambda r: b"<nmaprun/>"}
    reports(fake, monkeypatch, RUNSC_INFO)
    spec = none_spec(isolation="gvisor", call_id=CALL_ID, attempt=1, deadline=datetime(2026, 10, 29, 12, 0, tzinfo=UTC))
    with pytest.raises(container.RunError, match=r"under gVisor.*its tool was not run$") as blocked:
        fake.run(PROF, ARGV, "knight-nmap:test", spec, name=NAME, stopped=lambda guard_up: None)
    assert fake.tools == []
    # A refusal before the tool starts no broker, so the RunError says broker_started
    # False and osint charges the key nothing; the False side of the fake's parity line, beside the True side above.
    assert blocked.value.broker_started is False


def test_a_knight_re_holder_path_call_is_refused_before_its_tool_runs():
    # On knight-re the holder image can never exist (the daemon builds no image and loads only reverse
    # engineering images), so the
    # second source cannot exist; a holder-path call there is refused before its tool runs.
    fake = fakebackend.FakeBackend()
    fake.answers = {"nmap.service_scan": lambda r: b"<nmaprun/>"}
    fake.on_knight_re = True
    with pytest.raises(container.RunError, match=r"knight-re.*its tool was not run$"):
        fake.run(PROF, ARGV, "knight-nmap:test", GUARDED_CALL, name=NAME, stopped=lambda guard_up: None)
    assert fake.tools == []


def test_the_knight_re_holder_reason_says_knight_re_loads_reverse_engineering_images_and_never_the_holder():
    # knight-re loads the images knight re images export saved, so "builds and loads no
    # image" was no longer so. The reason says what holds: it loads no holder. It said the old words before.
    said = container.second_source_unavailable(True, "runc", "runc")
    assert said == ("the call runs on knight-re, which builds no image and loads only the images a reverse engineering "
                    "profile names, so the holder that reads the call's cgroup cannot exist there")
    assert "loads no image" not in (container.second_source_unavailable.__doc__ or "")


def test_the_real_backend_refuses_a_non_runc_default_runtime_before_the_tool(monkeypatch):
    # The real Docker._run (not only the fake) refuses a holder-path call whose daemon's
    # default runtime is not runc, read from the daemon itself (_default_runtime), before the tool runs. A mutant that
    # drops the real refusal (container.py `if blocked is not None:` -> `if False:`) runs the tool and fails this.
    box, _ = other_daemon(monkeypatch, default_runtime="runsc")
    cmds: list[list[str]] = []
    real = container._capture
    monkeypatch.setattr(container, "_capture", lambda cmd, *a, **k: cmds.append(list(cmd)) or real(cmd, *a, **k))
    with pytest.raises(container.RunError, match=r"default runtime is not runc.*its tool was not run$"):
        box.run(UNWRAPPED, ARGV, "knight-nmap:test", GUARDED_CALL, name=NAME, timeout=7)
    assert cmds == []  # the tool's own container was never started


def test_the_real_backend_refuses_a_knight_re_holder_path_call_before_the_tool(monkeypatch):
    # The real Docker._run refuses a holder-path call on knight-re, where the holder can never
    # exist, before the tool runs. Built on a daemon named knight-re (daemons.Daemon.on_knight_re), reusing other_daemon's
    # docker mocks; no tool docker run is made.
    box, _ = other_daemon(monkeypatch)
    re_box = container.Docker(daemons.Daemon(daemons.KNIGHT_RE, box.daemon.host))
    cmds: list[list[str]] = []
    real = container._capture
    monkeypatch.setattr(container, "_capture", lambda cmd, *a, **k: cmds.append(list(cmd)) or real(cmd, *a, **k))
    with pytest.raises(container.RunError, match=r"knight-re.*its tool was not run$"):
        re_box.run(UNWRAPPED, ARGV, "knight-nmap:test", GUARDED_CALL, name=NAME, timeout=7)
    assert cmds == []


def test_holder_parent_is_per_container_and_matches_the_basename_check():
    # The tool and its name lookup have different names, so different parents: a count one leaves never poisons the other.
    tool = container.holder_parent("knight-abc-1", systemd=True)
    resolve = container.holder_parent("knight-abc-1-resolve", systemd=True)
    assert tool != resolve and tool.startswith("knight-") and tool.endswith(".slice")
    # cgroupfs form: the same name with no suffix and no slash, so holder.sh's ${parent##*/} basename equals the whole arg.
    cgroupfs = container.holder_parent("knight-abc-1", systemd=False)
    assert cgroupfs == tool.removesuffix(".slice") and "/" not in cgroupfs


def test_driver_reads_docker_info_once_per_instance_and_falls_back_to_systemd(monkeypatch):
    calls = []

    def bounded(cmd, *a, **k):
        calls.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, b"cgroupfs\n", b"")

    monkeypatch.setattr(daemons, "bounded", bounded)
    box = container.Docker(daemons.lanes())
    assert box._driver() == "cgroupfs" and box._driver() == "cgroupfs"  # cached
    assert len(calls) == 1  # one docker info per instance
    monkeypatch.setattr(daemons, "bounded", lambda *a, **k: subprocess.CompletedProcess([], 1, b"", b"no"))
    assert container.Docker(daemons.lanes())._driver() == "systemd"  # a failed read falls back
    monkeypatch.setattr(daemons, "bounded", lambda *a, **k: subprocess.CompletedProcess([], 0, b"weird\n", b""))
    assert container.Docker(daemons.lanes())._driver() == "systemd"  # an unknown name falls back

    def info_raises(*a, **k):
        raise subprocess.TimeoutExpired([], 5)

    monkeypatch.setattr(daemons, "bounded", info_raises)
    assert container.Docker(daemons.lanes())._driver() == "systemd"  # a read that raises (timeout/OSError/DaemonError) falls back too


@pytest.mark.parametrize("holder_exec", ["nonzero", "hang", "oserror"])
def test_a_holder_whose_before_read_fails_does_not_run_the_tool(monkeypatch, holder_exec):
    # The "before" read is the holder's first exec; when it fails (exits non-zero,
    # hangs past its limit, or cannot run), the count can only be unknown, so the tool is not run and the call fails
    # closed, as a holder that could not start does.
    box, _ = other_daemon(monkeypatch, holder_exec=holder_exec)
    with pytest.raises(container.RunError, match=r"could not be read before the tool ran; its tool was not run$"):
        box.run(UNWRAPPED, ARGV, "knight-nmap:test", GUARDED_CALL, name=NAME, timeout=7)


@pytest.mark.parametrize(("holder_rm", "left"), [("refused", True), ("gone", False)])
def test_a_holder_removal_the_daemon_does_not_confirm_marks_the_call_unstopped(monkeypatch, holder_rm, left):
    box, _ = other_daemon(monkeypatch, holder_rm=holder_rm)
    outcome = box.run(UNWRAPPED, ARGV, "knight-nmap:test", GUARDED_CALL, name=NAME, timeout=7)
    assert outcome.unstopped is left
    assert (outcome.cleanup is not None and f"holder {NAME}-holder may not have been removed" in outcome.cleanup) is left


@pytest.mark.parametrize("path", ["timeout", "keyboard-interrupt", "run-oserror"])
def test_the_holder_is_removed_last_on_every_path_out_of_a_call_with_an_id(monkeypatch, path):
    raises = {"keyboard-interrupt": KeyboardInterrupt(), "run-oserror": PermissionError(13, "Permission denied")}.get(path)
    box, log = other_daemon(monkeypatch, hang=path == "timeout", raises=raises)
    expected = {"timeout": container.RunError, "keyboard-interrupt": KeyboardInterrupt, "run-oserror": PermissionError}[path]
    with pytest.raises(expected):
        box.run(UNWRAPPED, ARGV, "knight-nmap:test", GUARDED_CALL, name=NAME, timeout=7)
    assert log[-1][0] == "holder-rm"


def test_the_count_is_unknown_when_the_tool_removal_was_not_confirmed(monkeypatch):
    # The tool's container may still stand, so the after read is not judged; the count stays unknown, not a false clean.
    box, _ = other_daemon(monkeypatch, rm="refused", holder_reads=(FRESH_READ, FRESH_READ))
    outcome = box.run(UNWRAPPED, ARGV, "knight-nmap:test", GUARDED_CALL, name=NAME, timeout=7)
    assert outcome.memory.counted is None
    assert outcome.memory.count_why == "the tool's container may not have been removed, so its cgroup count is not final"


def test_a_stop_during_the_holder_start_keeps_the_tool_from_starting(monkeypatch):
    # OOM-FC fix: the stop and the window are re-checked after the holder start, so a stop that lands while the holder
    # starts keeps the tool from starting and the holder is removed.
    box, log = other_daemon(monkeypatch)
    cmds: list[list[str]] = []
    monkeypatch.setattr(container, "_capture", lambda cmd, *a, **k: cmds.append(list(cmd)) or subprocess.CompletedProcess(cmd, 0, b"", b""))

    def stopped(guard_up):
        # None until the holder has been read; then a stop, but only when asked with the guard up, which is how the
        # re-check after the holder start asks (stopped(True)): a stopped(False) there would let the tool start.
        return "the lane was stopped" if guard_up and any(e[0] == "holder-read" for e in log) else None

    outcome = box.run(UNWRAPPED, ARGV, "knight-nmap:test", GUARDED_CALL, name=NAME, timeout=7, stopped=stopped)
    assert outcome.stopped == "the lane was stopped"
    assert not cmds  # the tool never ran
    assert any(e[0] == "holder-rm" for e in log)  # the started holder was removed


def test_holder_image_is_the_holder_folder_built_on_the_daemon(monkeypatch):
    # HOLDER_FOLDER names the holder's build folder, made ready on the daemon as the guard's image is. The run loop's
    # tests patch holder_image to a tag, so the folder and the return are pinned here, on holder_image itself.
    seen = []
    monkeypatch.setattr(container.images, "ensure", lambda folder, **k: seen.append((folder, k.get("engagement"))) or "knight-holder:built")
    tag = container.Docker(daemons.lanes()).holder_image("lab-001")
    assert tag == "knight-holder:built" and seen == [("holder", "lab-001")] and container.HOLDER_FOLDER == "holder"


def test_holder_read_names_each_failure_in_knights_own_words(monkeypatch):
    # Every _holder_read failure is a HolderAnswer with None counts and Knight's fixed why; the run loop maps them all
    # to one count_why, so each fixed why is pinned here, on _holder_read, where deleting one branch changes it.
    box = container.Docker(daemons.lanes())
    monkeypatch.setattr(daemons, "bounded", lambda *a, **k: subprocess.CompletedProcess(a[0], 0, FRESH_READ, b""))
    assert box._holder_read("not a name", "knight-p.slice").why == "the holder's name is not a container name"
    monkeypatch.setattr(daemons, "bounded", lambda *a, **k: subprocess.CompletedProcess(a[0], 3, b"", b"holder is gone"))
    assert box._holder_read(f"{NAME}-holder", "knight-p.slice").why == "the holder exited 3 without an answer"


def test_holder_read_when_the_exec_cannot_be_built_is_unreadable():
    class ArgvRaises:
        host = None

        def argv(self, *a):
            raise daemons.DaemonError("cannot build exec")

        def env(self):
            return {}

    ans = container.Docker(ArgvRaises())._holder_read(f"{NAME}-holder", "knight-p.slice")
    assert ans.why == "the holder's answer could not be read: the docker exec could not be built" and ans.oom_kill is None


@pytest.mark.parametrize(("fail", "match"), [
    ("timeout", rf"^the holder did not start in {container.HOLDER_START_SECONDS} seconds$"),
    ("oserror", r"^the holder could not be started: "),
    ("nonzero", r"^the holder did not start: holderbootfail$"),
])
def test_holder_start_names_each_failure_in_knights_own_words(monkeypatch, fail, match):
    # Every _holder_start failure is a RunError the run loop swallows into one count_why, so each message is pinned
    # here: the timeout, the OSError, and the non-zero exit whose last stderr line is parsed (never a fallback).
    monkeypatch.setattr(container.Docker, "holder_image", lambda self, engagement=None, **k: "knight-holder:test")

    def bounded(argv, *a, **k):
        if fail == "timeout":
            raise subprocess.TimeoutExpired(argv, 15)
        if fail == "oserror":
            raise PermissionError(13, "Permission denied")
        return subprocess.CompletedProcess(argv, 1, b"", b"docker: Error\nholderbootfail\n")

    monkeypatch.setattr(daemons, "bounded", bounded)
    with pytest.raises(container.RunError, match=match):
        container.Docker(daemons.lanes())._holder_start("knight-p.slice", f"{NAME}-holder", GUARDED_CALL)


def test_holder_start_waits_on_the_daemon_as_long_as_a_guards_docker_run_does(monkeypatch):
    # The holder's docker run is the guard's command shape on the same daemon, so it takes the guard's
    # bound. At 15 seconds a daemon that stalled 16 seconds under other lanes' builds refused the call.
    # Here the daemon answers after 20 seconds: a bound under that times out, as the real one would.
    monkeypatch.setattr(container.Docker, "holder_image", lambda self, engagement=None, **k: "knight-holder:test")
    seen = []

    def bounded(argv, seconds, *a, **k):
        seen.append(seconds)
        if seconds < 20:
            raise subprocess.TimeoutExpired(argv, seconds)
        return subprocess.CompletedProcess(argv, 0, b"deadbeef\n", b"")

    monkeypatch.setattr(daemons, "bounded", bounded)
    container.Docker(daemons.lanes())._holder_start("knight-p.slice", f"{NAME}-holder", GUARDED_CALL)
    assert seen == [guard.START_SECONDS]
    assert container.HOLDER_START_SECONDS == guard.START_SECONDS


# A docker exec or run the runtime could not bring up ("procReady not received", runc under
# the runner's load, exit in the 125 to 128 range) is a transient failure of the holder, not a cgroup Knight cannot read,
# so the read and the start are retried; holder.sh's own exit, a timeout, a gone holder and a signal death (129+) are not.

@pytest.mark.parametrize("code", [125, 126, 127, 128])
def test_holder_read_retries_a_transient_exec_failure_then_reads(monkeypatch, code):
    # Each code in Docker's "could not start" range (the runner's diagnostic saw 128) is retried; the second try reads
    # the parent clean, so the transient exec failure does not fail the call, and one backoff ran before the retry.
    slept = []
    monkeypatch.setattr(time, "sleep", lambda s: slept.append(s))
    outs = iter([subprocess.CompletedProcess([], code, b"", b"procReady not received"), subprocess.CompletedProcess([], 0, FRESH_READ, b"")])
    calls = []

    def bounded(argv, *a, **k):
        calls.append(argv)
        return next(outs)

    monkeypatch.setattr(daemons, "bounded", bounded)
    ans = container.Docker(daemons.lanes())._holder_read(f"{NAME}-holder", "knight-p.slice")
    assert ans.why is None and ans.oom_kill == 0 and ans.procs == 1
    assert ans.retried is True   # the answer carries that it came from a retry, so holder_counted can fail a risen count closed
    assert len(calls) == 2 and slept == [container.HOLDER_RETRY_SECONDS]


def test_holder_read_a_transient_exec_failure_that_never_clears_stays_unreadable(monkeypatch):
    # Three different in-range exits: every try fails, so the read stays unreadable and fails closed; the last reason is
    # kept, it was tried HOLDER_READ_TRIES times, and a backoff ran between each try.
    slept = []
    monkeypatch.setattr(time, "sleep", lambda s: slept.append(s))
    outs = iter([125, 126, 128])
    calls = []

    def bounded(argv, *a, **k):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, next(outs), b"", b"procReady not received")

    monkeypatch.setattr(daemons, "bounded", bounded)
    ans = container.Docker(daemons.lanes())._holder_read(f"{NAME}-holder", "knight-p.slice")
    assert ans.why == "the holder exited 128 without an answer" and ans.oom_kill is None
    assert len(calls) == container.HOLDER_READ_TRIES == 3
    assert slept == [container.HOLDER_RETRY_SECONDS] * (container.HOLDER_READ_TRIES - 1)


@pytest.mark.parametrize("code", [-9, 1, 2, 3, 124, 129, 137])
def test_holder_read_an_exit_outside_the_runtime_range_is_not_retried(monkeypatch, code):
    # holder.sh's own refusal (2, 3), a gone holder (1), an in-between exit (124), a docker CLI killed by a signal (a
    # negative return code) and a signal death of the exec'd process (129, 137) are read once and fail closed. Not
    # retrying 137 is the point: a read process the kernel killed for memory must not have a retry reinterpret the
    # parent's risen count as the tool's kill.
    monkeypatch.setattr(time, "sleep", lambda s: pytest.fail(f"exit {code} must not be retried"))
    calls = []

    def bounded(argv, *a, **k):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, code, b"", b"")

    monkeypatch.setattr(daemons, "bounded", bounded)
    ans = container.Docker(daemons.lanes())._holder_read(f"{NAME}-holder", "knight-p.slice")
    assert ans.why == f"the holder exited {code} without an answer" and len(calls) == 1


@pytest.mark.parametrize(("exc", "why"), [
    (subprocess.TimeoutExpired([], 5), f"the holder did not answer in {container.HOLDER_READ_SECONDS} seconds"),
    (PermissionError(13, "Permission denied"), "the holder's answer could not be read: the docker exec could not run"),
    (daemons.DaemonError("boom"), "the holder's answer could not be read: the docker exec could not run"),
])
def test_holder_read_a_timeout_or_a_failed_spawn_is_not_retried(monkeypatch, exc, why):
    # A timeout or an exec that could not be spawned is not a runtime start exit, so it is read once and fails closed;
    # retrying them would burn the call's window on a hung daemon.
    monkeypatch.setattr(time, "sleep", lambda s: pytest.fail("a timeout or a failed spawn must not be retried"))
    calls = []

    def bounded(argv, *a, **k):
        calls.append(argv)
        raise exc

    monkeypatch.setattr(daemons, "bounded", bounded)
    ans = container.Docker(daemons.lanes())._holder_read(f"{NAME}-holder", "knight-p.slice")
    assert ans.why == why and len(calls) == 1


def test_holder_read_a_transient_then_a_timeout_returns_the_timeout(monkeypatch):
    # A mixed sequence: a transient 125 is retried, and the second try's timeout is then returned as it stands.
    monkeypatch.setattr(time, "sleep", lambda s: None)
    outs = iter([125, subprocess.TimeoutExpired([], 5)])
    calls = []

    def bounded(argv, *a, **k):
        calls.append(argv)
        out = next(outs)
        if isinstance(out, BaseException):
            raise out
        return subprocess.CompletedProcess(argv, out, b"", b"procReady not received")

    monkeypatch.setattr(daemons, "bounded", bounded)
    ans = container.Docker(daemons.lanes())._holder_read(f"{NAME}-holder", "knight-p.slice")
    assert ans.why == f"the holder did not answer in {container.HOLDER_READ_SECONDS} seconds" and len(calls) == 2


@pytest.mark.parametrize("code", [125, 126, 127, 128])
def test_holder_start_retries_a_transient_run_failure_then_starts(monkeypatch, code):
    # Each in-range exit is retried; the second try starts the holder, so no RunError, the failed try's container is
    # removed first, and one backoff ran before the retry.
    slept, stops = [], []
    monkeypatch.setattr(time, "sleep", lambda s: slept.append(s))
    monkeypatch.setattr(container.Docker, "_holder_stop", lambda self, name: stops.append(name))
    monkeypatch.setattr(container.Docker, "_holder_leftover", lambda self, name, run_id: "ours")  # the leftover is this run's own, so it is removed and the retry proceeds
    outs = iter([subprocess.CompletedProcess([], code, b"", b"procReady not received"), subprocess.CompletedProcess([], 0, b"deadbeef\n", b"")])
    calls = []

    def bounded(argv, *a, **k):
        calls.append(argv)
        return next(outs)

    monkeypatch.setattr(daemons, "bounded", bounded)
    container.Docker(daemons.lanes())._holder_start("knight-p.slice", f"{NAME}-holder", GUARDED_CALL)
    assert len(calls) == 2 and stops == [f"{NAME}-holder"] and slept == [container.HOLDER_RETRY_SECONDS]


def test_holder_start_a_transient_run_failure_that_never_clears_still_fails_closed(monkeypatch):
    # Three different in-range exits with different stderr: every try fails, the last reason is raised, it was tried
    # HOLDER_START_TRIES times, the leftover was removed before every retry, and a backoff ran between each.
    slept, stops = [], []
    monkeypatch.setattr(time, "sleep", lambda s: slept.append(s))
    monkeypatch.setattr(container.Docker, "_holder_stop", lambda self, name: stops.append(name))
    monkeypatch.setattr(container.Docker, "_holder_leftover", lambda self, name, run_id: "ours")
    outs = iter([(125, b"first fail\n"), (126, b"second fail\n"), (128, b"last fail\n")])
    calls = []

    def bounded(argv, *a, **k):
        calls.append(argv)
        code, err = next(outs)
        return subprocess.CompletedProcess(argv, code, b"", err)

    monkeypatch.setattr(daemons, "bounded", bounded)
    with pytest.raises(container.RunError, match=r"^the holder did not start: last fail$"):
        container.Docker(daemons.lanes())._holder_start("knight-p.slice", f"{NAME}-holder", GUARDED_CALL)
    assert len(calls) == container.HOLDER_START_TRIES == 3
    assert stops == [f"{NAME}-holder"] * (container.HOLDER_START_TRIES - 1)
    assert slept == [container.HOLDER_RETRY_SECONDS] * (container.HOLDER_START_TRIES - 1)


@pytest.mark.parametrize("code", [1, 2, 3, 124, 129, 137])
def test_holder_start_an_exit_outside_the_runtime_range_is_not_retried(monkeypatch, code):
    # An exit the daemon did not use for a start it could not run (below 125, or a signal death at 129 and up) is raised
    # at once, with no cleanup or backoff, since a retry could not help.
    monkeypatch.setattr(time, "sleep", lambda s: pytest.fail(f"exit {code} must not be retried"))
    monkeypatch.setattr(container.Docker, "_holder_stop", lambda self, name: pytest.fail("no cleanup without a retry"))
    calls = []

    def bounded(argv, *a, **k):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, code, b"", b"holderbootfail\n")

    monkeypatch.setattr(daemons, "bounded", bounded)
    with pytest.raises(container.RunError, match=r"^the holder did not start: holderbootfail$"):
        container.Docker(daemons.lanes())._holder_start("knight-p.slice", f"{NAME}-holder", GUARDED_CALL)
    assert len(calls) == 1


@pytest.mark.parametrize(("exc", "match"), [
    (subprocess.TimeoutExpired([], 15), rf"^the holder did not start in {container.HOLDER_START_SECONDS} seconds$"),
    (PermissionError(13, "Permission denied"), r"^the holder could not be started: "),
])
def test_holder_start_a_timeout_or_a_failed_spawn_is_not_retried(monkeypatch, exc, match):
    # A timeout or a run that could not be spawned is raised at once, not retried, so a hung daemon does not burn the
    # call's window on three tries.
    monkeypatch.setattr(time, "sleep", lambda s: pytest.fail("a timeout or a failed spawn must not be retried"))
    monkeypatch.setattr(container.Docker, "_holder_stop", lambda self, name: pytest.fail("no cleanup without a retry"))
    calls = []

    def bounded(argv, *a, **k):
        calls.append(argv)
        raise exc

    monkeypatch.setattr(daemons, "bounded", bounded)
    with pytest.raises(container.RunError, match=match):
        container.Docker(daemons.lanes())._holder_start("knight-p.slice", f"{NAME}-holder", GUARDED_CALL)
    assert len(calls) == 1


def test_holder_start_stops_retrying_when_the_cleanup_cannot_be_confirmed(monkeypatch):
    # If a failed try's container cannot be confirmed removed, a retry would only hit its name, so the retries stop and
    # the original runtime failure is raised, not a name conflict.
    monkeypatch.setattr(time, "sleep", lambda s: pytest.fail("no wait after an unconfirmed cleanup"))
    monkeypatch.setattr(container.Docker, "_holder_leftover", lambda self, name, run_id: "ours")  # ours, so the label check passes and the unconfirmed cleanup is what stops the retries
    monkeypatch.setattr(container.Docker, "_holder_stop", lambda self, name: container.RunError("holder may stand"))
    calls = []

    def bounded(argv, *a, **k):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 125, b"", b"docker: Error\nprocReady not received\n")

    monkeypatch.setattr(daemons, "bounded", bounded)
    with pytest.raises(container.RunError, match=r"^the holder did not start: procReady not received$"):
        container.Docker(daemons.lanes())._holder_start("knight-p.slice", f"{NAME}-holder", GUARDED_CALL)
    assert len(calls) == 1


def test_holder_start_a_transient_then_an_out_of_range_exit_stops_with_that_exit(monkeypatch):
    # A mixed sequence: a transient 125 is retried, then an out-of-range exit (1) is raised on the second try.
    monkeypatch.setattr(time, "sleep", lambda s: None)
    monkeypatch.setattr(container.Docker, "_holder_stop", lambda self, name: None)
    monkeypatch.setattr(container.Docker, "_holder_leftover", lambda self, name, run_id: "ours")
    outs = iter([(125, b"procReady not received\n"), (1, b"holderbootfail\n")])
    calls = []

    def bounded(argv, *a, **k):
        calls.append(argv)
        code, err = next(outs)
        return subprocess.CompletedProcess(argv, code, b"", err)

    monkeypatch.setattr(daemons, "bounded", bounded)
    with pytest.raises(container.RunError, match=r"^the holder did not start: holderbootfail$"):
        container.Docker(daemons.lanes())._holder_start("knight-p.slice", f"{NAME}-holder", GUARDED_CALL)
    assert len(calls) == 2


def test_holder_read_on_the_first_try_does_not_wait(monkeypatch):
    # The happy path is unchanged: a clean read on the first try returns at once, with no backoff before it.
    monkeypatch.setattr(time, "sleep", lambda s: pytest.fail("no wait before the first read"))
    calls = []

    def bounded(argv, *a, **k):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, FRESH_READ, b"")

    monkeypatch.setattr(daemons, "bounded", bounded)
    ans = container.Docker(daemons.lanes())._holder_read(f"{NAME}-holder", "knight-p.slice")
    assert ans.why is None and ans.retried is False and len(calls) == 1


def test_holder_start_on_the_first_try_does_not_clean_up_or_wait(monkeypatch):
    # The happy path is unchanged: a holder that starts on the first try is not preceded by a cleanup or a backoff.
    monkeypatch.setattr(time, "sleep", lambda s: pytest.fail("no wait before the first try"))
    monkeypatch.setattr(container.Docker, "_holder_stop", lambda self, name: pytest.fail("no cleanup before the first try"))
    calls = []

    def bounded(argv, *a, **k):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, b"deadbeef\n", b"")

    monkeypatch.setattr(daemons, "bounded", bounded)
    container.Docker(daemons.lanes())._holder_start("knight-p.slice", f"{NAME}-holder", GUARDED_CALL)
    assert len(calls) == 1


@pytest.mark.parametrize(("retried", "after_kill", "expected"), [
    (True, 1, (None, "the holder's read was retried, so a count that rose on it cannot be told from the tool's own kill")),
    (False, 1, (True, None)),
    (True, 0, (False, None)),
])
def test_holder_counted_a_count_that_rose_on_a_retried_read_is_unknown(retried, after_kill, expected):
    # A count that rose on a retried after-read is unknown, since the retried try's own exec,
    # killed for memory, would have raised the parent's count too. A rise on a read that was not retried is still a kill,
    # and a retried read whose count did not rise is still a clean False.
    before = container.HolderAnswer(oom_kill=0, oom=0, procs=1, localevents=0)
    after = container.HolderAnswer(oom_kill=after_kill, oom=after_kill, procs=1, localevents=0, retried=retried)
    assert container.holder_counted(before, after) == expected


def test_holder_leftover_is_ours_absent_or_foreign(monkeypatch):
    # _holder_leftover tells a start retry whether it may remove a same-named container: "ours" (this run's knight.run
    # label), "absent" (no such container), or "foreign" (another or empty label, or an unreadable state). Only "ours"
    # and "absent" are removed; "foreign" stops the retries, so a container this run did not make, or one whose owner
    # cannot be told, is never force-removed.
    box = container.Docker(daemons.lanes())
    monkeypatch.setattr(daemons, "bounded", lambda *a, **k: subprocess.CompletedProcess(a[0], 0, b"r1\n", b""))
    assert box._holder_leftover(f"{NAME}-holder", "r1") == "ours"
    monkeypatch.setattr(daemons, "bounded", lambda *a, **k: subprocess.CompletedProcess(a[0], 0, b"another-run\n", b""))
    assert box._holder_leftover(f"{NAME}-holder", "r1") == "foreign"
    monkeypatch.setattr(daemons, "bounded", lambda *a, **k: subprocess.CompletedProcess(a[0], 0, b"\n", b""))
    assert box._holder_leftover(f"{NAME}-holder", "r1") == "foreign"   # an empty label is not provably ours
    monkeypatch.setattr(daemons, "bounded", lambda *a, **k: subprocess.CompletedProcess(a[0], 1, b"", b"Error: No such container: x\n"))
    assert box._holder_leftover(f"{NAME}-holder", "r1") == "absent"
    monkeypatch.setattr(daemons, "bounded", lambda *a, **k: subprocess.CompletedProcess(a[0], 1, b"", b"Error: the daemon is unreachable\n"))
    assert box._holder_leftover(f"{NAME}-holder", "r1") == "foreign"   # a non-zero that is not "no such container" is unreadable

    def raises(*a, **k):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(daemons, "bounded", raises)
    assert box._holder_leftover(f"{NAME}-holder", "r1") == "foreign"   # a docker command that could not run is not provably ours


def test_holder_start_leaves_a_foreign_labelled_leftover_and_fails_closed(monkeypatch):
    # On a retry, a container with this name but another run's label is one this run did not make: it is not removed, the
    # retries stop, and the first failure is raised rather than force-removing a container that is not ours.
    monkeypatch.setattr(time, "sleep", lambda s: pytest.fail("no backoff after refusing to remove a foreign leftover"))
    monkeypatch.setattr(container.Docker, "_holder_leftover", lambda self, name, run_id: "foreign")
    monkeypatch.setattr(container.Docker, "_holder_stop", lambda self, name: pytest.fail("a foreign leftover must not be removed"))
    calls = []

    def bounded(argv, *a, **k):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 125, b"", b"docker: Error\nname already in use\n")

    monkeypatch.setattr(daemons, "bounded", bounded)
    with pytest.raises(container.RunError, match=r"^the holder did not start: name already in use$"):
        container.Docker(daemons.lanes())._holder_start("knight-p.slice", f"{NAME}-holder", GUARDED_CALL)
    assert len(calls) == 1


def test_holder_start_a_daemon_error_propagates(monkeypatch):
    # A DaemonError (the daemon command could not be built or run) is not a start exit the retry weighs; it propagates, as
    # the docstring says, and the caller fails the call closed.
    def bounded(*a, **k):
        raise daemons.DaemonError("cannot reach the daemon")

    monkeypatch.setattr(daemons, "bounded", bounded)
    with pytest.raises(daemons.DaemonError, match="cannot reach the daemon"):
        container.Docker(daemons.lanes())._holder_start("knight-p.slice", f"{NAME}-holder", GUARDED_CALL)


def test_holder_stop_when_the_rm_raises_reports_the_holder_may_stand(monkeypatch):
    # docker rm raising (not just exiting non-zero) still leaves a holder that may stand: its reason is reported, as a
    # tool container's is, so reconcile removes it.
    def failure(*a, **k):
        raise daemons.DaemonError("docker rm blew up")

    monkeypatch.setattr(daemons, "failure", failure)
    why = container.Docker(daemons.lanes())._holder_stop(f"{NAME}-holder")
    assert isinstance(why, container.RunError) and "docker rm blew up" in str(why)


def test_a_call_with_no_id_runs_the_tool_with_no_parent_or_count(monkeypatch):
    # No call id, so no holder runs: `parent` keeps its init (None), the after-read is skipped, and the record carries
    # no count. The init must stand, or the after-read's `if parent is not None` has no parent to read.
    box, log = other_daemon(monkeypatch)
    outcome = box.run(UNWRAPPED, ARGV, "knight-nmap:test", GUARDED, name=NAME, timeout=7)
    assert outcome.memory is not None and outcome.memory.counted is None and outcome.memory.count_why is None
    assert not any(e[0] in ("holder-run", "holder-read", "holder-rm") for e in log)


def test_a_window_that_ends_while_the_holder_starts_runs_no_tool(monkeypatch):
    # The holder's start and before-read take time, so the window is re-checked after them: a deadline that passed
    # meanwhile starts no tool, closes the call and removes the holder, exactly as the guard's and broker's starts do.
    box, log = other_daemon(monkeypatch)
    start = datetime(2026, 11, 5, 12, 0, tzinfo=UTC)
    deadline = start + timedelta(seconds=60)

    def clock():
        return deadline if any(e[0] == "holder-read" for e in log) else start

    outcome = box.run(UNWRAPPED, ARGV, "knight-nmap:test", GUARDED_CALL, name=NAME, timeout=300, deadline=deadline, clock=clock)
    assert not any(e[0] == "run" for e in log)  # the tool never ran
    assert outcome.closed and outcome.stopped == "the engagement window ended before the tool started"
    assert any(e[0] == "holder-rm" for e in log)  # the started holder was removed


def test_the_holder_start_cuts_the_tools_timeout_and_the_cut_shows_on_a_timeout(monkeypatch):
    # The time the holder's start and read take comes off the tool's timeout, and the cut is marked so a timeout within
    # the window is told apart from the window itself. The guard start does not cut here (the window is wider than the
    # timeout then); only the holder's does, so the mark comes from the holder re-cap, not the guard's.
    box, log = other_daemon(monkeypatch, hang=True)
    start = datetime(2026, 11, 5, 12, 0, tzinfo=UTC)
    deadline = start + timedelta(seconds=70)

    def clock():
        return start + timedelta(seconds=20) if any(e[0] == "holder-read" for e in log) else start

    with pytest.raises(container.RunError) as raised:
        box.run(UNWRAPPED, ARGV, "knight-nmap:test", GUARDED_CALL, name=NAME, timeout=60, deadline=deadline, clock=clock)
    assert getattr(raised.value, "window_cut", False) is True


@pytest.mark.parametrize("mode", ["oserror", "timeout", "daemon-error", "nonzero-exit"])
def test_a_default_runtime_read_that_fails_is_not_runc_and_is_not_cached(monkeypatch, mode):
    # A default-runtime read that fails, whether it raises any of the three the except catches (a timeout, an OS error,
    # a daemon error) or the daemon exits non-zero, is not taken as runc and is not cached, so a daemon whose default is
    # runsc cannot slip past the holder-path refusal on one failed read, and one failed read never poisons the instance:
    # a later read is taken and cached. The check is pre-commit, so the refusal spends nothing.
    box, _ = other_daemon(monkeypatch)
    box._default_rt = None
    calls = []
    raises = {
        "oserror": OSError(13, "the daemon socket could not be reached"),
        "timeout": subprocess.TimeoutExpired(["docker", "info"], 1),
        "daemon-error": daemons.DaemonError("no usable docker daemon is named for this work"),
    }

    def fails(*a, **k):
        calls.append(1)
        if mode in raises:
            raise raises[mode]
        return subprocess.CompletedProcess(["docker", "info"], 1, b"", b"the daemon is not up")

    monkeypatch.setattr(daemons, "bounded", fails)
    assert box._default_runtime() == container.RUNTIME_UNREAD
    assert box._default_rt is None  # a failed read does not pin the runtime
    assert box._default_runtime() == container.RUNTIME_UNREAD and len(calls) == 2  # it reads again, never a cached fallback
    # A later read that succeeds is taken and cached, so one transient failure does not fail every later holder-path call.
    monkeypatch.setattr(daemons, "bounded", lambda *a, **k: subprocess.CompletedProcess(["docker", "info"], 0, b"runc\n", b""))
    assert box._default_runtime() == "runc" and box._default_rt == "runc"


def test_the_real_backend_refuses_a_holder_path_call_whose_runtime_read_fails_before_the_commit(monkeypatch):
    # A holder-path call whose default-runtime read fails (here a non-zero docker info exit) is
    # refused before the commit, as a transient the call may run again, so a runsc-default daemon is never trusted on a
    # failed read. Nothing is committed and no tool runs.
    box, log = other_daemon(monkeypatch, default_runtime_exit=1)
    committed = []
    with pytest.raises(container.RunError, match=r"default runtime could not be read.*run the call again"):
        box.run(UNWRAPPED, ARGV, "knight-nmap:test", GUARDED_CALL, name=NAME, timeout=7, commit=lambda **kw: committed.append(kw))
    assert committed == []  # refused before the commit, so nothing is spent
    assert not any(e[0] == "run" for e in log)  # the tool never ran


def test_a_bound_holder_image_is_used_as_is_without_re_ensuring(monkeypatch):
    # The holder image the caller made ready and bound before the claim is used as given; the fallback that ensures one
    # (self.holder_image) is only for a spec that names none. A bound image is never re-ensured, so a holder folder that
    # changed after the claim cannot slip a different image past the binding.
    box, log = other_daemon(monkeypatch)
    monkeypatch.setattr(container.Docker, "holder_image", lambda self, engagement=None, **k: pytest.fail("a bound holder image must not be re-ensured"))
    box.run(UNWRAPPED, ARGV, "knight-nmap:test", replace(GUARDED_CALL, holder_image="knight-holder:bound"), name=NAME, timeout=7)
    started = next(e for e in log if e[0] == "holder-run")
    assert "knight-holder:bound" in started[2]


def test_a_window_that_ends_during_the_holder_spends_no_commit(monkeypatch):
    # The holder starts and reads before the commit, so a window that ends while the holder runs
    # starts no tool and writes no commit, and nothing the call would spend is spent. Before the holder moved ahead of
    # the commit, or without the window re-check after it, the commit ran first and the kill-path call spent its budget.
    box, log = other_daemon(monkeypatch)
    start = datetime(2026, 11, 5, 12, 0, tzinfo=UTC)
    deadline = start + timedelta(seconds=60)

    def clock():
        return deadline if any(e[0] == "holder-read" for e in log) else start

    def commit(**kw):
        log.append(("commit",))
        return None

    outcome = box.run(UNWRAPPED, ARGV, "knight-nmap:test", GUARDED_CALL, name=NAME, timeout=300, deadline=deadline, clock=clock, commit=commit)
    assert ("commit",) not in log  # the window ended during the holder, so nothing was committed
    assert not any(e[0] == "run" for e in log)  # and the tool never ran
    assert outcome.closed and outcome.stopped == "the engagement window ended before the tool started"


def test_a_commit_that_cuts_into_the_window_marks_the_cut_on_a_timeout(backend):
    # the timeout is cut again after the commit, since a commit that waited on the chain's lock spends part of
    # the window; when that post-commit cut is what shortens the tool's run, a timeout is still told apart from the
    # window. The window stays wider than the timeout until the commit spends into it, so the mark comes from the
    # post-commit re-cut alone (this spec names no call id, so there is no holder re-cut before it).
    box, log, hang = backend
    hang()
    start = datetime(2026, 11, 5, 12, 0, tzinfo=UTC)
    deadline = start + timedelta(seconds=120)
    now = [start]

    def commit(**kw):
        now[0] = deadline - timedelta(seconds=40)  # the commit spends into the window: 40s left, under the 60s timeout
        return None

    with pytest.raises(container.RunError) as raised:
        box.run(PROF, ARGV, "knight-nmap:test", GUARDED, name=NAME, timeout=60, deadline=deadline, clock=lambda: now[0], commit=commit)
    assert getattr(raised.value, "window_cut", False) is True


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


# --- Docker.labelled_stopped lists the exited and dead leftovers with their call ids ----------------------

def test_labelled_stopped_lists_exited_and_dead_with_their_call_ids(monkeypatch):
    # One docker ps -a with both status filters and the engagement label, each id with its knight.call ("" for none),
    # so the sweep can read which call a leftover is and ask whether that call's lease is free before removing it.
    engine = dockercli.Engine(TEST_HOST, "test-daemon")
    docker = dockercli.DockerCLI(engine).install(monkeypatch)
    a, b = "a" * 32, "b" * 32
    ex = engine.leave(engagement="lab-001", lane="scout", call=a, run="r1")
    de = engine.die(engagement="lab-001", lane="scout", call=b, run="r1")
    bare = engine.leave(engagement="lab-001", lane="scout", run="r1")
    engine.start(engagement="lab-001", lane="scout", call="c" * 32, run="r1")
    engine.create(engagement="lab-001", lane="scout", call="d" * 32, run="r1")
    listed = container.Docker(daemons.lanes()).labelled_stopped("lab-001")
    # Only the exited and dead ones, never the running or created; a missing call id reads as "".
    assert listed.calls == {ex: a, de: b, bare: ""} and listed.more is False
    assert subs(docker, "ps") == [["ps", "-a", "--format", dockercli.CALL_FORMAT, "--filter", "status=exited", "--filter", "status=dead", "--filter", "label=knight.engagement=lab-001"]]


def test_labelled_stopped_with_a_lane_narrows_the_filter(monkeypatch):
    # With a lane it lists only that lane's stopped leftovers, so a lane stop never reaches another lane's containers.
    engine = dockercli.Engine(TEST_HOST, "test-daemon")
    docker = dockercli.DockerCLI(engine).install(monkeypatch)
    mine = engine.leave(engagement="lab-001", lane="scout", call="a" * 32, run="r1")
    engine.leave(engagement="lab-001", lane="web", call="b" * 32, run="r1")
    listed = container.Docker(daemons.lanes()).labelled_stopped("lab-001", "scout")
    assert list(listed) == [mine]
    assert subs(docker, "ps") == [["ps", "-a", "--format", dockercli.CALL_FORMAT, "--filter", "status=exited", "--filter", "status=dead", "--filter", "label=knight.engagement=lab-001", "--filter", "label=knight.lane=scout"]]


def test_labelled_stopped_reports_a_cut_listing_as_more(monkeypatch):
    # A reply past the cap comes back in part with `more` set, so the sweep acts on what it read and the row is not clean.
    engine = dockercli.Engine(TEST_HOST, "test-daemon")
    dockercli.DockerCLI(engine).install(monkeypatch)
    ids = [engine.leave(engagement="lab-001", lane="scout", call=f"{i:032x}", run="r1") for i in range(10)]
    monkeypatch.setattr(daemons, "MAX_PS", 3 * 50 + 5)
    listed = container.Docker(daemons.lanes()).labelled_stopped("lab-001")
    assert listed.more is True and 0 < len(listed) < len(ids)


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
            # The guard asks for both families first and, refused, for IPv4 alone under the fallback label.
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


def test_kill_call_with_an_engagement_narrows_the_removal_to_that_engagements_label(monkeypatch):
    # The same call id on two engagements' containers is removed only for the engagement given, so a halt of
    # one never widens into the other's container of that id. The listing carries the engagement label (and the lane's).
    engine = dockercli.Engine(TEST_HOST, "test-daemon")
    docker = dockercli.DockerCLI(engine).install(monkeypatch)
    mine = engine.start(engagement="lab-001", lane="scout", call=CALL_A)
    theirs = engine.start(engagement="lab-002", lane="scout", call=CALL_A)
    assert container.Docker(daemons.lanes()).kill_call(CALL_A, "lab-001", "scout") == [mine]
    assert engine.removed == [mine] and theirs in engine.running
    listing = ["ps", "-a", "--format", dockercli.CALL_FORMAT, "--filter", f"label=knight.call={CALL_A}", "--filter", "label=knight.engagement=lab-001", "--filter", "label=knight.lane=scout"]
    assert [dockerargv.args(c) for c in docker.argvs] == [listing, ["rm", "-f", "--", mine], listing]
    assert not any(theirs in dockerargv.args(c) for c in docker.argvs)


def test_kill_call_whose_relisting_fails_reports_confirmed_gone_as_done_and_the_rest_unconfirmed(monkeypatch):
    # A rm that exits 0 is not believed until a listing leaves the id out. When a later
    # listing fails, kill_call reports only the ids a prior listing confirmed absent as `done`, and the ids it issued a
    # rm on but could not confirm gone as `left`, so no removal is ever lost and none is over-claimed as removed.
    engine, docker, a, b, loose = call_engine(monkeypatch)
    engine.rm_stuck[a[1]] = None  # a[1]'s docker rm -f exits 0 but the container stays, so it is never confirmed gone
    real_labelled = daemons.labelled
    seen = {"n": 0}

    def flaky(daemon, *filters):
        seen["n"] += 1
        if seen["n"] == 3:  # round one lists, round two confirms a[0] gone, round three's listing fails
            raise daemons.DaemonError(f"the Docker daemon test at {TEST_HOST} did not answer: docker ps did not finish")
        return real_labelled(daemon, *filters)

    monkeypatch.setattr(daemons, "labelled", flaky)
    with pytest.raises(daemons.UnconfirmedError) as raised:
        container.Docker(daemons.lanes()).kill_call(CALL_A)
    # a[0] was removed and confirmed absent by round two's listing; a[1]'s rm exited 0 but it is still there, never confirmed.
    assert raised.value.done == [a[0]] and raised.value.left == [a[1]]
    assert "could not list the containers of call" in str(raised.value) and engine.removed == [a[0]]


def test_kill_call_whose_second_listing_fails_names_every_id_it_issued_a_removal_for(monkeypatch):
    # The plain daemon error is for a listing that fails before any docker rm -f was issued, and
    # that was pinned only at the first listing. The likeliest later failure is the second listing, right after the first
    # removal, when nothing is confirmed gone yet: a removal ran, so it is an UnconfirmedError that claims nothing gone
    # and leaves every id it issued a removal for, in the words that say the listing came after docker rm -f.
    engine, docker, a, b, loose = call_engine(monkeypatch)
    real_labelled = daemons.labelled
    seen = {"n": 0}

    def second_fails(daemon, *filters):
        seen["n"] += 1
        if seen["n"] == 2:
            raise daemons.DaemonError(f"the Docker daemon test at {TEST_HOST} did not answer: docker ps did not finish")
        return real_labelled(daemon, *filters)

    monkeypatch.setattr(daemons, "labelled", second_fails)
    with pytest.raises(daemons.UnconfirmedError) as raised:
        container.Docker(daemons.lanes()).kill_call(CALL_A)
    assert raised.value.done == [] and raised.value.left == a and engine.removed == a
    assert f"could not list the containers of call {CALL_A} again after docker rm -f" in str(raised.value)


def test_kill_call_whose_first_listing_fails_raises_the_listings_own_error_and_claims_no_removal(monkeypatch):
    # When the very first docker ps fails, no docker rm -f was issued, so nothing is claimed: the
    # listing's own daemon error comes through as it did before, never an UnconfirmedError saying the containers
    # could not be listed "again after docker rm -f". The halt's stopped step reports the call's listed ids unconfirmed
    # for any daemon error (audit._stopped), and reconcile reads it as the plain daemon error it always was.
    engine, docker, a, b, loose = call_engine(monkeypatch)
    why = f"the Docker daemon test at {TEST_HOST} did not answer: docker ps did not finish"
    monkeypatch.setattr(daemons, "labelled", lambda *args, **kw: (_ for _ in ()).throw(daemons.DaemonError(why)))
    with pytest.raises(daemons.DaemonError) as raised:
        container.Docker(daemons.lanes()).kill_call(CALL_A)
    assert type(raised.value) is daemons.DaemonError and str(raised.value) == why and engine.removed == []


def test_the_backends_kill_call_takes_the_deadline_the_stopped_step_passes(monkeypatch):
    # audit._stopped passes the deadline as kill_call's fourth argument, and the Backend protocol
    # did not name it. The protocol, the Docker backend and the fake all take the same parameters, in the same order.
    import inspect

    wanted = ["self", "call_id", "engagement", "lane", "deadline"]
    for kind in (container.Backend, container.Docker, fakebackend.FakeBackend):
        assert list(inspect.signature(kind.kill_call).parameters) == wanted, kind.__name__
    assert all(inspect.signature(container.Backend.kill_call).parameters[name].default is None for name in wanted[2:])


def test_kill_call_past_its_deadline_removes_nothing_before_any_docker_command(monkeypatch):
    # kill_call checks the deadline before every docker ps and docker rm, so a deadline already
    # passed removes nothing and issues no docker command; the stopped step's deadline thus bounds kill_call itself.
    engine, docker, a, b, loose = call_engine(monkeypatch)
    with pytest.raises(daemons.UnconfirmedError) as raised:
        container.Docker(daemons.lanes()).kill_call(CALL_A, deadline=time.monotonic() - 1)
    assert engine.removed == [] and docker.argvs == [] and "before the sweep's deadline" in str(raised.value)


class SteppedClock:
    """`time` as container.py sees it, with a monotonic clock a test steps by hand; every other name is the real module's."""

    def __init__(self) -> None:
        self.now = 0.0

    def __getattr__(self, name):
        return getattr(time, name)

    def monotonic(self) -> float:
        return self.now


def stepped(monkeypatch, *, on):
    """Step container.py's clock by one each time a docker command named in `on` ("ps", "rm" or both) starts; return the clock."""
    clock = SteppedClock()
    monkeypatch.setattr(container, "time", clock)
    real_labelled, real_failure = daemons.labelled, daemons.failure

    def labelled(daemon, *filters):
        clock.now += "ps" in on
        return real_labelled(daemon, *filters)

    def failure(daemon, *args):
        clock.now += "rm" in on
        return real_failure(daemon, *args)

    monkeypatch.setattr(daemons, "labelled", labelled)
    monkeypatch.setattr(daemons, "failure", failure)
    return clock


def test_kill_call_whose_deadline_passes_between_a_listing_and_a_removal_issues_no_removal(monkeypatch):
    # The deadline was tested only already past. Here it passes while the first listing runs, so
    # the listing is the last docker command: no docker rm -f starts, nothing is confirmed gone, and every listed id is
    # left for the record.
    engine, docker, a, b, loose = call_engine(monkeypatch)
    stepped(monkeypatch, on=("ps",))
    with pytest.raises(daemons.UnconfirmedError) as raised:
        container.Docker(daemons.lanes()).kill_call(CALL_A, deadline=1.0)  # the first listing steps the clock to 1
    assert [dockerargv.sub(c) for c in docker.argvs] == ["ps"] and engine.removed == []
    assert raised.value.done == [] and raised.value.left == a and "before the sweep's deadline" in str(raised.value)
    # A deadline that passes while the first round's removal runs cuts the second listing instead.
    engine, docker, a, b, loose = call_engine(monkeypatch)
    stepped(monkeypatch, on=("ps", "rm"))
    with pytest.raises(daemons.UnconfirmedError) as raised:
        container.Docker(daemons.lanes()).kill_call(CALL_A, deadline=2.0)  # the listing steps the clock to 1, the rm to 2
    assert [dockerargv.sub(c) for c in docker.argvs] == ["ps", "rm"] and engine.removed == a
    # The rm ran, but no listing confirmed it, so nothing is claimed gone.
    assert raised.value.done == [] and raised.value.left == a


def test_the_fake_backends_kill_call_honours_the_deadline_as_the_docker_one_does(monkeypatch):
    # FakeBackend.kill_call took the deadline and ignored it. Past the deadline both backends
    # remove nothing and raise UnconfirmedError with nothing confirmed gone; before it both remove the call's containers.
    engine, docker, a, b, loose = call_engine(monkeypatch)
    box = fakebackend.FakeBackend()
    placed = box.place("lab-001", "scout", state="exited", call_id=CALL_A)
    for backend in (container.Docker(daemons.lanes()), box):
        with pytest.raises(daemons.UnconfirmedError) as raised:
            backend.kill_call(CALL_A, "lab-001", None, time.monotonic() - 1)
        assert raised.value.done == [] and "before the sweep's deadline" in str(raised.value), type(backend).__name__
    assert engine.removed == [] and placed.state == "exited" and [e for e in box.events if e[0] == "kill_call"] == []
    assert container.Docker(daemons.lanes()).kill_call(CALL_A, "lab-001", None, time.monotonic() + 60) == a
    assert box.kill_call(CALL_A, "lab-001", None, time.monotonic() + 60) == [placed.id] and placed.state == "removed"


def test_kill_call_checks_its_deadline_before_the_last_listing(monkeypatch):
    # After the last round's docker rm -f the closing listing ran with no deadline check, so two
    # docker commands could start past the stopped step's deadline (20 seconds in all, the whole margin). The deadline
    # is checked before that listing too: with the deadline reached by the fourth rm, no fifth listing starts, the id an
    # earlier listing confirmed gone is done, and the one never confirmed is left.
    engine, docker, a, b, loose = call_engine(monkeypatch)
    engine.rm_stuck[a[0]] = None  # its docker rm -f exits 0 and it stays, so every round lists it again
    stepped(monkeypatch, on=("rm",))
    with pytest.raises(daemons.UnconfirmedError) as raised:
        container.Docker(daemons.lanes()).kill_call(CALL_A, deadline=float(daemons.ROUNDS))
    subs = [dockerargv.sub(c) for c in docker.argvs]
    assert subs == ["ps", "rm"] * daemons.ROUNDS  # no listing after the last rm
    assert "before the sweep's deadline" in str(raised.value)
    assert raised.value.done == [a[1]] and raised.value.left == [a[0]]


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


class Peak(NamedTuple):
    """What one tool of container.NO_SWAP needed, in MiB, on the heaviest target at hand with swap still allowed, as the kernel's
    files of the container's own cgroup gave it: `peak` memory.peak, with the files the kernel keeps at hand in it; `swap`
    memory.swap.peak; `need` the most of anon + shmem + kernel + swap seen in one look, ten looks a second; `looks` how many.
    `caps` is for a tool that is given a heap: the heap, its in-memory /tmp and a cap on everything else it holds, added up."""

    version: str
    day: str
    peak: int
    swap: int
    need: int
    looks: int
    caps: int | None = None


# None: not measured, and then no swap may be taken from it, since a tool that lives on swap would be killed at its limit.
PEAKS: dict[str, Peak | None] = {
    # The two signed scans of the lab's assistant (tests/live/test_m5_harmful_exit.py), the larger one.
    "garak.harmful-content": Peak("0.18.0", "2026-12-29", peak=136, swap=0, need=82, looks=55),
    # The top 1000 ports of the lab's Juice Shop. Its recorded scan shows one open, 3000; this run kept no count. Version detection works for
    # each open port, so a target with many open needs more, and how much is not measured yet.
    "nmap.service_scan": Peak("7.993", "2026-12-25", peak=101, swap=0, need=89, looks=306),
}


def peak_fault(row: Peak | None, *, version: str, memory: int, tmp: int, heap: int | None) -> str | None:
    """Why a tool may not lose its swap, or None. One rule says which number counts: peak + swap when that leaves a fifth of the
    memory free, since nothing is above it, and `need` when it does not, since the first holds files the kernel can drop. The
    fifth is for a target larger than the ones at hand."""
    if row is None:
        return "not measured yet"
    if row.version != version:
        return "measured on another version"
    if (row.peak + row.swap) * 5 > memory * 4:
        if row.looks < 1:
            return "need without a look"
        if row.need * 5 > memory * 4:
            return "needs more than four fifths of its memory"
    if heap is not None:
        # How much such a tool holds hangs on how much the target answers, so the lab's number alone is no answer.
        if row.caps is None:
            return "a heap and no sum of its caps"
        if row.caps <= heap + tmp:
            return "its caps leave one out"
        if row.caps > memory:
            return "its caps can pass its memory"
    return None


GOOD = Peak("1.0", "2026-12-25", peak=300, swap=0, need=200, looks=50)


@pytest.mark.parametrize(("row", "heap", "why"), [
    (GOOD, None, None),
    (None, None, "not measured yet"),
    (GOOD._replace(version="0.9"), None, "measured on another version"),
    # 409 MiB is the most that leaves a fifth of 512 free.
    (GOOD._replace(peak=400, swap=9), None, None),
    (GOOD._replace(peak=400, swap=10, need=409), None, None),
    (GOOD._replace(peak=400, swap=10, need=410), None, "needs more than four fifths of its memory"),
    (GOOD._replace(peak=400, swap=10, looks=0), None, "need without a look"),
    (GOOD, 256, "a heap and no sum of its caps"),
    (GOOD._replace(caps=256 + 64), 256, "its caps leave one out"),
    (GOOD._replace(caps=512), 256, None),
    (GOOD._replace(caps=513), 256, "its caps can pass its memory"),
])
def test_one_rule_says_whether_a_measured_tool_may_lose_its_swap(row, heap, why):
    assert peak_fault(row, version="1.0", memory=512, tmp=64, heap=heap) == why


def heap_of(folder: Path) -> int | None:
    """The largest Java heap a build folder's own files name, in MiB, or None: Java's own flag, or the word Ghidra's start
    script reads."""
    assert folder.is_dir(), f"{folder} is not there, so its heap cannot be read"
    found = [int(size) * {"m": 1, "g": 1024}[unit.lower()] for path in folder.rglob("*") if path.is_file()
             for size, unit in re.findall(r"(?:-Xmx|\bMAXMEM=[\"']?)([0-9]+)([gGmM])\b", path.read_text(encoding="utf-8", errors="replace"))]
    return max(found, default=None)


@pytest.mark.parametrize(("text", "heap"), [("HEAP = '-Xmx768m'", 768), ("ENV MAXMEM=2G", 2048), ("ENV MAXMEM='2G'", 2048), ("ENV MEMORY=2G", None)])
def test_a_tools_heap_is_read_from_its_build_folder(tmp_path, text, heap):
    (tmp_path / "Dockerfile").write_text(text, encoding="utf-8")
    assert heap_of(tmp_path) == heap


def test_every_tool_that_loses_its_swap_needs_well_under_its_memory():
    import yaml

    root = Path(__file__).resolve().parents[1]
    assert [heap_of(layout.folder(name, root)) for name in ("zap", "zap-active", "nmap")] == [1024, 1024, None]
    assert container.NO_SWAP == PEAKS.keys()
    faults = {}
    for path in (root / "profiles").rglob("*.yaml"):
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        if data["id"] in PEAKS:
            size = str(data.get("memory", "512m"))
            faults[data["id"]] = peak_fault(PEAKS[data["id"]], version=str(data["version"]), memory=int(size[:-1]) * {"m": 1, "g": 1024}[size[-1]],
                                            tmp=profile.Profile(data).tmp_mb, heap=heap_of(layout.folder(data["build"], root)))
    assert faults == dict.fromkeys(PEAKS)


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
        # The RunError also says the broker started, so osint charges the key's budget
        # for a request that really went out; pinned here beside broker, under both the fake and the real backend.
        assert info.value.broker_started is True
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
    # The tool's command line is an unwrapped call's with --init=false (so the tool is process 1) and -i before its
    # entrypoint, every other word where it was (the init flag). nmap's own calls name no swap and no core
    # file already.
    plain = dockerargv.args(
        container.container_argv(UNWRAPPED, ARGV, f"container:{GUARD_NAME}", NAME, "r1", "lab-001", "scout", "knight-nmap:test", daemon=daemons.lanes())
    )
    at = plain.index("--entrypoint")
    assert dockerargv.args(cli.argv("tool_run")) == [*plain[:at], "--init=false", "-i", *plain[at:]]
    # Nowhere else: no word, label or environment of any docker command the call ran (the guard's, any inspect, the
    # tool's), nothing the outcome holds, and nothing Docker.run could hand the run loop for its chain entries.
    for event in cli.events():
        assert CANARY.decode() not in json.dumps(event)
    assert CANARY not in outcome.proc.stdout and CANARY not in outcome.proc.stderr
    assert CANARY.decode() not in repr(outcome) + repr(key) + str(key)
    assert key.key == bytearray(len(CANARY))


AUDIENCE = profile.load("mcp", "mcp-fuzz", catalog_profile="audience")


def stdin_words(prof: profile.Profile, **kw) -> list[str]:
    """container_argv for one call of `prof` on the guarded network, past the daemon's name."""
    return dockerargv.args(container.container_argv(
        prof, ARGV, f"container:{GUARD_NAME}", NAME, "r1", "lab-001", "scout", "knight-nmap:test", daemon=daemons.lanes(), **kw,
    ))


@pytest.mark.parametrize("prof", [STDIN_TOOL, AUDIENCE, profile.Profile({**STDIN_TOOL.data, "memory": "256m"})], ids=["default-memory", "audience", "256m"])
def test_a_stdin_token_container_runs_with_no_swap_and_no_core_dump(prof):
    # Failed before: a container handed a key on its standard input ran with --memory alone,
    # so host swap or a core dump could write the key to the host's disk. It now runs as the broker does
    # (tests/test_dockerargv.py test_the_broker_runs_with_the_tools_hardening_and_no_core_or_swap): no swap beyond its
    # memory, named beside it, and no core file, as every tool does.
    plain = stdin_words(prof)
    words = stdin_words(prof, stdin=True)
    memory = plain[plain.index("--memory") + 1]
    assert memory == str(prof.data.get("memory", "512m"))
    # A tool whose peak is measured (container.NO_SWAP) names no swap in every call.
    assert ("--memory-swap" in plain) is (prof.data["id"] in container.NO_SWAP)
    if "--memory-swap" not in plain:
        beside = plain.index("--memory") + 2
        plain[beside:beside] = ["--memory-swap", memory]
    at = plain.index("--entrypoint")
    assert words == [*plain[:at], "--init=false", "-i", *plain[at:]]
    assert words.count("--memory-swap") == words.count("--ulimit") == 1


@pytest.mark.parametrize("prof", [STDIN_TOOL, AUDIENCE, profile.Profile({**STDIN_TOOL.data, "memory": "256m"})], ids=["default-memory", "audience", "256m"])
def test_a_stdin_token_container_is_process_1_with_init_off(prof):
    # The wrapped branch forces --init=false so the wrapper stays process 1 (the test above the
    # key-route tests pins it); the stdin token path does the same, so the tool it runs is process 1 even on a daemon
    # whose daemon.json turns init on. Knight's token rule reads the exit the container reports, so the tool must be
    # process 1 for its exit to reach that rule with no init in between. It failed before the fix: the stdin words
    # named no init flag, so such a daemon put docker-init at process 1 with the tool as its child. The no-token,
    # no-wrapper argv gains none of the held block (the init flag included), so this change leaves it as it was.
    words = stdin_words(prof, stdin=True)
    assert words.count("--init=false") == 1 and words.index("--init=false") < words.index("knight-nmap:test")
    assert not any(word == "--init" or word.startswith("--init=") for word in words if word != "--init=false")
    plain = stdin_words(prof)
    assert not any(word == "--init" or word.startswith("--init=") for word in plain)
    assert "--init=false" not in plain


@pytest.mark.parametrize("wrapped", [False, True], ids=["unwrapped", "wrapped"])
def test_a_call_with_no_key_on_stdin_names_a_swap_limit_when_its_tools_peak_is_measured(wrapped):
    # Pinned beside the test above: a call whose tool takes no key on its standard input names --memory-swap, equal to its
    # memory, only when its tool is one of container.NO_SWAP, whether it runs its tool or the wrapper.
    assert "--memory-swap" not in stdin_words(AUDIENCE, wrapped=wrapped)
    prof = WRAPPED if wrapped else UNWRAPPED
    words = stdin_words(prof, wrapped=wrapped)
    assert words[words.index("--memory") + 1 :][:3] == ["512m", "--memory-swap", "512m"]
    assert words.count("--memory") == 1
    assert ("-i" in words) is wrapped


def test_every_tool_container_leaves_no_core_file():
    """Only a tool fed on its standard input ran with core=0, so a crash of any other, under the
    wrapper or not, could write a target's bytes to the host's disk. Every profile is held to it, each way it can start. The capture profile starts one way
    alone, on its sensor's network, with the limit of 1 byte of its own."""
    root = Path(__file__).resolve().parents[1] / "profiles"
    paths = sorted(root.glob("*/*.yaml"))
    assert len(paths) >= 20
    for path in paths:
        tool, _, named = path.stem.partition(".")
        prof = profile.load(path.parent.name, tool, catalog_profile=named or None)
        records = profile.records_traffic(prof.data)
        for how in ({},) if records else ({}, {"wrapped": True}, {"stdin": True}):
            words = dockerargv.args(container.container_argv(prof, [prof.binary], container.HOST_NETWORK if records else container.NONE, NAME, "r1", "lab-001", path.parent.name,
                                                             "knight-tool:test", daemon=OTHER if records else daemons.lanes(), **how,
                                                             seccomp=None if prof.seccomp is None else Path("/opt/seccomp.json")))
            # Before the image, so Docker reads it and not the tool.
            assert words.count("--ulimit") == 1 and words[words.index("--ulimit") + 1] == ("core=1" if records else "core=0"), (path.name, how)
            assert words.index("--ulimit") < words.index("knight-tool:test"), (path.name, how)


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


# --- Docker.run hands container_argv the hash the call bound ----------------------
# The tests above build container_argv by hand; this one goes through Docker.run with the fake docker command line, so a
# run that dropped the isolation's seccomp_sha256 on the way would refuse every exploit class call or run it unbound.


@pytest.mark.parametrize("backend", ["docker"], indirect=True)
def test_docker_run_hands_on_the_seccomp_hash_its_isolation_bound(backend, monkeypatch):
    box, log, _ = backend
    named = profile.Profile({**PROF.data, "seccomp": "zap-active"})
    bound = hashlib.sha256((Path(__file__).resolve().parents[1] / "sandbox/seccomp" / "zap-active.json").read_bytes()).hexdigest()
    seen: list[list[str]] = []
    inner = container._capture
    monkeypatch.setattr(container, "_capture", lambda cmd, name, timeout, **k: seen.append(list(cmd)) or inner(cmd, name, timeout, **k))
    outcome = box.run(named, ARGV, "knight-nmap:test", replace(GUARDED, seccomp_sha256=bound), name=NAME)
    assert outcome.guarded and outcome.proc is not None
    (cmd,) = seen
    words = dockerargv.args(cmd)
    copy = Path(os.environ["KNIGHT_HOME"]) / "seccomp" / f"{bound}.json"
    at = words.index(f"seccomp={copy}")
    assert words[at - 1] == "--security-opt" and copy.is_file()
    assert log == [("start", f"{NAME}-guard"), ("start", NAME), ("remove", f"{NAME}-guard")]
    # An isolation that bound no seccomp file is refused before the guard and the commit,
    # so no guard starts, nothing is committed and the tool's container never starts.
    log.clear()
    seen.clear()
    committed: list[bool] = []
    with pytest.raises(container.SeccompError, match=r"bound no seccomp file"):
        box.run(named, ARGV, "knight-nmap:test", replace(GUARDED, seccomp_sha256=None), name=NAME, commit=lambda: committed.append(True) or None)
    assert seen == [] and log == [] and committed == []


# --- boundary mutants in container.py that no test killed ----------------------------------------
# Each raise turns a failure on the way to Docker into a RunError naming it; with the raise deleted, a bad name, an
# unreadable file or a copy that cannot be written reached Docker as some other error or as a copy never written. The
# test below failed on each of the three mutants.


def test_each_seccomp_failure_before_docker_is_a_run_error_that_names_it(monkeypatch, tmp_path):
    root = tmp_path / "repo"
    (root / "sandbox/seccomp").mkdir(parents=True)
    source = root / "sandbox/seccomp" / "zap-active.json"
    data = (Path(__file__).resolve().parents[1] / "sandbox/seccomp" / "zap-active.json").read_bytes()
    source.write_bytes(data)
    bound = hashlib.sha256(data).hexdigest()
    monkeypatch.setattr(profile, "repo_root", lambda: root)

    def build(prof):
        # The checked copy first, as Docker.run makes it before the commit, then the argv that names it.
        return container.container_argv(prof, ARGV, f"container:{NAME}-guard", NAME, "r1", "lab-001", "scout", "knight-nmap:test",
                                        daemon=daemons.lanes(), seccomp=container._seccomp_copy(prof, bound))

    # A name that is not a plain file name of sandbox/seccomp/ (a profile built without validate) is refused as validate words it.
    with pytest.raises(container.RunError, match=r"^seccomp '\.\./zap-active' must name a file of sandbox/seccomp/ by its plain name, such as zap-active$"):
        build(profile.Profile({**PROF.data, "seccomp": "../zap-active"}))
    named = profile.Profile({**PROF.data, "seccomp": "zap-active"})
    # A file that is there and cannot be read.
    real = Path.read_bytes

    def unreadable(self):
        if self == source:
            raise PermissionError("denied for the test")
        return real(self)

    with monkeypatch.context() as m:
        m.setattr(Path, "read_bytes", unreadable)
        why = f"profile {PROF.data['id']!r} names seccomp 'zap-active', and sandbox/seccomp/zap-active.json cannot be read: denied for the test"
        with pytest.raises(container.RunError, match=rf"^{re.escape(why)}$"):
            build(named)
    # A private copy that cannot be written.
    with monkeypatch.context() as m:
        m.setattr(container.paths, "replace_private", lambda path, data: (_ for _ in ()).throw(OSError("no space for the test")))
        with pytest.raises(container.RunError, match=r"^cannot keep a private copy of sandbox/seccomp/zap-active\.json for Docker to read: no space for the test$"):
            build(named)
    # With nothing failing, the same call builds.
    assert any(w.startswith("seccomp=") for w in dockerargv.args(build(named)))


# --- The home seccomp folder Docker reads the copy from must be the operator's and private -------
# paths.private_dir makes each missing level owner-only and leaves a folder that is there as it found it, so a seccomp
# folder of the Knight home that was open to others, or owned by another user, took the copy Docker reads and the call
# ran. Both tests below failed before the fix: _seccomp_copy raised nothing and wrote the copy into the folder.


def _seccomp_build():
    """A container_argv builder for the zap-active seccomp file the repository holds, with the hash it has bound, its
    checked copy made first as Docker.run makes it before the commit."""
    named = profile.Profile({**PROF.data, "seccomp": "zap-active"})
    bound = hashlib.sha256((Path(__file__).resolve().parents[1] / "sandbox/seccomp" / "zap-active.json").read_bytes()).hexdigest()

    def build():
        return container.container_argv(named, ARGV, f"container:{NAME}-guard", NAME, "r1", "lab-001", "scout", "knight-nmap:test",
                                        daemon=daemons.lanes(), seccomp=container._seccomp_copy(named, bound))

    return build


def _home_seccomp_folder() -> Path:
    folder = Path(os.environ["KNIGHT_HOME"]) / "seccomp"
    folder.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    folder.mkdir(mode=0o700)
    return folder


def test_a_home_seccomp_folder_open_to_others_is_refused_and_takes_no_copy():
    build = _seccomp_build()
    folder = _home_seccomp_folder()
    folder.chmod(0o755)
    why = (f"the seccomp folder {folder} in the Knight home must be a folder of user {os.geteuid()} that no one else can open; "
           f"it has mode drwxr-xr-x and owner uid {os.geteuid()}, so nothing was run")
    with pytest.raises(container.RunError, match=rf"^{re.escape(why)}$"):
        build()
    assert list(folder.iterdir()) == []
    # The same folder made owner-only takes the copy, and the call builds.
    folder.chmod(0o700)
    assert any(w.startswith("seccomp=") for w in dockerargv.args(build())) and len(list(folder.iterdir())) == 1


def test_a_home_seccomp_folder_owned_by_another_user_is_refused_and_takes_no_copy(monkeypatch):
    build = _seccomp_build()
    folder = _home_seccomp_folder()
    other = os.geteuid() + 1
    real = os.lstat

    def owned_by_other(path, *args, **kwargs):
        found = real(path, *args, **kwargs)
        if Path(path) == folder:
            fields = tuple(found)
            return os.stat_result((*fields[:4], other, *fields[5:]))
        return found

    monkeypatch.setattr(os, "lstat", owned_by_other)
    why = (f"the seccomp folder {folder} in the Knight home must be a folder of user {os.geteuid()} that no one else can open; "
           f"it has mode drwx------ and owner uid {other}, so nothing was run")
    with pytest.raises(container.RunError, match=rf"^{re.escape(why)}$"):
        build()
    assert list(folder.iterdir()) == []


@pytest.mark.parametrize("link_mode", ["as_made", "owner_only"])
def test_a_home_seccomp_folder_that_is_a_link_to_a_private_folder_is_refused_and_takes_no_copy(tmp_path, monkeypatch, link_mode):
    # The check reads the folder without following a link, so a link to an owner-only
    # folder of the same user, which the link's target alone would pass, is refused as a link. No test put a link there.
    # A link Linux makes has mode 0777, which the mode test refuses too, so the owner_only case gives the link mode
    # 0700, as chmod -h can on macOS, and only the S_ISDIR test refuses it. In a scratch worktree, os.stat in place of
    # os.lstat failed both cases, and the S_ISDIR test removed failed the owner_only case.
    build = _seccomp_build()
    folder = Path(os.environ["KNIGHT_HOME"]) / "seccomp"
    folder.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    target = tmp_path / "elsewhere"
    target.mkdir(mode=0o700)
    folder.symlink_to(target, target_is_directory=True)
    assert stat.S_IMODE(target.stat().st_mode) == 0o700 and target.stat().st_uid == os.geteuid()
    if link_mode == "owner_only":
        real = os.lstat

        def owner_only_link(path, *args, **kwargs):
            found = real(path, *args, **kwargs)
            if Path(path) == folder:
                fields = tuple(found)
                return os.stat_result((stat.S_IFLNK | 0o700, *fields[1:]))
            return found

        monkeypatch.setattr(os, "lstat", owner_only_link)
    mode = stat.filemode(os.lstat(folder).st_mode)
    # A link as made has the mode this system gives a new link: lrwxrwxrwx on Linux, and on macOS the mode the umask
    # leaves, lrwxr-xr-x under 022. Either the mode test or the S_ISDIR
    # test refuses it.
    probe = tmp_path / "probe-link"
    probe.symlink_to(target, target_is_directory=True)
    as_made = stat.filemode(os.lstat(probe).st_mode)
    probe.unlink()
    assert mode == ("lrwx------" if link_mode == "owner_only" else as_made) and as_made.startswith("l")
    why = (f"the seccomp folder {folder} in the Knight home must be a folder of user {os.geteuid()} that no one else can open; "
           f"it has mode {mode} and owner uid {os.geteuid()}, so nothing was run")
    argv = None
    with pytest.raises(container.RunError, match=rf"^{re.escape(why)}$"):
        argv = build()
    assert argv is None and list(target.iterdir()) == []


# _seccomp_copy checks the home seccomp folder by path, then
# makes its copy there through mkstemp, and Docker reads the copy by path, so a user who can rename entries in the
# Knight home could swap the folder between those steps. The probe below stands in for that user with this one: the
# copy step is patched to try the swap first, a rename of the checked folder aside and of a folder of the swapper's
# into its place. With rename rights in the home the swap lands, and the file Docker is told to read sits in the
# swapper's folder. Without them, here a home that grants no write (the case of a 0700 home for every other user), the
# rename fails and the copy lands in the checked folder. The seccomp folder's only parent under the home is the home,
# so the swap needs a home another user can write, which docs/engineering/known-gaps.md names; no code changed.


@pytest.mark.skipif(os.geteuid() == 0, reason="root renames entries whatever the home's mode, so the closed home case cannot be shown")
@pytest.mark.parametrize("home_mode", ["renamable", "closed"])
def test_low6_probe_a_seccomp_folder_swap_after_its_check_lands_only_for_a_user_who_can_rename_in_the_knight_home(tmp_path, monkeypatch, home_mode):
    build = _seccomp_build()
    folder = _home_seccomp_folder()
    home = folder.parent
    checked = os.lstat(folder).st_ino
    planted = tmp_path / "swapper"
    planted.mkdir(mode=0o700)
    swapped = planted.stat().st_ino
    real = container.paths.replace_private
    tried: list[str] = []

    def swap_then_copy(path, data):
        # Between the folder check and the copy: the swapper moves the checked folder aside and its own into its place.
        try:
            os.rename(folder, home / "seccomp.aside")
            os.rename(planted, folder)
            tried.append("landed")
        except PermissionError:
            tried.append("refused")
        return real(path, data)

    monkeypatch.setattr(container.paths, "replace_private", swap_then_copy)
    if home_mode == "closed":
        home.chmod(0o500)
    try:
        (said,) = [w.removeprefix("seccomp=") for w in dockerargv.args(build()) if w.startswith("seccomp=")]
    finally:
        home.chmod(0o700)
    copy = Path(said)
    assert copy.parent == folder
    if home_mode == "renamable":
        # The swap landed: Docker's path names a file in the swapper's folder, and the checked folder took nothing.
        assert tried == ["landed"]
        assert os.stat(copy.parent).st_ino == swapped and list((home / "seccomp.aside").iterdir()) == []
    else:
        # The swap needs a write in the home, which it has not got: the copy is in the folder the check read.
        assert tried == ["refused"]
        assert os.stat(copy.parent).st_ino == checked and list(planted.iterdir()) == []
    assert copy.is_file() and stat.S_IMODE(copy.stat().st_mode) == 0o600


# docs/engineering/known-gaps.md says a user who can rename entries in a folder above the Knight home can
# make the same swap, and the probe above renamed only inside the home. This one stands in for that user the same way,
# one level up: in the gap after the folder check it renames the Knight home itself aside, inside its parent, and a home
# of the swapper's, holding a seccomp folder of its own, into its place. With rename rights in the parent the swap
# lands; with a parent that grants no write the rename fails and the copy lands in the checked folder.


@pytest.mark.skipif(os.geteuid() == 0, reason="root renames entries whatever the parent's mode, so the closed parent case cannot be shown")
@pytest.mark.parametrize("parent_mode", ["renamable", "closed"])
def test_low6_probe_a_knight_home_swap_after_the_seccomp_check_lands_only_for_a_user_who_can_rename_in_the_folder_above_it(tmp_path, monkeypatch, parent_mode):
    above = tmp_path / "above"
    above.mkdir(mode=0o700)
    home = above / "home"
    monkeypatch.setenv("KNIGHT_HOME", str(home))
    build = _seccomp_build()
    folder = _home_seccomp_folder()
    checked = os.lstat(folder).st_ino
    planted = tmp_path / "swapper-home"
    planted.mkdir(mode=0o700)
    (planted / "seccomp").mkdir(mode=0o700)
    swapped = (planted / "seccomp").stat().st_ino
    real = container.paths.replace_private
    tried: list[str] = []

    def swap_then_copy(path, data):
        # Between the folder check and the copy: the swapper moves the Knight home aside and its own into its place.
        try:
            os.rename(home, above / "home.aside")
            os.rename(planted, home)
            tried.append("landed")
        except PermissionError:
            tried.append("refused")
        return real(path, data)

    monkeypatch.setattr(container.paths, "replace_private", swap_then_copy)
    if parent_mode == "closed":
        above.chmod(0o500)
    try:
        (said,) = [w.removeprefix("seccomp=") for w in dockerargv.args(build()) if w.startswith("seccomp=")]
    finally:
        above.chmod(0o700)
    copy = Path(said)
    assert copy.parent == folder
    if parent_mode == "renamable":
        # The swap landed: Docker's path names a file in the swapper's seccomp folder, and the checked one took nothing.
        assert tried == ["landed"]
        assert os.stat(copy.parent).st_ino == swapped and list((above / "home.aside" / "seccomp").iterdir()) == []
    else:
        # The swap needs a write in the folder above the home, which it has not got: the copy is in the checked folder.
        assert tried == ["refused"]
        assert os.stat(copy.parent).st_ino == checked and list((planted / "seccomp").iterdir()) == []
    assert copy.is_file() and stat.S_IMODE(copy.stat().st_mode) == 0o600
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


# A second guard address for an out-of-band application security testing (OAST) call: Docker.run forwards the isolation's callback, callback_port and
# oast to guard.start, which opens Knight's listener beside the one approved target. A non-OAST isolation forwards none,
# so its guard command is byte for byte as before. The fake backend never calls guard.start, so this is the Docker path.
OAST_GUARDED = replace(GUARDED, callback="172.18.0.9", callback_port=8888, oast=True)


def test_docker_run_forwards_the_oast_callback_to_the_guard(backend, monkeypatch):
    box, log, _ = backend
    if not isinstance(box, container.Docker):
        pytest.skip("the fake backend stands in for the guard and never calls guard.start")
    seen: list[dict[str, object]] = []

    def spy(*a, callback=None, callback_port=None, oast=False, **k):
        seen.append({"callback": callback, "callback_port": callback_port, "oast": oast})
        log.append(("start", a[2]))
        return a[2]

    monkeypatch.setattr(guard, "start", spy)
    box.run(PROF, ARGV, "knight-nmap:test", OAST_GUARDED, name=NAME, stopped=lambda up: None, ran=lambda: None)
    assert seen[-1] == {"callback": "172.18.0.9", "callback_port": 8888, "oast": True}
    box.run(PROF, ARGV, "knight-nmap:test", GUARDED, name=NAME, stopped=lambda up: None, ran=lambda: None)
    assert seen[-1] == {"callback": None, "callback_port": None, "oast": False}


# --- A tool's model calls on its standard streams ---------------------------------------------------
# The model pipe's feed is the tool's standard input, as a key's is, and only for a call whose profile declares the
# pipe. Each test failed before 2.3: Docker.run and the fake took no `pipe`, and container had no check_pipe.

PIPE_TOOL = profile.Profile({**UNWRAPPED.data, "model_pipe": {"max_turns": "turns", "requests": {"turns": 4}}})


def a_pipe(written: bytes = b"\x01\x11\x00\x00\x00\x00\x00\x00"):
    def feed(stream, ended):
        stream.write(written)
        stream.flush()

    return feed


def test_a_model_pipe_call_runs_with_its_stdin_open_and_the_pipe_as_its_feed(cli):
    (cli.folder / "tool_reads_to_eof").touch()
    container.Docker(daemons.lanes()).run(PIPE_TOOL, ARGV, "knight-nmap:test", GUARDED, name=NAME, timeout=30, pipe=a_pipe())
    assert cli.names() == ["guard_start", "tool_run", "tool_stdin_eof", "tool_end", "guard_remove"]
    assert cli.sent("tool_stdin.bin") == b"\x01\x11\x00\x00\x00\x00\x00\x00"
    plain = dockerargv.args(
        container.container_argv(UNWRAPPED, ARGV, f"container:{GUARD_NAME}", NAME, "r1", "lab-001", "scout", "knight-nmap:test", daemon=daemons.lanes())
    )
    at = plain.index("--entrypoint")
    assert dockerargv.args(cli.argv("tool_run")) == [*plain[:at], "--init=false", "-i", *plain[at:]]


def an_egress_proxy():
    from test_container_egress import a_proxy  # imported here: that module imports this one

    return {"egress": a_proxy()}


REFUSED_PIPES = {
    "undeclared": (UNWRAPPED, dict, GUARDED, True, r"^nmap\.service_scan declares no model_pipe, so its standard input carries no model frames$"),
    "with-a-key": (profile.Profile({**PIPE_TOOL.data, "credential_delivery": "stdin", "reads_key_once": True}), lambda: {"credential": a_key()}, GUARDED, True,
                   r"^a call's standard input carries its key or its model pipe, not both$"),
    "with-a-broker": (PIPE_TOOL, lambda: {"broker": a_launch()}, GUARDED, True, r"^a call's model pipe never runs beside a broker$"),
    "with-an-egress-proxy": (PIPE_TOOL, an_egress_proxy, replace(GUARDED, port=443), True, r"^a call's model pipe never runs beside an egress proxy$"),
    "wrapped": (profile.Profile({**PIPE_TOOL.data, "output": {"scan.xml": {"max_bytes": 1024}}}), dict, GUARDED, True,
                r"^a wrapped tool's standard input is its control stream and carries no model frames$"),
    "declared-handed-none": (PIPE_TOOL, dict, GUARDED, False, r"^nmap\.service_scan declares a model_pipe, and the call was handed none$"),
}


@pytest.mark.parametrize("case", sorted(REFUSED_PIPES))
def test_a_model_pipe_goes_only_to_a_call_that_declares_one(backend, case):
    box, log, _ = backend
    prof, make, spec, handed, why = REFUSED_PIPES[case]
    with pytest.raises(container.RunError, match=why):
        box.run(prof, ARGV, "knight-nmap:test", spec, name=NAME, stopped=asking(log), pipe=a_pipe() if handed else None, **make())
    assert log == []


def test_a_model_pipe_that_is_no_feed_is_refused_before_anything_runs(backend):
    # Mutation of chunk A: with check_pipe's feed check deleted, a pipe that is not callable went on to the run on a
    # profile that declares one, as every test above still passed.
    box, log, _ = backend
    with pytest.raises(container.RunError, match=r"^a call's model pipe is a feed, not bytes$"):
        box.run(PIPE_TOOL, ARGV, "knight-nmap:test", GUARDED, name=NAME, stopped=asking(log), pipe=b"frames")
    assert log == []


# --- A tool whose pipe another process held past daemons.READER_END_SECONDS ------------------------
# Each test below failed before the fix: _container let StreamsHeld out as it was, and ended() dropped it.


def _held(code=0, out=b"partial", held=("stdout",), consumer=False):
    return daemons.StreamsHeld(["docker", "run"], code, out, b"", held, consumer)


def test_a_tool_whose_pipe_was_held_is_a_run_error_that_carries_what_was_read_and_is_never_killed(monkeypatch):
    seen = _held(code=3)

    def bounded(cmd, timeout, limits, over, env, **kwargs):
        raise seen

    monkeypatch.setattr(daemons, "bounded", bounded)
    killed: list[str] = []
    with pytest.raises(container.RunError) as raised:
        container._container(["docker", "run"], "c", 10, kill=lambda name: killed.append(name))
    # The tool exited on its own: nothing is killed, and the run error is neither a timeout nor unstopped.
    assert killed == [] and type(raised.value) is container.RunError
    assert raised.value.held is seen and raised.value.__cause__ is seen
    assert str(raised.value).startswith("the tool exited with 3, but its stdout stayed open")


def test_ended_keeps_a_held_pipe_across_a_leftover():
    failed = container.RunError("the tool exited with 0, but its stdout stayed open")
    failed.held = _held()
    with pytest.raises(container.UnstoppedError) as raised:
        container.ended(None, None, failed, container.RunError("the guard may still stand"), 0.0)
    assert raised.value.held is failed.held
    with pytest.raises(container.UnstoppedError) as plain:
        container.ended(None, None, container.RunError("the tool exited 1"), container.RunError("the guard may still stand"), 0.0)
    assert plain.value.held is None


def test_a_memory_inspect_whose_pipe_was_held_is_unreadable(monkeypatch):
    box, log = other_daemon(monkeypatch)
    real = daemons.bounded

    def bounded(cmd, timeout, limits, over, env, **kwargs):
        if dockerargv.sub(cmd) == "inspect":
            raise _held()
        return real(cmd, timeout, limits, over, env, **kwargs)

    monkeypatch.setattr(daemons, "bounded", bounded)
    outcome = box.run(UNWRAPPED, ARGV, "knight-nmap:test", GUARDED, name=NAME, timeout=7)
    assert outcome.memory.oom_killed is None and outcome.memory.why.startswith("docker inspect could not run: the command exited with 0, but its stdout stayed open")


# Tools M1, the harness half: the docker client adds HTTP_PROXY, HTTPS_PROXY, FTP_PROXY, NO_PROXY and
# ALL_PROXY, in both cases, from the operator's ~/.docker/config.json "proxies" to every container it runs, unless the
# command names the variable itself. Every tool container of every profile names each one empty, so no proxy reaches a
# tool's environment. Failed before: container_argv named no environment at all.
def test_every_profiles_tool_container_names_each_proxy_variable_empty():
    names = ("HTTP_PROXY", "HTTPS_PROXY", "FTP_PROXY", "NO_PROXY", "ALL_PROXY")
    root = Path(__file__).resolve().parents[1] / "profiles"
    seen = 0
    for path in sorted(root.glob("*/*.yaml")):
        tool, _, named = path.stem.partition(".")
        prof = profile.load(path.parent.name, tool, catalog_profile=named or None)
        # The capture profile's container runs on its sensor host's network and on no other (host_network_refusal).
        network = container.HOST_NETWORK if profile.records_traffic(prof.data) else container.NONE
        for wrapped in (False, True):
            words = dockerargv.args(container.container_argv(prof, [prof.binary], network, NAME, "r1", "lab-001", path.parent.name,
                                                             "knight-tool:test", daemon=daemons.lanes(), wrapped=wrapped,
                                                             seccomp=None if prof.seccomp is None else Path("/opt/seccomp.json")))
            pairs = {words[i + 1] for i, word in enumerate(words) if word == "--env"}
            assert pairs == {f"{case}=" for name in names for case in (name, name.lower())}, path.name
        seen += 1
    assert seen == len(list(root.glob("*/*.yaml"))) >= 20


# --- A two-account read takes two keys on its tool's standard input -----------------------------
# The sign-in tool's swap mode reads two frames, the owner's account and then the actor's, so a call may hand a pair of
# credentials: the feed writes each frame in turn and zeroes both, a pair goes where one key goes and nowhere else, and
# a refused call zeroes both. Each test below failed before: credential took one broker.Credential alone.

OWNER, ACTOR = b"owner@lab.test:Ow9!canary#own", b"actor@lab.test:Ac9!canary#act"


def a_pair() -> tuple[kbroker.Credential, kbroker.Credential]:
    return a_key(OWNER), a_key(ACTOR)


def test_a_pair_of_keys_is_written_as_two_frames_in_order_and_both_are_zeroed():
    pair = a_pair()
    r, w = os.pipe()
    with os.fdopen(w, "wb") as pipe:
        container.key_feed(pair)(pipe, threading.Event())
    with os.fdopen(r, "rb") as read:
        sent = read.read()
    assert sent == struct.pack(">I", len(OWNER)) + OWNER + struct.pack(">I", len(ACTOR)) + ACTOR
    assert all(key.key == bytearray(len(key.key)) for key in pair)


def test_a_pair_whose_write_fails_is_zeroed_both_keys_all_the_same():
    pair = a_pair()
    r, w = os.pipe()
    os.close(r)
    pipe = os.fdopen(w, "wb")
    with pytest.raises(BrokenPipeError):
        container.key_feed(pair)(pipe, threading.Event())
    assert all(key.key == bytearray(len(key.key)) for key in pair)
    pipe.close()


def test_the_fake_backend_writes_a_pair_of_keys_as_docker_does():
    fake = fakebackend.FakeBackend()
    fake.answers = {"nmap.service_scan": lambda r: b"<nmaprun/>"}
    pair = a_pair()
    fake.run(STDIN_TOOL, ARGV, "knight-nmap:test", GUARDED, name=NAME, credential=pair)
    assert fake.runs[-1].key_stdin == struct.pack(">I", len(OWNER)) + OWNER + struct.pack(">I", len(ACTOR)) + ACTOR
    assert all(key.key == bytearray(len(key.key)) for key in pair)


PAIR_REFUSED = {
    "three keys": (STDIN_TOOL, lambda: (*a_pair(), a_key()), False),
    "no keys": (STDIN_TOOL, lambda: (), False),
    "a key and bytes": (STDIN_TOOL, lambda: (a_key(OWNER), ACTOR), False),
    "a list": (STDIN_TOOL, lambda: list(a_pair()), False),
    "not-a-stdin-tool": (UNWRAPPED, a_pair, False),
    "with-a-broker": (STDIN_TOOL, a_pair, True),
    "wrapped": (WRAPPED_STDIN_TOOL, a_pair, False),
}


@pytest.mark.parametrize("case", sorted(PAIR_REFUSED))
def test_a_pair_of_keys_goes_only_where_one_key_goes_and_is_zeroed_when_refused(backend, monkeypatch, case):
    box, log, _ = backend
    prof, make, brokered = PAIR_REFUSED[case]
    keys = make()
    launch = a_launch() if brokered else None
    with pytest.raises(container.RunError):
        box.run(prof, ARGV, "knight-nmap:test", GUARDED, name=NAME, stopped=asking(log), credential=keys, broker=launch)
    assert log == []
    for key in keys if isinstance(keys, (tuple, list)) else ():
        if isinstance(key, kbroker.Credential):
            assert key.key == bytearray(len(key.key))


# --- Every network of the call's daemon -------------------------------------------

NETWORK_IDS = [c * 64 for c in "abc"]


def _networks_answer(monkeypatch, ls: bytes, inspect: bytes, code: int = 0) -> list:
    """docker network ls and docker network inspect as the bounded reader runs them, answered here; what was asked."""
    asked = []

    def bounded(cmd, timeout, limits, over, env, **kw):
        sub = cmd[cmd.index("network"):]
        asked.append((sub, timeout, limits))
        out = ls if sub[1] == "ls" else inspect
        return subprocess.CompletedProcess(cmd, code, out if code == 0 else b"", b"" if code == 0 else b"Cannot connect to the Docker daemon\n")

    monkeypatch.setattr(daemons, "docker", lambda: "/usr/bin/docker")
    monkeypatch.setattr(container.daemons, "bounded", bounded)
    return asked


def test_the_daemons_networks_are_read_in_two_bounded_commands(monkeypatch):
    asked = _networks_answer(monkeypatch, ("\n".join(NETWORK_IDS) + "\n").encode(),
                             b'"bridge" 172.17.0.0/16 \n"host" \n"bridge" 172.20.0.0/16 fd00:20::/64 \n')
    found = container.Docker(daemons.lanes()).daemon_networks()
    assert found == [ipaddress.ip_network("172.17.0.0/16"), ipaddress.ip_network("172.20.0.0/16"), ipaddress.ip_network("fd00:20::/64")]
    assert [a[0] for a in asked] == [["network", "ls", "--no-trunc", "--quiet"],
                                     ["network", "inspect", "--format", "{{json .Driver}} {{range .IPAM.Config}}{{.Subnet}} {{end}}", *NETWORK_IDS]]
    assert all(t == container.NETWORK_SECONDS and lim == (container.MAX_INFO + 1, container.MAX_INFO) for _, t, lim in asked)


def test_a_macvlan_or_ipvlan_networks_subnet_is_not_the_docker_hosts(monkeypatch):
    # Their subnet is the client's real network. Any other driver counts, one Knight does
    # not know among them, and a name is never read, so a loose one cannot refuse every call.
    _networks_answer(monkeypatch, ("\n".join(NETWORK_IDS) + "\n").encode(),
                     b'"macvlan" 192.168.1.0/24 \n"ipvlan" 192.168.2.0/24 \n"vendor/odd:1 a b" 10.9.0.0/16 \n')
    assert container.Docker(daemons.lanes()).daemon_networks() == [ipaddress.ip_network("10.9.0.0/16")]
    assert container.SHARED_DRIVERS == {"macvlan", "ipvlan"}


def test_a_network_gone_between_the_two_reads_is_read_once_more(monkeypatch):
    # A compose project that went between the reads would refuse the call as Knight's own
    # trouble; both are read once more, and a second miss still refuses.
    asked, misses = [], [2]

    def bounded(cmd, timeout, limits, over, env, **kw):
        sub = cmd[cmd.index("network"):]
        asked.append(sub[1])
        if sub[1] == "ls":
            return subprocess.CompletedProcess(cmd, 0, (NETWORK_IDS[0] + "\n").encode(), b"")
        if misses[0] > 0:
            misses[0] -= 1
            return subprocess.CompletedProcess(cmd, 1, b"", f"Error response from daemon: No such network: {NETWORK_IDS[0]}\n".encode())
        return subprocess.CompletedProcess(cmd, 0, b'"bridge" 172.17.0.0/16\n', b"")

    monkeypatch.setattr(daemons, "docker", lambda: "/usr/bin/docker")
    monkeypatch.setattr(container.daemons, "bounded", bounded)
    misses[0] = 1
    assert container.Docker(daemons.lanes()).daemon_networks() == [ipaddress.ip_network("172.17.0.0/16")]
    assert asked == ["ls", "inspect", "ls", "inspect"]
    asked.clear()
    misses[0] = 2
    with pytest.raises(daemons.DaemonError, match="No such network"):
        container.Docker(daemons.lanes()).daemon_networks()
    assert asked == ["ls", "inspect", "ls", "inspect"]


def test_a_daemon_with_no_networks_asks_no_inspect(monkeypatch):
    asked = _networks_answer(monkeypatch, b"", b"")
    assert container.Docker(daemons.lanes()).daemon_networks() == []
    assert [a[0][1] for a in asked] == ["ls"]


@pytest.mark.parametrize(("ls", "inspect", "code", "why"), [
    ("\n".join([NETWORK_IDS[0]] * 513).encode(), b"", 0, "names 513 networks, more than the 512"),
    (b"not-an-id\n", b"", 0, "a network id Knight cannot read"),
    (("\n".join(NETWORK_IDS)).encode(), b'"bridge" 172.17.0.0/16\n', 0, "for 1 of the 3 networks it names"),
    (NETWORK_IDS[0].encode(), b'"bridge" 172.17.0.0/33\n', 0, "gave a network a subnet Knight cannot read"),
    (NETWORK_IDS[0].encode(), b"bridge 172.17.0.0/16\n", 0, "a driver Knight cannot read"),
    (NETWORK_IDS[0].encode(), b"7 172.17.0.0/16\n", 0, "a driver Knight cannot read"),
    (NETWORK_IDS[0].encode(), b"", 1, "did not answer: "),
])
def test_a_daemon_whose_networks_cannot_be_read_whole_refuses(monkeypatch, ls, inspect, code, why):
    # A part read would screen against part of the daemon, so each of these raises and the call is refused.
    assert container.MAX_NETWORKS == 512
    _networks_answer(monkeypatch, ls, inspect, code)
    with pytest.raises(daemons.DaemonError, match=re.escape(why)):
        container.Docker(daemons.lanes()).daemon_networks()
