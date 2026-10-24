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

import shutil
import subprocess

import pytest

import dockerargv
import fakebackend
from knight import container, daemons, guard, profile

REAL_RUN = subprocess.run
REAL_WHICH = shutil.which
PROF = profile.load("scout", "nmap")
ARGV = ["nmap", "-sT", "--top-ports", "100", "172.18.0.2"]
GUARDED = container.Isolation("knight-lab", "r1", "lab-001", "scout", allowed="172.18.0.2", guard_image="knight-guard:test")
NAME = "knight-contract"


@pytest.fixture(params=["docker", "fake"])
def backend(request, monkeypatch):
    """A backend, the log of what it did (containers started and removed, kills by name), and a switch that hangs its tool."""
    if request.param == "fake":
        fake = fakebackend.FakeBackend()
        fake.answers = {"nmap.service_scan": lambda r: b"<nmaprun/>"}

        def hang_fake():
            fake.hang = lambda r: True

        return fake, fake.events, hang_fake
    log, hung = [], []
    monkeypatch.setattr(shutil, "which", lambda cmd, *a, **k: "/usr/bin/docker" if cmd == "docker" else REAL_WHICH(cmd, *a, **k))
    # The guard's name is guard.start's third argument, whatever keywords it grows.
    monkeypatch.setattr(guard, "start", lambda *a, **k: log.append(("start", a[2])) or a[2])
    monkeypatch.setattr(guard, "stop", lambda name, **_: log.append(("remove", name)))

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
        return subprocess.CompletedProcess(cmd, 0, b"", b"")

    monkeypatch.setattr(container, "_capture", capture)
    monkeypatch.setattr(container.subprocess, "run", kill)
    return container.Docker(daemons.lanes()), log, lambda: hung.append(True)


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


def test_both_backends_turn_a_hung_tool_into_a_knight_timeout(backend):
    # run.py records a RunError caused by TimeoutExpired as knight_timeout, so both must raise exactly that, and both
    # must kill the tool by name before `ran` and the guard's removal, so a hung container does not outlive its call.
    box, log, hang = backend
    hang()
    with pytest.raises(container.RunError, match=r"^tool did not finish in 7 seconds and was killed$") as raised:
        box.run(PROF, ARGV, "knight-nmap:test", GUARDED, name=NAME, timeout=7, stopped=lambda guard_up: None, ran=lambda: log.append(("ran",)))
    assert isinstance(raised.value.__cause__, subprocess.TimeoutExpired)
    assert log == [("start", f"{NAME}-guard"), ("start", NAME), ("kill_name", NAME), ("ran",), ("remove", f"{NAME}-guard")]
