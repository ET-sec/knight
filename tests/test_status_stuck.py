"""Slice 2.5 exit clause 2: a call stuck in `docker image inspect` says so in `knight status`.

A knightd runs in this process (knightd_fixtures.running) and the pump takes a submitted call as it always does. The
call's `run.execute` is a stub that checks its image through `images._labelled`, as the container backend does, so
the inspect runs on the worker thread the pump bound the call to. `images.subprocess.run` blocks only that inspect,
on an event the test holds, and `shutil.which` answers only for `docker`; every other command and lookup is the real
one, and no Docker is reached. `observe.clock` is the test's, so the age status prints is exact.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

import knightd_fixtures as kf
from knight import cli, daemons, images, observe, queuestore, run
from knightd_fixtures import short_home  # noqa: F401 - a fixture

pytestmark = pytest.mark.usefixtures("threads_end_with_their_test", "short_home")

ENG = kf.ENGAGEMENT
INSPECT = "docker image inspect"
CANARY = "canary.lab.test"
# The label the stub's image is checked for: whatever the inspect answers, the call goes on.
FULL = "0" * 64


class Stuck:
    """run.execute for these tests. The image it inspects is named after the call's target, so a status line that
    printed the inspect's arguments would carry the target."""

    def __init__(self, folder: Path) -> None:
        self.inside = threading.Event()
        self.release = threading.Event()
        self.argv: list[list[str]] = []
        self.daemon = daemons.Daemon("knight-test", f"unix://{folder}/docker.sock")

    def __call__(self, c: dict[str, Any], *args: Any, **kwargs: Any) -> run.Result:
        images._labelled(f"knight-{c['target']}:latest", FULL, daemon=self.daemon)
        return run.Result("done", dict(c))

    def inspect(self, real: Callable[..., Any]) -> Callable[..., Any]:
        def blocked(cmd: Any, *args: Any, **kwargs: Any) -> Any:
            if isinstance(cmd, list) and cmd[3:5] == ["image", "inspect"]:
                self.argv.append(list(cmd))
                self.inside.set()
                assert self.release.wait(30), "the test never let the inspect go"
                return subprocess.CompletedProcess(cmd, 0, stdout=FULL + "\n", stderr="")
            return real(cmd, *args, **kwargs)

        return blocked


def wait_for(done: Callable[[], bool], seconds: float = 30, what: str = "the condition") -> None:
    deadline = time.monotonic() + seconds
    while not done():
        assert time.monotonic() < deadline, f"waited {seconds} seconds for {what}"
        time.sleep(0.01)


def stuck_in_status(tmp_path: Path, monkeypatch, capsys, target: str, *more: str) -> tuple[str, str, str, Stuck]:
    """Submit one call to `target`, read status (with `more` after it) while its inspect blocks 72.4 seconds after it
    began by the injected clock, then let it go and read status again once the batch is over: the call id, both
    outputs and the stub."""
    now = [1000.0]
    monkeypatch.setattr(observe, "clock", lambda: now[0])
    stuck = Stuck(tmp_path)
    monkeypatch.setattr(run, "execute", stuck)
    monkeypatch.setattr(images.subprocess, "run", stuck.inspect(images.subprocess.run))
    which = shutil.which
    monkeypatch.setattr(shutil, "which",
                        lambda name, *args, **kwargs: "/usr/bin/docker" if name == "docker" else which(name, *args,
                                                                                                         **kwargs))
    signed = kf.signed_scope(tmp_path)
    batch = [{"engagement": ENG, "run_id": "r1", "lane": "scout", "tool": "nmap", "target": target, "rank": 1}]
    with kf.running() as daemon:
        try:
            found = kf.ask(kf.submit(signed, batch, kf.operator_token(), workers=1), timeout=300)
            assert found["refused"] == [], found["refused"]
            [call_id] = found["admitted"]
            assert stuck.inside.wait(30), "the call never reached the inspect"
            now[0] = 1072.4
            assert cli.main(["status", *more]) == 0
            shown = capsys.readouterr().out
        finally:
            stuck.release.set()
        wait_for(lambda: sum(daemon.commit.counts(ENG)[s] for s in queuestore.FINAL) == 1, what="the call to finish")
        wait_for(lambda: daemon.pump.running is None, what="the batch to end")
        assert cli.main(["status", *more]) == 0
        after = capsys.readouterr().out
    return call_id, shown, after, stuck


def test_a_call_stuck_in_docker_image_inspect_says_so_in_status(tmp_path, monkeypatch, capsys):
    """While the inspect blocks, status names the call, the command and how long it has run; once the inspect
    returns and the call is done, the line is gone and so is the file."""
    call_id, shown, after, stuck = stuck_in_status(tmp_path, monkeypatch, capsys, "h1.lab.test")
    assert len(stuck.argv) == 1
    assert f"    {call_id[:8]} in flight: {INSPECT}, 1m12s" in shown.splitlines()
    assert [line for line in shown.splitlines() if " in flight" in line] == [
        f"    {call_id[:8]} in flight: {INSPECT}, 1m12s"]
    assert " in flight" not in after
    assert observe.read() == observe.Found([], 0)


def test_status_in_flight_line_carries_no_target_name(tmp_path, monkeypatch, capsys):
    """The call's target is in the inspect's arguments, and in no line status prints while the inspect blocks."""
    call_id, shown, after, stuck = stuck_in_status(tmp_path, monkeypatch, capsys, CANARY)
    assert any(CANARY in part for part in stuck.argv[0])
    assert f"    {call_id[:8]} in flight: {INSPECT}, 1m12s" in shown.splitlines()
    assert "canary" not in shown and "canary" not in after



def test_status_json_names_the_stuck_call_and_carries_no_target(tmp_path, monkeypatch, capsys):
    """Status --json gives the stuck call's in-flight record as the text line does, its
    full call id, the command and its age in seconds, and the call's target is in neither object."""
    call_id, shown, after, stuck = stuck_in_status(tmp_path, monkeypatch, capsys, CANARY, "--json")
    assert any(CANARY in part for part in stuck.argv[0])
    [eng] = json.loads(shown)["engagements"]
    assert eng["in_flight"] == [{"call_id": call_id, "whose": "running_knightd", "label": INSPECT, "stage": None,
                                 "age_seconds": 72}]
    assert all(e["in_flight"] == [] for e in json.loads(after)["engagements"])
    assert "canary" not in shown and "canary" not in after

# --- A call in a stage with no command in flight says which stage in status ---------------


class Staged:
    """run.execute for the stage test: it waits inside `observe.stage("prepare")` with no command in flight."""

    def __init__(self) -> None:
        self.inside = threading.Event()
        self.release = threading.Event()

    def __call__(self, c: dict[str, Any], *args: Any, **kwargs: Any) -> run.Result:
        with observe.stage("prepare"):
            self.inside.set()
            assert self.release.wait(30), "the test never let the stage go"
        return run.Result("done", dict(c))


def test_status_names_the_stage_of_a_call_with_no_command_in_flight(tmp_path, monkeypatch, capsys):
    """Failed before its change: observe had no stage. While the call waits in its prepare stage with no command in
    flight, status names the call, the stage and how long it has been in it, and no target; once the call is done the
    line is gone and so is the file."""
    now = [1000.0]
    monkeypatch.setattr(observe, "clock", lambda: now[0])
    staged = Staged()
    monkeypatch.setattr(run, "execute", staged)
    signed = kf.signed_scope(tmp_path)
    batch = [{"engagement": ENG, "run_id": "r1", "lane": "scout", "tool": "nmap", "target": CANARY, "rank": 1}]
    with kf.running() as daemon:
        try:
            found = kf.ask(kf.submit(signed, batch, kf.operator_token(), workers=1), timeout=300)
            assert found["refused"] == [], found["refused"]
            [call_id] = found["admitted"]
            assert staged.inside.wait(30), "the call never reached its stage"
            now[0] = 1072.4
            assert cli.main(["status"]) == 0
            shown = capsys.readouterr().out
        finally:
            staged.release.set()
        wait_for(lambda: sum(daemon.commit.counts(ENG)[s] for s in queuestore.FINAL) == 1, what="the call to finish")
        wait_for(lambda: daemon.pump.running is None, what="the batch to end")
        assert cli.main(["status"]) == 0
        after = capsys.readouterr().out
    assert [line for line in shown.splitlines() if " stage: " in line or " in flight" in line] == [
        f"    {call_id[:8]} stage: prepare, 1m12s"]
    assert "canary" not in shown and "canary" not in after
    assert " stage: " not in after and " in flight" not in after
    assert observe.read() == observe.Found([], 0)
