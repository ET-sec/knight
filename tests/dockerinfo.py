"""Answers `docker info` through subprocess.Popen, for tests of how a call reads who its daemon is.

container.Docker.identity runs `docker --host <socket> info --format
{{json .}}` through the same bounded reader a tool container uses, so it
reaches subprocess.Popen, not subprocess.run. Info stands in for Popen: it
answers that one docker command with a recorded reply, keeps each argv with
the environment it was given, and fails the test on any other docker
command, so a call that started asking Docker something new is seen.
Anything that is not a docker command runs for real.
"""

from __future__ import annotations

import io
import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

import dockerargv

from knight import container

REAL_POPEN = subprocess.Popen
# Kept at the first import. Imported late, inside a test that has replaced Popen, it kept the stand-in for good, and every later
# git of that process got one (ten tests of test_authorize.py, after test_audit.py).
assert getattr(REAL_POPEN, "__module__", "") == "subprocess", "dockerinfo was first imported while a test had replaced subprocess.Popen; import it at the top"
HOST = "unix:///knight-test/docker.sock"
ARGV = ["/usr/bin/docker", "--host", HOST, "info", "--format", "{{json .}}"]
# Docker 26 and later name their engine with a UUID; older engines with colon-separated base32 groups.
ENGINE_ID = "4f1e7c0a-9a1b-4c2d-8e3f-5a6b7c8d9e0f"
ROOTFUL = ["name=seccomp,profile=builtin", "name=cgroupns"]
ROOTLESS = [*ROOTFUL, "name=rootless"]


def state(code: int | None, oom: bool = False, runtime: str = "runc", started: bool = True) -> bytes:
    """What the one inspect `container.STATE_FORMAT` asks prints for an exited container: `{"state": <State>,
    "runtime": <.HostConfig.Runtime>}`. The State carries its exit code and whether Docker recorded an out-of-memory
    kill; the runtime is the one it ran under. A runsc container's State is in the same shape, with timestamps
    of its own, so the reader tells the runtime only from the runtime field, never the State. With `started` False it is
    a container docker could not start: Status still "created" and the zero StartedAt Docker writes
    for a process that never ran, as a real daemon writes for a `docker run` exit of 126 or 127 the runtime refused."""
    gvisor = runtime == "runsc"
    inner = {
        "Status": "exited" if started else "created", "Running": False, "Paused": False, "Restarting": False,
        "OOMKilled": oom, "Dead": False, "Pid": 0, "ExitCode": code, "Error": "",
        "StartedAt": ("2026-11-14T15:00:01.25" + ("9" if gvisor else "1") + "Z") if started else "0001-01-01T00:00:00Z",
        "FinishedAt": "2026-11-14T15:00:03.5Z" if started else "0001-01-01T00:00:00Z",
    }
    return json.dumps({"state": inner, "runtime": runtime}, separators=(",", ":")).encode()


def after_run(cmd: list[str], code: int = 0) -> Process | None:
    """The reply to a docker inspect of a tool container's State or a docker rm -f of it, the two commands Docker.run
    sends once its tool returns: a clean record of exit `code`, and a removal. None for any other command."""
    args = dockerargv.args(cmd)
    if args[:4] == ["inspect", "--format", container.STATE_FORMAT, "--"] and len(args) == 5:
        return Process(list(cmd), state(code), b"", 0, False)
    if args[:3] == ["rm", "-f", "--"] and len(args) == 4:
        return Process(list(cmd), args[3].encode() + b"\n", b"", 0, False)
    return None


def holder_reply(cmd: list[str]) -> Process | None:
    """The reply to the holder's docker commands (OOM-FC): the driver read (docker info), the holder's own docker run,
    and its docker exec read. The holder's rm is answered by after_run. The default read is a clean, fresh parent (one
    scope, no kill), so a clean tool reads counted False. None for any other command."""
    sub = dockerargv.sub(cmd)
    holder = any(isinstance(word, str) and word.endswith("-holder") for word in cmd)
    if sub == "info":
        # The cgroup driver (_driver) and the default runtime (_default_runtime): two reads. This
        # daemon's default runtime is runc, so a holder-path call is not refused on it.
        return Process(list(cmd), (b"runc\n" if "{{.DefaultRuntime}}" in cmd else b"systemd\n"), b"", 0, False)
    if holder and sub == "exec":
        return Process(list(cmd), b"oom_kill 0\noom 0\nprocs 1\nlocalevents 0\n", b"", 0, False)
    if holder and sub == "run":
        return Process(list(cmd), b"", b"", 0, False)
    return None


def popen(cmd: Any, **kwargs: Any) -> Any:
    """subprocess.Popen that answers the State read and the removal after a tool container (after_run), the holder's
    own commands (holder_reply), for a test that fakes the container itself, and runs any other command for real."""
    if Path(str(cmd[0])).name == "docker":
        answered = after_run(list(cmd)) or holder_reply(list(cmd))
        if answered is not None:
            return answered
    return REAL_POPEN(cmd, **kwargs)


def reply(engine_id: Any = ENGINE_ID, options: list[str] | None = None, **more: Any) -> bytes:
    """A `docker info --format {{json .}}` reply, the fields Knight reads and one it does not."""
    doc = {"ServerVersion": "28.5.1", "SecurityOptions": ROOTFUL if options is None else options, **more}
    if engine_id is not None:
        doc["ID"] = engine_id
    return json.dumps(doc).encode()


class Sink(io.BytesIO):
    """A process's stdin pipe: it takes what the bounded reader's feed writes and keeps it in `written` once closed."""

    def __init__(self) -> None:
        super().__init__()
        self.written = b""

    def close(self) -> None:
        if not self.closed:
            self.written = self.getvalue()
        super().close()


class Process:
    """What Popen hands the bounded reader: the reply as two streams, an exit code, and a wait that can hang.

    `waited` keeps the time limit the reader gave wait, so a test can check that the limit reached it. A hanging
    process waited on with no limit fails the test: a real one would hold its caller for good. `stdin` is the Popen
    keyword the stand-in was given: with subprocess.PIPE, as a wrapped tool's docker run asks, the process has a
    stdin Sink for the feed to write; with anything else it has none, as a real Popen.
    """

    def __init__(self, cmd: list[str], out: bytes, err: bytes, code: int, hang: bool, stdin: Any = None) -> None:
        self.args = cmd
        self.stdin = Sink() if stdin is subprocess.PIPE else None
        self.stdout, self.stderr = io.BytesIO(out), io.BytesIO(err)
        self.code, self.hang = code, hang
        self.killed = False
        self.waited: float | None = None

    def wait(self, timeout: float | None = None) -> int:
        self.waited = timeout
        if self.hang and not self.killed:
            if timeout is None:
                pytest.fail(f"{self.args!r} was waited on with no time limit, so a daemon that stalls would hold its caller for good")
            raise subprocess.TimeoutExpired(self.args, timeout)
        return -9 if self.killed else self.code

    def kill(self) -> None:
        self.killed = True


class Info:
    """subprocess.Popen for `docker info`: `out`, `err` and `code` are its answer, and `hang` makes it never finish."""

    def __init__(self, out: bytes | None = None, err: bytes = b"", code: int = 0, hang: bool = False) -> None:
        self.out = reply() if out is None else out
        self.err, self.code, self.hang = err, code, hang
        self.calls: list[tuple[list[str], dict[str, str] | None]] = []
        self.processes: list[Process] = []
        # The State read and the removal that follow each tool container (after_run), kept apart from `calls`; the
        # State they give is a clean one of exit `state_exit`.
        self.after: list[list[str]] = []
        self.state_exit = 0

    def __call__(self, cmd: Any, **kwargs: Any) -> Any:
        if Path(str(cmd[0])).name != "docker":
            return REAL_POPEN(cmd, **kwargs)
        answered = after_run(list(cmd), self.state_exit)
        if answered is not None:
            self.after.append(list(cmd))
            return answered
        if dockerargv.sub(cmd) in ("run", "exec"):
            # OOM-FC: the holder's own docker run and its exec read; the holder's rm is answered by after_run above and
            # its docker info by this fake's own info reply below (which _driver falls back to systemd on).
            held = holder_reply(list(cmd))
            if held is not None:
                return held
        if dockerargv.sub(cmd) != "info":
            pytest.fail(f"the docker info fake answers docker info, not {list(cmd)!r}")
        self.calls.append((list(cmd), kwargs.get("env")))
        if "{{.DefaultRuntime}}" in cmd:
            # The default-runtime read (_default_runtime); this fake's daemon is runc, so a
            # holder-path call is not refused on it. The identity and driver reads take the full reply below.
            return Process(list(cmd), b"runc\n", b"", 0, False)
        proc = Process(list(cmd), self.out, self.err, self.code, self.hang)
        self.processes.append(proc)
        return proc

    @property
    def argvs(self) -> list[list[str]]:
        return [cmd for cmd, _ in self.calls]
