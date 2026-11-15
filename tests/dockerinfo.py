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

REAL_POPEN = subprocess.Popen
HOST = "unix:///knight-test/docker.sock"
ARGV = ["/usr/bin/docker", "--host", HOST, "info", "--format", "{{json .}}"]
# Docker 26 and later name their engine with a UUID; older engines with colon-separated base32 groups.
ENGINE_ID = "4f1e7c0a-9a1b-4c2d-8e3f-5a6b7c8d9e0f"
ROOTFUL = ["name=seccomp,profile=builtin", "name=cgroupns"]
ROOTLESS = [*ROOTFUL, "name=rootless"]


def state(code: int | None, oom: bool = False, runtime: str = "runc") -> bytes:
    """What `docker inspect --format {{json .State}}` prints for an exited container: its exit code and whether
    Docker recorded an out-of-memory kill in it. A runsc container's State is in the same shape, with timestamps of
    its own, so a reader of it cannot tell the runtime and must not need to."""
    gvisor = runtime == "runsc"
    return json.dumps({
        "Status": "exited", "Running": False, "Paused": False, "Restarting": False, "OOMKilled": oom, "Dead": False,
        "Pid": 0, "ExitCode": code, "Error": "",
        "StartedAt": "2026-11-14T15:00:01.25" + ("9" if gvisor else "1") + "Z", "FinishedAt": "2026-11-14T15:00:03.5Z",
    }, separators=(",", ":")).encode()


def after_run(cmd: list[str], code: int = 0) -> Process | None:
    """The reply to a docker inspect of a tool container's State or a docker rm -f of it, the two commands Docker.run
    sends once its tool returns: a clean record of exit `code`, and a removal. None for any other command."""
    args = dockerargv.args(cmd)
    if args[:4] == ["inspect", "--format", "{{json .State}}", "--"] and len(args) == 5:
        return Process(list(cmd), state(code), b"", 0, False)
    if args[:3] == ["rm", "-f", "--"] and len(args) == 4:
        return Process(list(cmd), args[3].encode() + b"\n", b"", 0, False)
    return None


def popen(cmd: Any, **kwargs: Any) -> Any:
    """subprocess.Popen that answers the State read and the removal after a tool container (after_run), for a test that
    fakes the container itself, and runs any other command for real."""
    answered = after_run(list(cmd)) if Path(str(cmd[0])).name == "docker" else None
    return answered if answered is not None else REAL_POPEN(cmd, **kwargs)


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
        if dockerargv.sub(cmd) != "info":
            pytest.fail(f"the docker info fake answers docker info, not {list(cmd)!r}")
        self.calls.append((list(cmd), kwargs.get("env")))
        proc = Process(list(cmd), self.out, self.err, self.code, self.hang)
        self.processes.append(proc)
        return proc

    @property
    def argvs(self) -> list[list[str]]:
        return [cmd for cmd, _ in self.calls]
