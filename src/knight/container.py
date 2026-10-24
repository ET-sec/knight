"""One container pipeline for every tool call, behind a backend seam.

run.py and osint.py decide whether a call may run. This module runs it.
For one call it asks the caller's `stopped()` whether a halt or a stop has
come, starts an egress guard open to the one address the gate approved,
asks `stopped()` again once the guard is up, builds the tool container's
command and runs it inside the guard's network with Knight's hardening
flags, and removes the guard in a `finally`, whatever came of the run.

The work goes through a Backend, which offers three things: images made
ready (built or found), a run under an isolation spec, and a kill by label.
Docker is the only backend. Its isolation is a guard container per call
(guard.py) whose network namespace the tool joins: no capabilities, a
read-only root, a non-root user, and memory, process and time limits. The
seam is where a gVisor or Firecracker backend (M6) and a VM backend (M7)
are meant to plug in. None of them is built.

A spec with no allowed address runs the container straight on its network,
with no guard. Only the resolve step does that today: a list scan that
sends nothing to the target.

One Docker backend serves one call. It makes the egress network exist once
for that call, and the guard image the call made ready before any claim is
the one its guard starts from, so neither is checked twice.
"""

from __future__ import annotations

import secrets
import shutil
import subprocess
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol

from knight import guard, profile

MAX_OUTPUT = 64 * 1024 * 1024
MAX_STDERR = 1024 * 1024


class RunError(Exception):
    """The call cannot run, for a reason the run record names."""


@dataclass(frozen=True)
class Isolation:
    """Where one container runs, what it may reach, and the labels a halt finds it by.

    `allowed` is the one address the egress guard opens, and `port` the one TCP port there for a one-port
    profile or an osint source (443). `guard_image` is the guard image the call already made ready. With no
    allowed address the container joins `network` itself, with no guard.
    """

    network: str
    run_id: str
    engagement: str
    lane: str = ""
    allowed: str | None = None
    port: int | None = None
    guard_image: str | None = None


@dataclass
class Outcome:
    """What came of one run: the tool's output, or why it stopped before the tool started.

    `guarded` says the guard came up, so the record can name the egress it allowed. `seconds` runs from the
    tool's start to the guard's removal.
    """

    proc: subprocess.CompletedProcess[bytes] | None = None
    stopped: str | None = None
    guarded: bool = False
    seconds: float | None = None


# Asked with False before the guard starts and with True once it is up; returns why the call must not go on, or None.
Stopped = Callable[[bool], str | None]


class Backend(Protocol):
    """A place to run tool containers. Docker is the only one."""

    def image(self, prof: profile.Profile) -> str:
        """The tool's image, built or found. Raises images.ImageError or profile.ProfileError."""
        ...

    def guard_image(self) -> str:
        """The egress guard's image, built or found. Raises guard.GuardError."""
        ...

    def run(
        self,
        prof: profile.Profile,
        argv: list[str],
        image: str | None,
        isolation: Isolation,
        *,
        name: str | None = None,
        timeout: int | None = None,
        stopped: Stopped | None = None,
        ran: Callable[[], None] | None = None,
    ) -> Outcome:
        """Run one tool container under `isolation`.

        Raises guard.GuardError when the guard does not come up, and RunError when the container could not
        run or was killed at its timeout. `ran`, when given, is called as soon as the tool container is done,
        whatever came of it, while the guard is still up.
        """
        ...

    def kill(self, engagement: str, lane: str | None = None) -> list[str]:
        """Kill every running container labelled with this engagement, or with this engagement and lane."""
        ...


def backend() -> Backend:
    """The backend for one call."""
    return Docker()


def container_argv(prof: profile.Profile, argv: list[str], network: str, name: str, run_id: str, engagement: str, lane: str = "", image: str | None = None) -> list[str]:
    docker = shutil.which("docker")
    if docker is None:
        raise RunError("`docker` is not on PATH")
    cmd = [
        docker, "run", "--rm", "--name", name,
        "--label", f"knight.run={run_id}",
        "--label", f"knight.engagement={engagement}",
        "--label", f"knight.lane={lane}",
        "--network", network,
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges:true",
        "--read-only", "--tmpfs", f"/tmp:rw,noexec,nosuid,size={prof.tmp_mb}m",
        "--user", "65534:65534",
        "--memory", str(prof.data.get("memory", "512m")),
        "--pids-limit", str(prof.data.get("pids", 128)),
        "--cpus", "1",
    ]
    for cap in prof.data.get("capabilities") or []:
        cmd += ["--cap-add", cap]
    # The binary is the entrypoint and argv[1:] its arguments: no shell parses them.
    return cmd + ["--entrypoint", prof.binary, image or prof.image, *argv[1:]]


def _capture(cmd: list[str], name: str, timeout: int) -> subprocess.CompletedProcess[bytes]:
    """Run a container and read at most MAX_OUTPUT + 1 bytes of stdout and MAX_STDERR of stderr.

    A tool that writes more is killed as soon as it passes the limit, so a
    compromised or hostile tool cannot make Knight hold more than the caps in
    memory. The extra byte lets the caller see that stdout went over.
    """
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    killed = threading.Event()

    def read(stream: Any, limit: int, out: bytearray) -> None:
        while chunk := stream.read(65536):
            room = limit - len(out)
            if room > 0:
                out.extend(chunk[:room])
            if len(chunk) > room and not killed.is_set():
                killed.set()
                subprocess.run([cmd[0], "kill", name], capture_output=True, check=False)

    out, err = bytearray(), bytearray()
    readers = [threading.Thread(target=read, args=(proc.stdout, MAX_OUTPUT + 1, out), daemon=True), threading.Thread(target=read, args=(proc.stderr, MAX_STDERR, err), daemon=True)]
    for r in readers:
        r.start()
    try:
        code = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        raise
    for r in readers:
        r.join()
    return subprocess.CompletedProcess(cmd, code, bytes(out), bytes(err))


def _container(cmd: list[str], name: str, timeout: int) -> subprocess.CompletedProcess[bytes]:
    try:
        return _capture(cmd, name, timeout)
    except subprocess.TimeoutExpired as exc:
        subprocess.run([cmd[0], "kill", name], capture_output=True, check=False)
        raise RunError(f"tool did not finish in {timeout} seconds and was killed") from exc


class Docker:
    """Containers on the local Docker engine, each tool behind a guard container of its own."""

    def __init__(self) -> None:
        # Networks this call already made exist, so a guard on one does not check again.
        self._networks: set[str] = set()

    def image(self, prof: profile.Profile) -> str:
        return prof.image

    def guard_image(self) -> str:
        return guard.ensure_image()

    def _network(self, network: str) -> None:
        if network == guard.EGRESS_NETWORK and network not in self._networks:
            guard.ensure_egress_network()
            self._networks.add(network)

    def run(
        self,
        prof: profile.Profile,
        argv: list[str],
        image: str | None,
        isolation: Isolation,
        *,
        name: str | None = None,
        timeout: int | None = None,
        stopped: Stopped | None = None,
        ran: Callable[[], None] | None = None,
    ) -> Outcome:
        timeout = prof.timeout_seconds if timeout is None else timeout
        if isolation.allowed is None:
            self._network(isolation.network)
            name = name or f"knight-{secrets.token_hex(6)}"
            cmd = container_argv(prof, argv, isolation.network, name, isolation.run_id, isolation.engagement, isolation.lane, image)
            return Outcome(proc=_container(cmd, name, timeout))
        why = stopped(False) if stopped else None
        if why:
            return Outcome(stopped=why)
        name = name or f"knight-{secrets.token_hex(6)}"
        guard_name = f"{name}-guard"
        guard.start(
            isolation.allowed, isolation.network, guard_name, isolation.run_id, isolation.engagement, isolation.lane,
            port=isolation.port, image=isolation.guard_image, network_ready=isolation.network in self._networks,
        )
        try:
            # Starting the guard can take a while; a halt or a stop in that time still stops the tool.
            why = stopped(True) if stopped else None
            if why:
                return Outcome(stopped=why, guarded=True)
            cmd = container_argv(prof, argv, f"container:{guard_name}", name, isolation.run_id, isolation.engagement, isolation.lane, image)
            started = time.monotonic()
            try:
                proc = _container(cmd, name, timeout)
            finally:
                if ran:
                    ran()
        finally:
            guard.stop(guard_name)
        return Outcome(proc=proc, guarded=True, seconds=round(time.monotonic() - started, 3))

    def kill(self, engagement: str, lane: str | None = None) -> list[str]:
        docker = shutil.which("docker")
        if docker is None:
            return []
        filters = ["--filter", f"label=knight.engagement={engagement}"]
        if lane is not None:
            filters += ["--filter", f"label=knight.lane={lane}"]
        found = subprocess.run(
            [docker, "ps", "-q", *filters],
            capture_output=True, text=True, timeout=10, check=False,
        )
        ids = found.stdout.split()
        if ids:
            subprocess.run([docker, "kill", *ids], capture_output=True, timeout=10, check=False)
        return ids
