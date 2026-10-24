"""One container pipeline for every tool call, behind a backend seam.

run.py and osint.py decide whether a call may run. This module runs it.
For one call it asks the caller's `stopped()` whether a halt or a stop has
come, starts an egress guard open to the one address the gate approved,
asks `stopped()` again once the guard is up, builds the tool container's
command and runs it inside the guard's network with Knight's hardening
flags, and removes the guard in a `finally`, whatever came of the run.

The work goes through a Backend, which offers images made ready (built or
found), the lab network's subnets, who its daemon is, a run under an
isolation spec, a guard drop and a kill by label. A guard drop or a kill on
a daemon that does not answer raises, so a halt can say which daemon it did
not reach (audit.py). Docker is the only backend. Its
isolation is a guard container per call (guard.py) whose network namespace
the tool joins: no capabilities, a read-only root, a non-root user, and
memory, process and time limits. The seam is where a gVisor or Firecracker
backend (M6) and a VM backend (M7) are meant to plug in. None of them is
built.

No container runs without a guard. An isolation spec is in one of two
modes. A `guarded` spec opens the one address the gate approved, for a
tool. A `resolve` spec opens only Docker's embedded resolver, for the list
scan that looks a lab name up; it runs on the internal lab network alone,
where Docker answers lab names itself and forwards nothing from the host.
A spec with no address, a resolve spec on any other network, and one that
opens anything but Docker's resolver are refused before anything is asked
or started (`check_isolation`, which tests/fakebackend.py keeps too).

One Docker backend serves one call, on one daemon (daemons.py): every
docker command of the call names it with `--host`, the timeout kill and the
kill for output over the cap included. The guard image the call made ready
before any claim is the one its guards start from, so it is not checked
again; a guard on the egress network makes that network exist itself
(guard.py). Images are built only here, on the daemon the call's containers
run on.

Once per call, after its images and before any claim, the caller asks the
backend who its daemon is: the name and socket Knight reaches it by, the id
the daemon reports, whether it runs rootless, and its engine version, which
decides whether a lab name may be looked up there. Docker reads that from one
`docker info` with a time limit and a size cap, because knight-re's daemon
answers in the words of a VM root Knight does not trust (decision 0020), and
refuses an id that is not an engine id's letters, digits, colons and dashes,
so nothing else from a daemon reaches a record or the audit chain.
"""

from __future__ import annotations

import ipaddress
import json
import re
import secrets
import subprocess
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol

from knight import daemons, guard, images, lab, parse, profile

MAX_OUTPUT = 64 * 1024 * 1024
MAX_STDERR = 1024 * 1024
# docker info: how long a daemon has to say who it is, and the most of its reply Knight keeps.
INFO_SECONDS = 5
MAX_INFO = 1024 * 1024
# An engine id as Docker writes one: a UUID on Docker 26 and later, colon-separated base32 groups before.
DAEMON_ID = re.compile(r"[A-Za-z0-9:-]{1,128}")
# How long a daemon has to name the lab network's subnets, and Docker's words for a network it does not have (older
# engines say "No such network", newer ones "network knight-lab not found").
NETWORK_SECONDS = 10
NO_NETWORK = re.compile(rf"No such network|network {re.escape(lab.NETWORK)} not found")
# How long the kill of one container by name may take: a timeout kill or a kill for output over the cap.
KILL_SECONDS = 10


# An isolation spec's modes: a tool behind a guard open to one address, or a lab name lookup behind a guard open to Docker's resolver.
GUARDED = "guarded"
RESOLVE = "resolve"
MODES = (GUARDED, RESOLVE)


class RunError(Exception):
    """The call cannot run, for a reason the run record names."""


@dataclass(frozen=True)
class Isolation:
    """Where one container runs, what it may reach, and the labels a halt finds it by.

    Every container runs behind a guard of its own. In `guarded` mode `allowed` is the one address the guard
    opens, and `port` the one TCP port there for a one-port profile or an osint source (443). In `resolve` mode
    `allowed` is Docker's embedded resolver (guard.EMBEDDED_RESOLVER), `port` stays None and `network` is the lab's.
    `guard_image` is the guard image the call already made ready.
    """

    network: str
    run_id: str
    engagement: str
    lane: str = ""
    allowed: str | None = None
    port: int | None = None
    guard_image: str | None = None
    mode: str = GUARDED


def check_isolation(isolation: Isolation) -> None:
    """Refuse a spec Knight never runs, before anything is asked or started: every backend calls this first.

    A spec with no address would run its container on the open network. A resolve spec runs only on the lab
    network: Docker's resolver forwards nothing from the host only on an internal network, and the lab's is the one
    Knight looks names up on. It opens Docker's resolver and nothing else, with no port.
    """
    if isolation.allowed is None:
        raise RunError("the isolation spec names no address for its guard, and Knight runs no container on an open network")
    if isolation.mode not in MODES:
        raise RunError(f"isolation mode {isolation.mode!r} is not one of {', '.join(map(repr, MODES))}")
    if isolation.mode == RESOLVE:
        if isolation.network != lab.NETWORK:
            raise RunError(f"a name lookup runs only on the lab network {lab.NETWORK!r}, where Docker's resolver forwards nothing; not on {isolation.network!r}")
        if isolation.allowed != guard.EMBEDDED_RESOLVER:
            raise RunError(f"a resolve spec opens only Docker's resolver {guard.EMBEDDED_RESOLVER!r}, not {isolation.allowed!r}")
        if isolation.port is not None:
            raise RunError("a resolve spec opens Docker's resolver alone and takes no port")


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
        """The tool's image, built or found. Raises images.ImageError, profile.ProfileError or daemons.DaemonError."""
        ...

    def guard_image(self) -> str:
        """The egress guard's image, built or found. Raises guard.GuardError or daemons.DaemonError."""
        ...

    def lab_subnets(self) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        """The lab network's subnets on this backend, empty when it has no lab network."""
        ...

    def identity(self) -> dict[str, Any]:
        """Who this backend's daemon is, asked now: `name` and `host` as Knight reaches it, the `id` it reports, `rootless`,
        and the Docker Engine `version` it reports, or None.

        Raises daemons.DaemonError when the daemon does not answer or answers with something Knight cannot record.
        """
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
        """Run one tool container under `isolation`, behind a guard of its own.

        Raises RunError for a spec check_isolation refuses, before anything is asked or started, when the
        container could not run or was killed at its timeout, and when its guard could not be removed;
        guard.GuardError when the guard does not come up; and daemons.DaemonError when no docker command line can
        be found. `ran`, when given, is called as soon as the tool container is done, whatever came of it, while the
        guard is still up.
        """
        ...

    def drop_guards(self, engagement: str) -> list[str]:
        """Tell every running guard of this engagement on this backend to drop all traffic; returns the guards told.

        Raises daemons.DaemonError when no docker command line can be found or the daemon does not answer, and
        daemons.UnconfirmedError when a guard that still runs did not drop its traffic.
        """
        ...

    def kill(self, engagement: str, lane: str | None = None) -> list[str]:
        """Kill every running container labelled with this engagement, or with this engagement and lane.

        Raises daemons.DaemonError when no docker command line can be found or the daemon does not answer, so a
        halt never reads a daemon it did not reach as one with nothing running, and daemons.UnconfirmedError when
        the daemon still lists a container it was told to kill.
        """
        ...


def backend(daemon: daemons.Daemon | None = None) -> Backend:
    """The backend for one call, on `daemon` or the lanes daemon, named once here so every command of the call reaches it."""
    return Docker(daemon or daemons.lanes())


def container_argv(
    prof: profile.Profile, argv: list[str], network: str, name: str, run_id: str, engagement: str, lane: str = "", image: str | None = None, *, daemon: daemons.Daemon,
) -> list[str]:
    if not image:
        # The backend made the image ready before the call was claimed; a build here would land on whatever daemon built it.
        raise RunError(f"no image was made ready for {prof.data.get('id')!r}; the backend makes it ready before the call is claimed")
    cmd = daemon.argv(
        "run", "--rm", "--name", name,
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
    )
    for cap in prof.data.get("capabilities") or []:
        cmd += ["--cap-add", cap]
    # The binary is the entrypoint and argv[1:] its arguments: no shell parses them.
    return cmd + ["--entrypoint", prof.binary, image, *argv[1:]]


def _capture(cmd: list[str], name: str, timeout: int, *, kill: Callable[[str], object], env: dict[str, str] | None = None) -> subprocess.CompletedProcess[bytes]:
    """Run a container and read at most MAX_OUTPUT + 1 bytes of stdout and MAX_STDERR of stderr.

    A tool that writes more is killed as soon as it passes the limit, so a
    compromised or hostile tool cannot make Knight hold more than the caps in
    memory. The extra byte lets the caller see that stdout went over. `kill`
    kills the container by name on the daemon it runs on; rebuilding a kill
    from `cmd` would drop the daemon flag and reach the shell's daemon.
    """
    return daemons.bounded(cmd, timeout, (MAX_OUTPUT + 1, MAX_STDERR), lambda proc: kill(name), env)


def _container(cmd: list[str], name: str, timeout: int, *, kill: Callable[[str], object], env: dict[str, str] | None = None) -> subprocess.CompletedProcess[bytes]:
    try:
        return _capture(cmd, name, timeout, kill=kill, env=env)
    except subprocess.TimeoutExpired as exc:
        kill(name)
        raise RunError(f"tool did not finish in {timeout} seconds and was killed") from exc


class Docker:
    """Containers on one local Docker daemon, each tool behind a guard container of its own."""

    def __init__(self, daemon: daemons.Daemon) -> None:
        self.daemon = daemon

    def image(self, prof: profile.Profile) -> str:
        if "build" in prof.data:
            return images.ensure(prof.data["build"], daemon=self.daemon)
        return prof.data["image"]

    def guard_image(self) -> str:
        return guard.ensure_image(daemon=self.daemon)

    def lab_subnets(self) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        where = f"the Docker daemon {self.daemon.name} at {self.daemon.host}"
        try:
            proc = daemons.bounded(
                self.daemon.argv("network", "inspect", lab.NETWORK, "--format", "{{range .IPAM.Config}}{{.Subnet}} {{end}}"),
                NETWORK_SECONDS, (MAX_INFO + 1, MAX_INFO), lambda p: p.kill(), self.daemon.env(),
            )
        except subprocess.TimeoutExpired as exc:
            raise daemons.DaemonError(f"{where} did not answer: docker network inspect did not finish in {NETWORK_SECONDS} seconds") from exc
        except OSError as exc:
            raise daemons.DaemonError(f"{where} did not answer: {exc}") from exc
        said = daemons.reason(proc, "docker network inspect") if proc.returncode != 0 else ""
        # Only Docker's own words for a network it does not have mean no lab: anything else leaves a lab address
        # unplaced, and a lab address sent to the egress bridge would leave by the host's default route.
        if proc.returncode != 0 and NO_NETWORK.search(said):
            return []
        if proc.returncode != 0:
            raise daemons.DaemonError(f"{where} did not answer: {said}")
        if len(proc.stdout) > MAX_INFO:
            raise daemons.DaemonError(f"{where} answered docker network inspect with more than {MAX_INFO} bytes")
        found = []
        for word in proc.stdout.decode("utf-8", "replace").split():
            try:
                found.append(ipaddress.ip_network(word))
            except ValueError as exc:
                raise daemons.DaemonError(f"{where} gave the lab network a subnet Knight cannot read: {parse.clean(word)[:80]!r}") from exc
        return found

    def identity(self) -> dict[str, Any]:
        where = f"the Docker daemon {self.daemon.name} at {self.daemon.host}"
        try:
            proc = daemons.bounded(self.daemon.argv("info", "--format", "{{json .}}"), INFO_SECONDS, (MAX_INFO + 1, MAX_INFO), lambda p: p.kill(), self.daemon.env())
        except subprocess.TimeoutExpired as exc:
            raise daemons.DaemonError(f"{where} did not answer: docker info did not finish in {INFO_SECONDS} seconds") from exc
        if len(proc.stdout) > MAX_INFO:
            raise daemons.DaemonError(f"{where} answered docker info with more than {MAX_INFO} bytes")
        try:
            info = json.loads(proc.stdout) if proc.stdout.strip() else None
        except ValueError:
            info = None
        # With a format, docker info prints what it has and names an unreachable daemon in ServerErrors, maybe with exit 0.
        errors = info.get("ServerErrors") if isinstance(info, dict) else None
        if proc.returncode != 0 or errors:
            lines = proc.stderr.decode("utf-8", "replace").strip().splitlines()
            said = str(errors[0]) if isinstance(errors, list) and errors else lines[-1] if lines else ""
            # Control characters from a daemon's error never reach a record, the chain or the terminal.
            raise daemons.DaemonError(f"{where} did not answer: {parse.clean(said) or f'docker info exited with {proc.returncode}'}")
        if not isinstance(info, dict):
            raise daemons.DaemonError(f"{where} answered docker info with something other than a JSON object")
        found = info.get("ID")
        if not isinstance(found, str) or not DAEMON_ID.fullmatch(found):
            raise daemons.DaemonError(f"{where} reported an id Knight cannot record")
        return {"name": self.daemon.name, "host": self.daemon.host, "id": found, "rootless": daemons.rootless_from_info(info), "version": daemons.engine_version(info)}

    def _kill(self, name: str) -> None:
        # Best effort and bounded: the caller raises or reads what the tool left whatever came of it, and a daemon
        # that stalls here must not hold the call. Its reply is never read, so none of it is kept.
        try:
            subprocess.run(self.daemon.argv("kill", name), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=KILL_SECONDS, check=False, env=self.daemon.env())
        except (subprocess.TimeoutExpired, OSError):
            pass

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
        check_isolation(isolation)
        why = stopped(False) if stopped else None
        if why:
            return Outcome(stopped=why)
        name = name or f"knight-{secrets.token_hex(6)}"
        guard_name = f"{name}-guard"
        guard.start(
            isolation.allowed, isolation.network, guard_name, isolation.run_id, isolation.engagement, isolation.lane,
            port=isolation.port, image=isolation.guard_image, daemon=self.daemon, resolve=isolation.mode == RESOLVE,
        )
        try:
            # Starting the guard can take a while; a halt or a stop in that time still stops the tool.
            why = stopped(True) if stopped else None
            if why:
                return Outcome(stopped=why, guarded=True)
            cmd = container_argv(prof, argv, f"container:{guard_name}", name, isolation.run_id, isolation.engagement, isolation.lane, image, daemon=self.daemon)
            started = time.monotonic()
            try:
                proc = _container(cmd, name, timeout, kill=self._kill, env=self.daemon.env())
            finally:
                if ran:
                    ran()
        finally:
            try:
                guard.stop(guard_name, daemon=self.daemon)
            except guard.GuardError as exc:
                # The guard came up and the tool may have run, so the call fails on the harness's side; a refusal
                # would say nothing reached the network.
                raise RunError(str(exc)) from exc
        return Outcome(proc=proc, guarded=True, seconds=round(time.monotonic() - started, 3))

    def drop_guards(self, engagement: str) -> list[str]:
        return guard.drop_all(engagement, daemon=self.daemon)

    def kill(self, engagement: str, lane: str | None = None) -> list[str]:
        filters = ["--filter", f"label=knight.engagement={engagement}"]
        if lane is not None:
            filters += ["--filter", f"label=knight.lane={lane}"]
        where = f"the Docker daemon {self.daemon.name} at {self.daemon.host}"
        listing = daemons.running(self.daemon, *filters)
        killed: list[str] = []
        for _ in range(daemons.ROUNDS):
            told = [cid for cid in listing if cid not in killed]
            if not told:
                break
            # Every id listed, MAX_IDS to a docker kill; ids a failed kill named are in doubt until the daemon lists again.
            doubt: list[str] = []
            why = None
            for start in range(0, len(told), daemons.MAX_IDS):
                batch = told[start : start + daemons.MAX_IDS]
                # `--` ends the options, so even an id that got past the check could never be read as a flag.
                failed = daemons.failure(self.daemon, "kill", "--", *batch)
                if failed is None:
                    killed += batch
                else:
                    doubt += batch
                    why = why or failed
            if not doubt and not listing.more:
                return killed
            # A kill that failed, or a reply cut at the cap: the daemon is listed again. docker kill fails as a whole
            # when one id fails, and an id fails when its container exited meanwhile, so what the daemon lists now
            # decides; and the containers a cut reply left out show once those killed are gone.
            try:
                listing = daemons.running(self.daemon, *filters)
            except daemons.DaemonError as exc:
                if not doubt:
                    raise daemons.UnconfirmedError(f"{where} listed more running containers than Knight reads at once, and listing them again failed: {exc}", killed, []) from exc
                raise daemons.UnconfirmedError(f"{where} did not kill {', '.join(doubt)}: {why}; listing them again: {exc}", killed, doubt) from exc
            # While a listing is cut at the cap, an id missing from it may still run.
            still = [cid for cid in doubt if cid in listing or listing.more]
            if still:
                raise daemons.UnconfirmedError(f"{where} did not kill {', '.join(still)}: {why}", killed + [cid for cid in doubt if cid not in still], still)
            killed += doubt
        # Rounds spent, or nothing new listed: whatever the daemon still lists may run. An id listed again after its
        # kill counts only while the reply is cut; a second sweep a second later checks the others.
        left = (list(listing) if listing.more else [cid for cid in listing if cid not in killed])[: daemons.MAX_IDS]
        if not left:
            return killed
        raise daemons.UnconfirmedError(
            f"{where} still listed {', '.join(left)} after Knight listed and killed {daemons.ROUNDS} times",
            [cid for cid in killed if cid not in left], left,
        )
