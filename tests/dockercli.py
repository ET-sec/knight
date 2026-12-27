"""A docker command line with no Docker behind it, which picks a daemon for each command as the real one does.

Slice 3.2 names the daemon on every docker command Knight runs. A test of
that has to show what a command with no daemon flag would have reached, so
DockerCLI resolves each command the way docker/cli's resolveContextName
does: a `--host` flag, else `--context`, else DOCKER_HOST, else
DOCKER_CONTEXT, else the current context of the config folder, here
`current`. It reads the environment the command was given, or the
process's own when none was given, as the real command line would.

Each socket is an Engine that is up or down. An engine answers `info` with
its id, `ps -q` with the ids of its running containers that match every
label filter (with `-a` its created, exited and dead ones too, and a `status=`
filter keeps those of that state alone; with daemons.labelled's `--format`,
each id with its call id),
`kill`, `exec` and `rm -f` by id, and `context inspect` from
the contexts the test names. A command that reaches a socket no engine listens
on, or an engine that is down, gets the docker command line's own failure.
A docker command the fake does not know fails the test. Anything that is
not a docker command runs for real. `install` routes subprocess.run and
subprocess.Popen through it and puts a docker binary on PATH. `popen_from`
turns a test's own subprocess.run fake into the Popen a halt's bounded
reads reach.
"""

from __future__ import annotations

import io
import itertools
import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

import dockerargv

REAL_RUN = subprocess.run
REAL_POPEN = subprocess.Popen
REAL_WHICH = shutil.which
# The same trap as dockerinfo.REAL_POPEN: a first import under a stand-in, a class or a function, would keep it for good.
assert getattr(REAL_POPEN, "__module__", "") == "subprocess", "dockercli was first imported while a test had replaced subprocess.Popen; import it at the top"
DOCKER = "/usr/bin/docker"
_ids = itertools.count(0xC0FFEE000000)
# The docker ps format daemons.labelled reads: each container's id and its knight.call label.
CALL_FORMAT = '{{.ID}}={{.Label "knight.call"}}'


class Engine:
    """One Docker engine at one socket: its id, whether it answers, and its running containers by id with their labels.

    `kill_fails` and `exec_fails` are the error a `docker kill` or a `docker exec` ends with (exit 1), as a daemon whose
    signals are denied answers; with `kill_still_kills` the containers die anyway, as when one of them had exited. A
    kill naming an id that is not running kills the others and fails as a whole, as Docker's does. With `kill_lies`
    every kill exits 0 and the containers run on, as a daemon VM root controls may answer.
    """

    def __init__(
        self, host: str, engine_id: str, up: bool = True, kill_fails: str | None = None, kill_still_kills: bool = False, exec_fails: str | None = None, kill_lies: bool = False,
    ) -> None:
        self.host, self.id, self.up = host, engine_id, up
        self.kill_fails, self.kill_still_kills, self.exec_fails, self.kill_lies = kill_fails, kill_still_kills, exec_fails, kill_lies
        self.running: dict[str, dict[str, str]] = {}
        # Containers made by docker run or docker create and not yet started: docker ps lists them only with -a.
        self.created: dict[str, dict[str, str]] = {}
        # Containers whose first process ended and that nothing removed: docker ps lists them only with -a, a docker
        # kill names them as not running, and docker rm -f removes them.
        self.exited: dict[str, dict[str, str]] = {}
        # Containers the daemon could not fully remove: docker ps lists them only with -a, and docker rm -f removes them.
        self.dead: dict[str, dict[str, str]] = {}
        self.killed: list[str] = []
        self.removed: list[str] = []
        # Containers docker rm -f leaves in place, each with the error it ends with (exit 1), or None when it exits 0
        # anyway, as a daemon VM root controls may answer.
        self.rm_stuck: dict[str, str | None] = {}
        self.dropped: list[str] = []

    def start(self, **labels: str) -> str:
        """Start a container labelled `knight.<key>=<value>` for each keyword, and return its 12 character id."""
        cid = f"{next(_ids):012x}"
        self.running[cid] = {f"knight.{k}": v for k, v in labels.items()}
        return cid

    def create(self, **labels: str) -> str:
        """A container in the created state, labelled as `start` labels one, as docker run leaves it before it starts."""
        cid = f"{next(_ids):012x}"
        self.created[cid] = {f"knight.{k}": v for k, v in labels.items()}
        return cid

    def leave(self, **labels: str) -> str:
        """A container in the exited state, labelled as `start` labels one, as a tool's leaves when nothing removes it."""
        cid = f"{next(_ids):012x}"
        self.exited[cid] = {f"knight.{k}": v for k, v in labels.items()}
        return cid

    def die(self, **labels: str) -> str:
        """A container in the dead state, labelled as `start` labels one, as one the daemon could not fully remove."""
        cid = f"{next(_ids):012x}"
        self.dead[cid] = {f"knight.{k}": v for k, v in labels.items()}
        return cid

    def state(self, cid: str) -> str:
        """The state docker ps filters a container by: created, exited, dead or running."""
        return "created" if cid in self.created else "exited" if cid in self.exited else "dead" if cid in self.dead else "running"


class Process:
    """What Popen hands the bounded reader: a reply as two streams and an exit code.

    `waited` keeps the time limit the reader gave wait. Every docker command Knight reads through Popen has one, so a
    wait with none fails the test: a daemon that stalls there would hold the halt or the call for good.
    """

    def __init__(self, cmd: list[str], out: bytes, err: bytes, code: int) -> None:
        self.args = cmd
        self.stdout, self.stderr = io.BytesIO(out), io.BytesIO(err)
        self.code = code
        self.waited: float | None = None

    def wait(self, timeout: float | None = None) -> int:
        if timeout is None:
            pytest.fail(f"{self.args!r} was waited on with no time limit")
        self.waited = timeout
        return self.code

    def kill(self) -> None:
        pass


def popen_from(run: Any) -> Any:
    """A subprocess.Popen stand in that answers each docker command with what the subprocess.run fake `run` returns.

    A halt's docker ps, docker kill and docker exec are read through daemons.bounded, so they reach Popen; a test
    whose fake answers them through subprocess.run installs this beside it. Anything that is not a docker command
    runs for real.
    """

    def popen(cmd: Any, **kwargs: Any) -> Any:
        if Path(str(cmd[0])).name != "docker":
            return REAL_POPEN(cmd, **kwargs)
        done = run(list(cmd), capture_output=True, env=kwargs.get("env"))
        out, err = (x.encode() if isinstance(x, str) else (x or b"") for x in (done.stdout, getattr(done, "stderr", b"")))
        return Process(list(cmd), out, err, done.returncode)

    return popen


class DockerCLI:
    """The docker command line over a set of engines. `contexts` maps a context name to its socket."""

    def __init__(self, *engines: Engine, contexts: dict[str, str] | None = None, current: str = "default") -> None:
        self.engines = {e.host: e for e in engines}
        self.contexts = {"default": "unix:///var/run/docker.sock", **(contexts or {})}
        self.current = current
        # Every docker command with the environment it was given, None when it inherited the process's own.
        self.calls: list[tuple[list[str], dict[str, str] | None]] = []

    def install(self, monkeypatch: pytest.MonkeyPatch) -> DockerCLI:
        monkeypatch.setattr(shutil, "which", lambda name, *a, **k: DOCKER if name == "docker" else REAL_WHICH(name, *a, **k))
        monkeypatch.setattr(subprocess, "run", self.run)
        monkeypatch.setattr(subprocess, "Popen", self.popen)
        return self

    @property
    def argvs(self) -> list[list[str]]:
        return [cmd for cmd, _ in self.calls]

    def context(self, env: dict[str, str]) -> tuple[str, str]:
        """The context a command with no daemon flag reaches, and its socket: DOCKER_HOST, DOCKER_CONTEXT, then the config's."""
        if env.get("DOCKER_HOST"):
            return "default", env["DOCKER_HOST"]
        name = env.get("DOCKER_CONTEXT") or self.current
        return name, self.contexts[name]

    def reached(self, cmd: list[str], env: dict[str, str]) -> str:
        """The socket a docker command reaches, resolved as docker/cli resolves it."""
        prefix, _, _ = dockerargv.split(cmd)
        for flag in ("--host", "-H"):
            if flag in prefix:
                return prefix[prefix.index(flag) + 1]
        for flag in ("--context", "-c"):
            if flag in prefix:
                return self.contexts[prefix[prefix.index(flag) + 1]]
        return self.context(env)[1]

    def _answer(self, cmd: list[str], env: dict[str, str]) -> tuple[int, str, str]:
        _, sub, rest = dockerargv.split(cmd)
        if sub == "context" and rest[:1] == ["inspect"]:
            named = [a for a in rest[1:] if not a.startswith("-") and a != "{{json .}}"]
            name, host = (named[0], self.contexts[named[0]]) if named else self.context(env)
            return 0, json.dumps({"Name": name, "Metadata": {}, "Endpoints": {"docker": {"Host": host, "SkipTLSVerify": False}}}), ""
        host = self.reached(cmd, env)
        engine = self.engines.get(host)
        if engine is None or not engine.up:
            return 1, "", f"Cannot connect to the Docker daemon at {host}. Is the docker daemon running?\n"
        if sub == "info":
            return 0, json.dumps({"ID": engine.id, "ServerVersion": "28.5.1", "SecurityOptions": ["name=seccomp,profile=builtin"]}), ""
        if sub == "ps":
            filters = [rest[i + 1] for i, a in enumerate(rest) if a == "--filter"]
            wanted = [f.removeprefix("label=") for f in filters if not f.startswith("status=")]
            states = [f.removeprefix("status=") for f in filters if f.startswith("status=")]
            pool = {**engine.running, **engine.created, **engine.exited, **engine.dead} if "-a" in rest else dict(engine.running)
            if states:
                pool = {cid: labels for cid, labels in pool.items() if engine.state(cid) in states}
            # A container matches when it carries every label the filters name, as docker ps reads repeated filters.
            found = [cid for cid, labels in pool.items() if all(w in {f"{k}={v}" for k, v in labels.items()} for w in wanted)]
            if "--format" in rest:
                # The one format Knight asks for (daemons.labelled): each id with its knight.call label, empty for none.
                assert rest[rest.index("--format") + 1] == CALL_FORMAT, rest
                return 0, "".join(f"{cid}={pool[cid].get('knight.call', '')}\n" for cid in found), ""
            return 0, "".join(f"{cid}\n" for cid in found), ""
        if sub == "kill":
            named = [a for a in rest if a != "--"]
            if engine.kill_lies:
                return 0, "".join(f"{cid}\n" for cid in named), ""
            missing = [cid for cid in named if cid not in engine.running]
            if engine.kill_fails is None or engine.kill_still_kills:
                for cid in named:
                    labels = engine.running.pop(cid, None)
                    if labels is not None:
                        engine.killed.append(cid)
                        # A real docker kill removes a container built with --rm (a guard, a broker, the egress proxy) and
                        # leaves one built without it exited. A tool, a holder and a lookup run without --rm and each
                        # carries a knight.call; a container with no call id models a guard, broker or egress (--rm) or a
                        # legacy one the daemon removed, so it is gone. So a halt that kills a live call's tool or holder
                        # leaves it exited, which the halt's stopped pass then finds (dockercli models the daemon, not --rm per id).
                        if labels.get("knight.role") not in ("guard", "broker", "egress") and labels.get("knight.call"):
                            engine.exited[cid] = labels
            if engine.kill_fails is not None:
                return 1, "", f"{engine.kill_fails}\n"
            if missing:
                return 1, "", "".join(f"Error response from daemon: No such container: {cid}\n" for cid in missing)
            return 0, "", ""
        if sub == "rm" and rest[:1] == ["-f"]:
            named = [a for a in rest[1:] if a != "--"]
            missing = [cid for cid in named if cid not in engine.created and cid not in engine.running and cid not in engine.exited and cid not in engine.dead]
            for cid in named:
                if cid in engine.rm_stuck:
                    continue
                if any(pool.pop(cid, None) is not None for pool in (engine.created, engine.running, engine.exited, engine.dead)):
                    engine.removed.append(cid)
            stuck = [err for cid in named if (err := engine.rm_stuck.get(cid)) is not None]
            if missing or stuck:
                return 1, "", "".join(f"Error response from daemon: No such container: {cid}\n" for cid in missing) + "".join(f"{err}\n" for err in stuck)
            return 0, "".join(f"{cid}\n" for cid in named if cid not in missing), ""
        if sub == "exec":
            if engine.exec_fails is not None:
                return 1, "", f"{engine.exec_fails}\n"
            target = [a for a in rest if a != "--"][0]
            if target in engine.running and rest[-1] == "drop":
                engine.dropped.append(target)
            return 0, "", ""
        pytest.fail(f"the fake docker command line does not answer {cmd!r}")

    def run(self, cmd: Any, **kwargs: Any) -> Any:
        if Path(str(cmd[0])).name != "docker":
            return REAL_RUN(cmd, **kwargs)
        env = kwargs.get("env")
        self.calls.append((list(cmd), env))
        code, out, err = self._answer(list(cmd), os.environ if env is None else env)
        text = kwargs.get("text") or kwargs.get("encoding") or kwargs.get("errors")
        return subprocess.CompletedProcess(cmd, code, out if text else out.encode(), err if text else err.encode())

    def popen(self, cmd: Any, **kwargs: Any) -> Any:
        if Path(str(cmd[0])).name != "docker":
            return REAL_POPEN(cmd, **kwargs)
        env = kwargs.get("env")
        self.calls.append((list(cmd), env))
        code, out, err = self._answer(list(cmd), os.environ if env is None else env)
        return Process(list(cmd), out.encode(), err.encode(), code)
