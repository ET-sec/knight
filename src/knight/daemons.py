"""Which Docker daemon each docker command reaches, named on the command itself.

Every docker command Knight runs passes `--host <socket>` before its
subcommand, and this module is the only place that builds one
(scripts/check_repo.py refuses a docker command built anywhere else). The
docker command line would otherwise pick a daemon from the shell, through
DOCKER_HOST, DOCKER_CONTEXT or its config's current context, and a halt, a
lane stop or a timeout kill would reach whatever daemon that named, not the
one the call's containers run on (06-build-review).

Two daemons can be named:

- The lanes daemon runs the web, scout and osint lanes, their guards, the
  images they are built from and the lab. It is the docker context that
  `[docker] context` names in the operator's `$KNIGHT_HOME/knight.toml`,
  turned into its socket with `docker context inspect` once per call, so
  every command of one call reaches the same daemon. With no `[docker]`
  table the docker command line's current context is read the same way,
  as a docker command typed in that shell would pick it, and doctor warns.
- knight-re, the VM artifact calls run in (decision 0020), is never
  configured: its socket is the one Lima forwards into the instance folder
  under the LIMA_HOME confine.py reads.

`--host` and not `--context`: knight-re's commands carry a DOCKER_CONFIG
with one placeholder auth and nothing else (decision 0020 point 4), which
has no context store, so `--context knight-re` could not resolve there;
`--host` also beats DOCKER_HOST and DOCKER_CONTEXT, and a socket is
something a halt can still dial after knight.toml changes. Only `unix://`
sockets are accepted, so a lane never reaches a daemon on another machine.

The lanes daemon's commands run with the shell's environment minus every
DOCKER_, BUILDX_, BUILDKIT_ and COMPOSE_ variable but DOCKER_CONFIG, which
holds the operator's context store and the compose and buildx plugins.
COMPOSE_PROFILES=injection would otherwise start the lab's hostile services
on a plain `knight lab up`, and BUILDX_BUILDER would send builds to another
builder. knight-re's commands run with confine.docker_env() alone.

`running` is the one `docker ps` a halt, a lane stop and a guard drop read:
a daemon that does not answer raises instead of listing nothing, and only
words shaped like a container id come back, whatever the daemon printed.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tomllib
from dataclasses import dataclass
from pathlib import Path

from knight import confine, parse, passkey

KNIGHT_RE = confine.NAME
# Docker's own rule for a context name (docker/cli, cli/context/store/store.go).
CONTEXT_NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.+-]+")
KEYS = ("context",)
# Read by the docker command line, buildx and compose to pick a daemon, a builder, an API version or more services.
SCRUBBED = ("DOCKER_", "BUILDX_", "BUILDKIT_", "COMPOSE_")
KEPT = frozenset({"DOCKER_CONFIG"})
INSPECT_SECONDS = 10
PS_SECONDS = 10
# A container id as `docker ps -q` prints it (12 hexadecimal characters) up to the full 64.
CONTAINER_ID = re.compile(r"[0-9a-f]{12,64}")


class DaemonError(Exception):
    """No usable Docker daemon is named for this work, or the docker command line is missing."""


@dataclass(frozen=True)
class Daemon:
    """One Docker daemon, by the name Knight knows it by and the local socket every command to it names."""

    name: str  # the docker context's name, or "knight-re"
    host: str  # a unix:// socket, the only endpoint form Knight accepts

    def __post_init__(self) -> None:
        if not self.host.startswith("unix://") or self.host == "unix://":
            raise DaemonError(f"docker context {self.name!r} is not a unix:// socket; Knight reaches only local daemons")

    def argv(self, *args: str) -> list[str]:
        """The docker binary, this daemon's `--host`, then the subcommand and its arguments: the flag always comes first."""
        return [docker(), "--host", self.host, *args]

    def env(self) -> dict[str, str]:
        """The environment every command to this daemon runs with; the shell's Docker variables never reach one."""
        if self.name == KNIGHT_RE:
            return confine.docker_env()
        return lanes_env()


def docker() -> str:
    """The docker command line, looked up on PATH for each command, so a test's PATH and a moved binary both hold."""
    path = shutil.which("docker")
    if path is None:
        raise DaemonError("`docker` is not on PATH; install Docker or start Docker Desktop, then run knight doctor")
    return path


def lanes_env() -> dict[str, str]:
    """The shell's environment without the variables that would pick another daemon, builder or set of services."""
    return {k: v for k, v in os.environ.items() if k in KEPT or not k.startswith(SCRUBBED)}


def config_path() -> Path:
    """The operator's settings file, the same one passkey.py reads the setup mode from (docs/passkeys.md)."""
    return passkey.home() / "knight.toml"


def context_name(path: Path | None = None) -> str | None:
    """The docker context `[docker] context` names, or None when the file or the key is not there.

    Unknown keys are refused, never ignored, so a misspelt setting never falls back to the shell's choice.
    """
    path = path or config_path()
    if not path.exists():
        return None
    try:
        doc = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise DaemonError(f"cannot read {path}: {exc}") from exc
    if "docker" not in doc:
        return None
    table = doc["docker"]
    if not isinstance(table, dict):
        raise DaemonError(f"{path} [docker] must be a table holding context, not {table!r}")
    unknown = sorted(set(table) - set(KEYS))
    if unknown:
        raise DaemonError(f"{path} [docker] holds unknown keys {unknown}; it takes {list(KEYS)}")
    if "context" not in table:
        return None
    value = table["context"]
    if not isinstance(value, str) or not CONTEXT_NAME.fullmatch(value):
        raise DaemonError(f"{path} [docker] context must be a docker context name (letters, digits and . _ + -), not {value!r}")
    return value


def lanes(path: Path | None = None) -> Daemon:
    """The daemon the lanes, their guards, image builds and the lab use, resolved to its socket now.

    A named context is read from the operator's context store with no Docker variable in the way. With none
    named, the docker command line's current context is read with the shell's own environment, as a docker
    command typed there would pick it, and doctor warns: a first run needs no settings file (decision 0006
    wants a report in about 15 minutes).
    """
    path = path or config_path()
    name = context_name(path)
    if name is None:
        return _inspect(None, dict(os.environ), f"{path} names no [docker] context, and the docker command line's current context cannot be read")
    return _inspect(name, lanes_env(), f"cannot read docker context {name!r} named in {path}")


def _inspect(name: str | None, env: dict[str, str], failure: str) -> Daemon:
    # No daemon is asked: context inspect reads the context store and DOCKER_HOST, nothing else.
    argv = [docker(), "context", "inspect", *([name] if name else []), "--format", "{{json .}}"]
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=INSPECT_SECONDS, check=False, env=env)
    except subprocess.TimeoutExpired as exc:
        raise DaemonError(f"{failure}: docker context inspect did not finish in {INSPECT_SECONDS} seconds") from exc
    if proc.returncode != 0:
        lines = proc.stderr.strip().splitlines() or ["no reason given"]
        raise DaemonError(f"{failure}: {lines[-1][-300:]}")
    try:
        doc = json.loads(proc.stdout)
        found, host = doc["Name"], doc["Endpoints"]["docker"]["Host"]
    except (ValueError, KeyError, TypeError) as exc:
        raise DaemonError(f"{failure}: docker context inspect printed no context") from exc
    if not isinstance(found, str) or not CONTEXT_NAME.fullmatch(found) or name not in (None, found):
        raise DaemonError(f"{failure}: docker context inspect named {found!r}")
    if not isinstance(host, str):
        host = ""
    return Daemon(found, host)


def rootless_from_info(info: object) -> bool:
    """Whether a `docker info --format {{json .}}` reply says its daemon runs rootless: the one reading doctor and the run loop share.

    Only Docker's own `name=rootless` entry counts, so a seccomp profile whose path happens to say rootless never
    passes a rootful daemon off as rootless. It is the daemon's own word: a daemon VM root controls can say anything
    (decision 0020), so this reads what the daemon reports, never what it is.
    """
    options = info.get("SecurityOptions") if isinstance(info, dict) else None
    return isinstance(options, list) and any(isinstance(o, str) and "name=rootless" in o.split(",") for o in options)


def running(daemon: Daemon, *filters: str) -> list[str]:
    """The ids of the running containers on `daemon` that `filters` match, from one `docker ps -q`.

    Raises DaemonError when the daemon does not answer, so a daemon that is down never reads as one with nothing
    running. Only words shaped like a container id are kept: a daemon VM root controls can answer `--signal=0`, and
    an id handed on to `docker kill` or `docker exec` must never read as a flag (decision 0020).
    """
    where = f"the Docker daemon {daemon.name} at {daemon.host}"
    try:
        proc = subprocess.run(daemon.argv("ps", "-q", *filters), capture_output=True, text=True, errors="replace", timeout=PS_SECONDS, check=False, env=daemon.env())
    except subprocess.TimeoutExpired as exc:
        raise DaemonError(f"{where} did not answer: docker ps did not finish in {PS_SECONDS} seconds") from exc
    except OSError as exc:
        raise DaemonError(f"{where} did not answer: {exc}") from exc
    if proc.returncode != 0:
        lines = proc.stderr.strip().splitlines()
        # Control characters from a daemon's error never reach a record, the chain or the terminal.
        raise DaemonError(f"{where} did not answer: {(parse.clean(lines[-1]) if lines else None) or f'docker ps exited with {proc.returncode}'}")
    return [word for word in proc.stdout.split() if CONTAINER_ID.fullmatch(word)]


def knight_re() -> Daemon | None:
    """knight-re's daemon, at the socket Lima forwards into its instance folder, or None when that socket is not there."""
    sock = confine.lima_home() / KNIGHT_RE / "sock" / "docker.sock"
    return Daemon(KNIGHT_RE, f"unix://{sock}") if sock.exists() else None
