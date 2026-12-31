"""Which Docker daemon each docker command reaches, named on the command itself.

Every docker command Knight runs passes `--host <socket>` before its
subcommand, and this module is the only place that builds one
(scripts/check_repo.py refuses a docker command built anywhere else). The
docker command line would otherwise pick a daemon from the shell, through
DOCKER_HOST, DOCKER_CONTEXT or its config's current context, and a halt, a
lane stop or a timeout kill would reach whatever daemon that named, not the
one the call's containers run on (06-build-review).

Three daemons can be named:

- The lanes daemon runs the web, scout and osint lanes, their guards, the
  images they are built from and the lab. It is the docker context that
  `[docker] context` names in the operator's `$KNIGHT_HOME/knight.toml`,
  turned into its socket with `docker context inspect` once per call, so
  every command of one call reaches the same daemon. With no `[docker]`
  table the docker command line's current context is read the same way,
  as a docker command typed in that shell would pick it, and doctor warns.
- knight-re, the VM artifact calls run in (decision 0020), is never
  configured: its socket is the one Lima forwards into the instance folder
  under the LIMA_HOME confine.py reads. A daemon is knight-re by that socket,
  however a context spells its path, and not only by its name: a lanes
  context that reaches it (Lima's docker template suggests one named
  lima-knight-re) is refused, since the lanes, their images and the lab
  never run there, and any Daemon at that socket gets knight-re's
  environment and no image build.
- knight-net, the VM a web call, and an identity call of exploit class,
  runs in when its engagement's signed scope names it (decision 0020, as
  amended), is never configured either: its
  socket is the one Lima forwards into knight-net's instance folder under the
  same LIMA_HOME, and it is known by that socket as knight-re is by its own.
  Any Daemon there gets the same placeholder environment, no image is built
  there (its images come from `knight net images export` on the lanes daemon
  and are loaded by sandbox/vm/knight-net.sh build), and a lanes context that
  reaches it is refused. A halt and a reconcile sweep it when its socket is
  there, and drop its guards, since its calls run guards.

`--host` and not `--context`: knight-re's and knight-net's commands carry a DOCKER_CONFIG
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
builder. knight-re's and knight-net's commands run with confine.docker_env() alone.

`running` is the one `docker ps` a halt, a lane stop and a guard drop read:
a daemon that does not answer raises instead of listing nothing, and only
words shaped like a container id come back, whatever the daemon printed. It
and `failure`, which runs each kill and guard drop, read the docker command
line through `bounded`, which stops it as soon as either stream passes its
cap, so a reply from a daemon VM root controls costs Knight's own process
bounded memory and the halt bounded time. The docker command line itself
still decodes the whole reply it is sent (docs/runtime.md, residual risks).
A reply cut at the cap is acted on, never dropped: `Listed.more` says the
daemon may list more, and a kill lists again for them, up to ROUNDS times.
A kill or a guard drop the daemon does not confirm raises UnconfirmedError,
naming what it still lists.
"""

from __future__ import annotations

import fcntl
import io
import ipaddress
import json
import os
import re
import select
import selectors
import shutil
import signal
import stat
import subprocess
import threading
import time
import tomllib
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any

from knight import confine, layout, parse, paths
from knight import failure as failures

KNIGHT_RE = confine.NAME
KNIGHT_NET = confine.NET
# The role of a daemon that is neither VM's: the lanes daemon, or any other one a chain recorded (role).
LANES = "lanes"
# The one lane a signed scope may send to knight-net whatever its class (planned_role).
WEB = "web"
# The one lane whose calls run on knight-re, whatever the scope names, and nothing else runs there (planned_role).
RE = "re"
# The lane whose exploit class work a signed scope that names knight-net sends there too (planned_role).
IDENTITY = "identity"
EXPLOIT = "exploit"
# The lane and the tool whose calls record traffic, each on the sensor it names (planned_daemon).
CAPTURE = "capture"
CAPTURE_TOOL = "tshark"
# The bundled lab as its compose file makes it: the network, the compose project and the project's own word for the
# network. lab.py holds the first two and imports this module, so tests/test_daemons.py holds the three to it and to
# lab/compose.yaml.
LAB_NETWORK = "knight-lab"
LAB_PROJECT = "knight-lab"
LAB_KEY = "lab"
# What a capture sensor's daemon is asked about that network, one JSON list of seven fields.
LAB_FORMAT = ("[{{json .Name}},{{json .Id}},{{json .Driver}},{{json .Internal}},{{json .Labels}},{{json .Options}},"
              "{{json .IPAM.Config}}]")
NETWORK_ID = re.compile(r"[0-9a-f]{64}")
# Where Linux lists this machine's network interfaces; a bridge has a folder of that name in its own.
HOST_LINKS = Path("/sys/class/net")
# Packet capture is proven in the bundled lab before it runs anywhere else, and no setting, flag, scope field or
# environment variable says otherwise: only a change of this code does.
LAB_ALONE = ("packet capture runs in the bundled practice lab alone for now, since it has not been proven anywhere else, "
             "and the capture sensor {name!r} is refused: {why}")
# Docker's own rule for a context name (docker/cli, cli/context/store/store.go).
CONTEXT_NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.+-]+")
KEYS = ("context",)
# Read by the docker command line, buildx and compose to pick a daemon, a builder, an API version or more services.
SCRUBBED = ("DOCKER_", "BUILDX_", "BUILDKIT_", "COMPOSE_")
KEPT = frozenset({"DOCKER_CONFIG"})
INSPECT_SECONDS = 10
PS_SECONDS = 10
# The most of a docker ps reply Knight reads, about 5,000 ids as `docker ps -q` prints them: a daemon VM root controls
# can list any number. Past it the docker command line is stopped and what was read is still acted on.
MAX_PS = 64 * 1024
# The most ids one docker kill names, so its own reply, which echoes each id, stays well under MAX_REPLY.
MAX_IDS = 256
# The most a kill or a guard drop may print on either stream, and a docker ps on its error stream, before Knight
# stops reading it: a daemon's error for each of MAX_IDS containers fits.
MAX_REPLY = 64 * 1024
# How many times a kill lists and kills, for containers a reply cut at MAX_PS left out: some 20,000 containers on a
# daemon that answers, and a bounded time on one that lists without end.
ROUNDS = 4
# A container id as `docker ps -q` prints it (12 hexadecimal characters) up to the full 64.
CONTAINER_ID = re.compile(r"[0-9a-f]{12,64}")
# A call id as run.execute mints one, secrets.token_hex(16): it goes into container names and labels, and names a lease file.
CALL_ID = re.compile(r"[0-9a-f]{32}")
# The oldest Docker Engine whose internal networks forward no DNS from the host (CVE-2024-29018, fixed in 25.0.5 and 26).
MOBY_FLOOR = 26
# Docker Engine has numbered its releases by year and month since 17.03, in March 2017. A Docker compatible engine
# that reports a smaller major in docker info is another product: Podman reports its own version there.
DOCKER_CALENDAR = 17
# A server version as docker info reports one; anything else from a daemon is not kept.
ENGINE_VERSION = re.compile(r"[0-9A-Za-z.+~-]{1,64}")
# What Backend.identity keeps of the runtimes a daemon registers (runtimes_from_info): at most this many, each named
# as a runtime name in daemon.json can be, with at most this many arguments.
MAX_RUNTIMES = 16
MAX_RUNTIME_ARGS = 32
RUNTIME_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,63}")
# runsc flags that undo what the gvisor class promises: cgroup limits ignored, the host's sockets reachable, a call's
# own flags let through. --network=host and every TESTONLY flag are refused too (_unsafe_runsc_flag).
RUNSC_UNSAFE = ("ignore-cgroups", "host-uds", "allow-flag-override")
# A line in which a daemon refuses to give a network IPv6, so the network is made IPv4 only: no IPv6 address pool to give
# it (a daemon or runner whose default address pools are IPv4 only), or IPv6 that cannot be turned on, is not supported
# or is off. `knight lab up` (lab.up) and knight-egress (guard.ensure_egress_network) fall back on these words alone; any
# other failure, one that names IPv6 included, fails as itself. Only these captured wordings fall back: Docker Desktop's
# words in its IPv4 only mode were never captured (docs/engineering/known-gaps.md).
IPV6_REFUSED = re.compile(
    r"non-overlapping IPv6 address pool"
    r"|\b(?:cannot|could not|unable to|failed to) enable IPv6\b"
    r"|\bIPv6 is (?:not supported|not enabled|not available|disabled)\b",
    re.IGNORECASE,
)
VM_UNAVAILABLE = "isolation vm unavailable: Knight runs no virtual machine backend yet, so a call that needs one is refused and never run under a weaker class"
GVISOR_UNAVAILABLE = "isolation gvisor unavailable"


class DaemonError(Exception):
    """No usable Docker daemon is named for this work, or the docker command line is missing."""


class DaemonTimeout(DaemonError):
    """A daemon did not answer within Knight's time limit: slow or stalled, so a halt asks no more of it in that sweep."""


class Listed(list):
    """The container ids one docker ps listed, and `more`: its reply ran past MAX_PS bytes, or `held`: a process the docker
    command line left held its output, so the reply was read in part; either way the daemon may
    run others."""

    def __init__(self, ids: list[str], more: bool = False, held: bool = False) -> None:
        super().__init__(ids)
        self.more, self.held = more, held


class Labelled(Listed):
    """The container ids one docker ps -a listed, each with its knight.call label in `calls` ("" for none or a malformed one)."""

    def __init__(self, calls: dict[str, str], more: bool = False, held: bool = False) -> None:
        super().__init__(list(calls), more, held)
        self.calls = calls


def cut(listing: Listed, what: str) -> str:
    """Why `listing` may leave out some `what`, in Knight's words: its reply was held, or it ran past MAX_PS bytes."""
    if listing.held:
        return f"left a process holding the output of docker ps, so Knight read its listing of {what} in part"
    return f"listed more {what} than the {MAX_PS} bytes of docker ps Knight reads"


class UnconfirmedError(DaemonError):
    """A daemon answered, but Knight could not confirm it killed the containers or dropped the guards it was told to."""

    def __init__(self, message: str, done: list[str], left: list[str]) -> None:
        super().__init__(message)
        # `done`: the ids confirmed killed or dropped; `left`: the ones the daemon still lists, or could not be asked about.
        self.done, self.left = done, left


@dataclass(frozen=True)
class Daemon:
    """One Docker daemon, by the name Knight knows it by and the local socket every command to it names."""

    name: str  # the docker context's name, "knight-re" or "knight-net"
    host: str  # a unix:// socket, the only endpoint form Knight accepts

    def __post_init__(self) -> None:
        if not self.host.startswith("unix://") or self.host == "unix://":
            raise DaemonError(f"docker context {self.name!r} is not a unix:// socket; Knight reaches only local daemons")

    def argv(self, *args: str) -> list[str]:
        """The docker binary, this daemon's `--host`, then the subcommand and its arguments: the flag always comes first."""
        return [docker(), "--host", self.host, *args]

    @property
    def on_knight_re(self) -> bool:
        """Whether this is knight-re's daemon, by its name or by its socket, asked each time since the socket comes and goes."""
        return self.name == KNIGHT_RE or is_knight_re(self.host)

    @property
    def on_knight_net(self) -> bool:
        """Whether this is knight-net's daemon, by its name or by its socket, asked each time as on_knight_re is."""
        return self.name == KNIGHT_NET or is_knight_net(self.host)

    def env(self) -> dict[str, str]:
        """The environment every command to this daemon runs with; the shell's Docker variables never reach one."""
        if self.on_knight_re or self.on_knight_net:
            # Keyed on the socket too: a daemon VM root controls never gets the operator's DOCKER_CONFIG, whatever named it.
            return confine.docker_env()
        return lanes_env()


def role(daemon: Daemon) -> str:
    """Which of Knight's three daemons `daemon` is: "knight-net", "knight-re" or "lanes".

    By socket first, so a daemon at a VM's socket is that VM's whatever named it, then by name. Every daemon that is
    neither VM's reads "lanes", the lanes daemon or any other one a chain recorded.
    """
    if is_knight_net(daemon.host):
        return KNIGHT_NET
    if is_knight_re(daemon.host):
        return KNIGHT_RE
    if daemon.name in (KNIGHT_NET, KNIGHT_RE):
        return daemon.name
    return LANES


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
    """The operator's settings file, the same one passkey.py reads the setup mode from (docs/passkeys.md).

    A halt's sweep reads the docker context from it and never raises, so it takes the home as the kill switch does
    (paths.py `home`, strict=False): the pinned folder whatever the environment names. Every other caller shares this
    read, so knight run, knight lab, image builds and the doctor rows take the docker settings from the pinned folder,
    or from the named one when the anchor cannot be trusted, and none of them is refused here.
    """
    return paths.home(strict=False) / "knight.toml"


def _settings(path: Path) -> str:
    """The settings file's text, opened without waiting and read only when it is an ordinary file, through a link or not:
    a halt's sweep reads it before its first kill, and a named pipe at that name would hold the kill for ever."""
    with open(path, encoding="utf-8", opener=lambda name, _: os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)) as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            raise DaemonError(f"cannot read {path}: it is not an ordinary file")
        return fh.read()


def context_name(path: Path | None = None) -> str | None:
    """The docker context `[docker] context` names, or None when the file or the key is not there.

    Unknown keys are refused, never ignored, so a misspelt setting never falls back to the shell's choice.
    """
    path = path or config_path()
    if not path.exists():
        return None
    try:
        doc = tomllib.loads(_settings(path))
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
        found = _inspect(None, dict(os.environ), f"{path} names no [docker] context, and the docker command line's current context cannot be read")
    else:
        found = _inspect(name, lanes_env(), f"cannot read docker context {name!r} named in {path}")
    if found.on_knight_re:
        raise DaemonError(f"docker context {found.name!r} reaches knight-re's daemon at {found.host}; the lanes, their images and the lab never run on knight-re (decision 0020), so name the lanes daemon's context in [docker] context in {path}")
    if found.on_knight_net:
        # knight-net is reached only through knight_net(), by the call routing and knight lab up --net, never as the lanes daemon.
        raise DaemonError(f"docker context {found.name!r} reaches knight-net's daemon at {found.host}; the lanes, their images and the lab never run on knight-net through a lanes context (decision 0020, as amended), so name the lanes daemon's context in [docker] context in {path}")
    return found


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


def userns_from_info(info: object) -> bool | None:
    """Whether a `docker info --format {{json .}}` reply says its daemon remaps containers into a user namespace
    (userns-remap): Docker's own `name=userns` entry, read as rootless_from_info reads `name=rootless`, the daemon's own
    word. None when the reply holds no list of security options to read, or an empty one, which says nothing either,
    so a caller that needs a no reads it as unsaid (run.relay_held)."""
    options = info.get("SecurityOptions") if isinstance(info, dict) else None
    if not isinstance(options, list) or not options:
        return None
    return any(isinstance(o, str) and "name=userns" in o.split(",") for o in options)


def runtimes_from_info(info: object) -> dict[str, dict[str, Any]]:
    """The runtimes a `docker info --format {{json .}}` reply registers: each name with its path and arguments.

    A daemon VM root controls answers here, so Knight keeps at most MAX_RUNTIMES runtimes, each with a name a
    daemon.json could give, and only a path and arguments already clean, never a cleaned copy that could pass for
    another value: a path or argument that is not reads None, and an argument list Knight cannot read whole reads None.
    """
    found = info.get("Runtimes") if isinstance(info, dict) else None
    if not isinstance(found, dict):
        return {}
    kept: dict[str, dict[str, Any]] = {}
    for name, entry in found.items():
        if len(kept) == MAX_RUNTIMES:
            break
        if not isinstance(name, str) or not RUNTIME_NAME.fullmatch(name):
            continue
        entry = entry if isinstance(entry, dict) else {}
        args = entry.get("runtimeArgs")
        if args is None:
            read: list[str | None] | None = []
        elif isinstance(args, list) and len(args) <= MAX_RUNTIME_ARGS:
            read = [_said(a) for a in args]
        else:
            read = None
        kept[name] = {"path": _said(entry.get("path")), "args": read}
    return kept


def _said(value: object) -> str | None:
    """A daemon's string as it gave it, when it is already clean and short enough to print; else None."""
    return value if isinstance(value, str) and parse.clean(value) == value else None


def runtime_refusal(ident: dict[str, Any], isolation: object) -> str | None:
    """Why the daemon `ident` describes (Backend.identity) cannot run a call of class `isolation`, or None when it can.

    runc needs no runtime entry. vm is unavailable: no backend runs one yet. gvisor needs a runsc runtime registered
    on a rootful daemon, since runsc does not run under a rootless one (gVisor issue 12575), and is refused on knight-net,
    known by its name or its socket, whatever it registers: knight-net registers no runsc. On knight-re's daemon,
    known by its name or its socket, the entry must be exactly the one knight-re provisions (confine.RUNSC): VM root
    can rewrite its daemon.json, and a denylist passes what it does not name. On any other daemon the entry's path must
    name a runsc binary and its arguments must hold no flag RUNSC_UNSAFE names, no host network and no TESTONLY flag.
    It is the daemon's own word, as rootless_from_info is: this reads what the daemon reports, never what it runs.
    """
    if isolation == "runc":
        return None
    if isolation == "vm":
        return VM_UNAVAILABLE
    if isolation != "gvisor":
        return f"isolation class {isolation!r} is not one Knight knows a runtime for"
    name, host = ident.get("name"), ident.get("host")
    if name == KNIGHT_NET or (isinstance(host, str) and is_knight_net(host)):
        # A runsc entry knight-net reports is drift or the guest's word: none is provisioned there.
        return f"{GVISOR_UNAVAILABLE}: knight-net registers no runsc (decision 0020, as amended)"
    where = f"the Docker daemon {name} at {host}"
    runtimes = ident.get("runtimes")
    entry = runtimes.get("runsc") if isinstance(runtimes, dict) else None
    if not isinstance(entry, dict):
        return f"{GVISOR_UNAVAILABLE}: {where} has no runsc runtime registered"
    path, args = entry.get("path"), entry.get("args")
    if name == KNIGHT_RE or (isinstance(host, str) and is_knight_re(host)):
        if path != confine.RUNSC["path"] or args != confine.RUNSC["runtimeArgs"]:
            return (
                f"{GVISOR_UNAVAILABLE}: knight-re's daemon registers runsc at {path!r} with {args!r}, "
                f"not exactly {confine.RUNSC['path']!r} with {confine.RUNSC['runtimeArgs']!r}"
            )
    else:
        if not isinstance(path, str) or path.rsplit("/", 1)[-1] != "runsc":
            return f"{GVISOR_UNAVAILABLE}: {where} registers runsc at {path!r}, which is not a runsc binary"
        if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
            return f"{GVISOR_UNAVAILABLE}: {where} runs runsc with arguments Knight cannot read"
        for at, arg in enumerate(args):
            flag = _unsafe_runsc_flag(arg, args[at + 1] if at + 1 < len(args) else None)
            if flag:
                return f"{GVISOR_UNAVAILABLE}: {where} runs runsc with {flag}, which undoes what the gvisor class promises"
    if ident.get("rootless") is not False:
        return f"{GVISOR_UNAVAILABLE}: {where} does not report a rootful daemon, and runsc does not run under a rootless one (gVisor issue 12575)"
    return None


def _unsafe_runsc_flag(arg: str, after: str | None) -> str | None:
    """The flag as the daemon spelt it when `arg` is one the gvisor class cannot run with, else None.

    runsc's flag parser takes one dash or two and a value after `=` or as the next argument, so each spelling is read.
    """
    if not arg.startswith("-"):
        return None
    flag, eq, value = arg.lstrip("-").partition("=")
    if flag in RUNSC_UNSAFE or flag.upper().startswith("TESTONLY"):
        return arg
    if flag == "network":
        value = value if eq else (after or "")
        if value == "host":
            return arg if eq else f"{arg} {value}"
    return None


def engine_version(info: object) -> str | None:
    """The ServerVersion a `docker info --format {{json .}}` reply gives, or None when it gives none Knight would print."""
    found = info.get("ServerVersion") if isinstance(info, dict) else None
    return found if isinstance(found, str) and ENGINE_VERSION.fullmatch(found) else None


def engine_major(version: object) -> int | None:
    """The major number of a Docker Engine version, the one reading doctor and the run loop share; None when there is none."""
    found = re.match(r"(\d+)\.", version) if isinstance(version, str) else None
    return int(found.group(1)) if found else None


def is_docker_engine(version: object) -> bool:
    """Whether a docker info ServerVersion is Docker Engine's own: a year and month version, 17 or later.

    Podman answers docker info through its Docker compatible interface with its own version, 5.x today, so a smaller
    major is another engine. Knight's guarded lookup needs Docker's embedded resolver at 127.0.0.11, which only
    Docker Engine runs, so upgrading such an engine fixes nothing; doctor and the run loop say so in its own words.
    """
    major = engine_major(version)
    return major is not None and major >= DOCKER_CALENDAR


# Writes a process's stdin from a thread of its own until the event is set, which bounded does once the process ends.
Feed = Callable[[IO[bytes], threading.Event], None]

# How long bounded waits for a feed to stop once its process ended. The process's end closes the pipe's far side, so a
# feed blocked on a write fails at once; the bound keeps a feed that ignores its event from holding the call.
FEED_JOIN_SECONDS = 5


def _fed(feed: Feed, pipe: IO[bytes], ended: threading.Event) -> None:
    """Run `feed` into `pipe`, then close the pipe. A pipe the process closed is its own business, never the call's."""
    try:
        feed(pipe, ended)
    except (OSError, ValueError):
        # BrokenPipeError, or a write to a pipe already closed: the process stopped reading, so its exit says what came of it.
        pass
    finally:
        try:
            pipe.close()
        except (OSError, ValueError):
            pass


# The most one read of a handed stdout gives its consumer, the size of the buffer's own reads below.
HAND_CHUNK = 65536

# How long bounded waits, once its process exited, for the process's stdout and stderr to reach their end.
# The end comes when every process holding a pipe's write side has closed it. Once the docker command line has
# exited, what is left in a pipe is at most one pipe buffer, read in milliseconds, so a healthy command never comes near
# the bound; a child the command left behind (a CLI plugin, a hook) can hold a pipe open for good, and past the bound
# bounded tells its readers to stop, each closes its own pipe, and StreamsHeld is raised.
READER_END_SECONDS = 10

# How often a reader looks at its stop event while its pipe gives nothing.
READ_SLICE_SECONDS = 0.2

# bounded's own clock, taken when the module loads: a test that moves time.monotonic for the code it drives (lab.py's
# healthcheck count) never has its clock read by the reader bound beside it.
_clock = time.monotonic


class StreamsHeld(DaemonError):
    """A command exited, but a pipe of its own stayed open past READER_END_SECONDS, or a consumer of its stdout ran past
    the seconds its timeout had left: bounded told its readers to stop. `stdout` and `stderr` hold what each gave before that,
    an incomplete stream that must never be parsed as whole; `held` names the pipes that never reached their end, and
    `consumer` says a consumer was still running.

    A DaemonError, so a docker command of Knight's own that catches one reads it as a daemon that did not answer
    cleanly; a tool's call turns it into its own record (container._container, run.py's output_held).
    """

    # Docker's record of a tool's container, when the call that raised this read one (container.Docker.run): Any, since
    # container.MemoryRecord lives in a module that imports this one.
    memory: Any = None

    def __init__(self, cmd: list[str], returncode: int, stdout: bytes, stderr: bytes, held: tuple[str, ...], consumer: bool) -> None:
        self.cmd, self.returncode, self.stdout, self.stderr, self.held, self.consumer = cmd, returncode, stdout, stderr, held, consumer
        said = []
        if held:
            said.append(f"its {' and '.join(held)} stayed open {READER_END_SECONDS} seconds after, held by another process")
        if consumer:
            said.append("the reader of its output was still running when its time was spent")
        # What happened after the exit, which each caller puts after its own name for the command.
        self.why = f"{'; and '.join(said)}; Knight stopped reading, so what it wrote was read in part"
        super().__init__(f"the command exited with {returncode}, but {self.why}")


class OwnedPipe:
    """One pipe of a process, for the one thread that reads it: that thread alone reads it and that
    thread alone closes it, so no thread ever closes a descriptor another may still read, and no read ever lands on a
    number the kernel gave to the next pipe or socket. Each read waits on the descriptor at most READ_SLICE_SECONDS at
    a time and gives the end of the stream once the pipe ends or `stop` is set, so the reader sees a stop within one
    slice; `ended` says the pipe itself gave its end. After `close` every read gives the end and touches nothing.

    A stream with no descriptor (a test's stand-in) cannot be held open by another process and is read as it is.
    """

    def __init__(self, stream: Any, stop: threading.Event) -> None:
        self._stream, self._stop = stream, stop
        self._closed = False
        self._poll: Any = None
        self.ended = False
        # When the reader began a wait on the pipe that has not yet ended, or None while it is not waiting: a reader busy
        # with work of its own (a consumer inside a model exchange, or sealing a member) is never waiting (held).
        self.waiting_since: float | None = None
        try:
            self._fd: int | None = stream.fileno()
        except (OSError, ValueError, io.UnsupportedOperation):
            self._fd = None

    def read(self, n: int | None = HAND_CHUNK) -> bytes:
        if self._closed:
            return b""
        size = HAND_CHUNK if n is None or n < 0 else n
        if self._fd is None:
            chunk: bytes = self._stream.read(size)
            self.ended = not chunk
            return chunk
        if self._poll is None:
            self._poll = select.poll()
            self._poll.register(self._fd, select.POLLIN)
        self.waiting_since = _clock()
        try:
            while not self.ended and not self._stop.is_set():
                if self._poll.poll(READ_SLICE_SECONDS * 1000):
                    chunk = os.read(self._fd, size)
                    self.ended = not chunk
                    return chunk
            return b""
        finally:
            self.waiting_since = None

    def held(self) -> bool:
        """Whether another process holds the pipe: it has not ended, and its reader has waited on it a whole slice with
        nothing arriving. Once a command exited, what it left in a pipe is there at once, so only a holder makes a wait
        that long."""
        since = self.waiting_since
        return not self.ended and since is not None and _clock() - since >= READ_SLICE_SECONDS

    def close(self) -> None:
        """Close the pipe; called by its reader alone, once it has read its last."""
        if self._closed:
            return
        self._closed = True
        try:
            self._stream.close()
        except (OSError, ValueError):
            pass


class Handed:
    """A process's stdout as bounded hands it to a consumer: reads of at most HAND_CHUNK bytes, and never more than
    `limit` bytes in all.

    `seen` counts every byte read from the pipe, handed or dropped, so a caller tells a stream over its cap from one at
    it as it does from the buffer's length. Once the pipe gives a byte past `limit`, `cut` is called, as the buffer's
    reader calls `over`, and the consumer reads the end of the stream; drain reads and drops whatever the consumer
    left, so the process can finish.
    """

    def __init__(self, stream: Any, limit: int, cut: Callable[[], None]) -> None:
        self._stream, self._limit, self._cut = stream, limit, cut
        self.seen = 0
        self._handed = 0
        self._over = False

    def _pull(self, n: int) -> bytes:
        chunk: bytes = self._stream.read(n)
        self.seen += len(chunk)
        if self.seen > self._limit and not self._over:
            self._over = True
            self._cut()
        return chunk

    def read(self, n: int = -1) -> bytes:
        if self._over:
            return b""
        room = self._limit - self._handed
        if room <= 0:
            # At the limit: one more byte from the pipe means the stream is over it, and the consumer reads its end.
            self._pull(HAND_CHUNK)
            return b""
        chunk = self._pull(min(HAND_CHUNK if n is None or n < 0 else n, HAND_CHUNK, room))
        if self._over:
            return b""
        self._handed += len(chunk)
        return chunk

    def drain(self) -> None:
        """Read and drop the rest of the pipe, still counting it and still cutting at the limit."""
        while self._pull(HAND_CHUNK):
            pass


# Reads a process's stdout as it arrives, in place of the buffer bounded keeps (bounded's `consume`).
Consumer = Callable[[Handed], None]


def hand(stream: Any, limit: int, cut: Callable[[], None], consume: Consumer) -> Handed:
    """Hand `stream` to `consume` (Handed), then read and drop whatever it left; returns the Handed it read."""
    handed = Handed(stream, limit, cut)
    try:
        consume(handed)
    finally:
        handed.drain()
    return handed


def bounded(
    cmd: list[str], timeout: float, limits: tuple[int, int], over: Callable[[Any], object], env: dict[str, str] | None, *, feed: Feed | None = None,
    consume: Consumer | None = None,
) -> subprocess.CompletedProcess[bytes]:
    """Run a docker command and keep at most limits[0] bytes of its stdout and limits[1] of its stderr.

    `over` is called once, with the process, as soon as either stream passes its limit, and must end the output:
    a tool container is killed by name, a docker command that starts none is killed itself. What comes after is
    read and dropped, so the command can finish. Past `timeout` the docker command line is killed and
    subprocess.TimeoutExpired raised.

    With `feed`, and only then, the process's stdin is a pipe, which `feed` writes from a thread of its own beside the
    two readers until the process ends or is killed: a wrapped tool's control header and heartbeats (container.py).
    The feed never reads stdout or stderr, and a pipe the process closed never fails the call. With no feed the
    process gets no stdin pipe, as every docker command but a wrapped tool's.

    With `consume`, stdout is handed to it as it arrives (hand), in reads of at most HAND_CHUNK bytes and at most
    limits[0] bytes in all, from the thread that would have filled the buffer; the result's stdout is then empty. The
    limit and `over` hold as they do for the buffer, whatever the consumer reads, and what it raises is raised here
    once the process has ended. With no consumer stdout is kept as before.

    Once the process exited, its pipes get READER_END_SECONDS to reach their end, and a consumer still working on what
    it read gets what the timeout had left. Past either, the readers are told to stop and StreamsHeld is raised with the
    exit code and what was read: a pipe that another process holds never holds the call. Each reader
    owns its pipe and closes it itself, so bounded never closes a descriptor a reader may still read.
    What a consumer raised is raised only when nothing was held.
    """
    started = _clock()
    if feed is None:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    else:
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    killed = threading.Event()
    ended = threading.Event()
    feeder = None if feed is None else threading.Thread(target=_fed, args=(feed, proc.stdin, ended), daemon=True)

    def cut() -> None:
        if not killed.is_set():
            killed.set()
            over(proc)

    def read(stream: OwnedPipe, limit: int, out: bytearray) -> None:
        try:
            while chunk := stream.read(HAND_CHUNK):
                room = limit - len(out)
                if room > 0:
                    out.extend(chunk[:room])
                if len(chunk) > room:
                    cut()
        finally:
            # The reader owns its pipe and closes it itself: bounded never closes either one.
            stream.close()

    raised: list[Exception] = []

    def handed(stream: OwnedPipe, limit: int, consumer: Consumer) -> None:
        try:
            hand(stream, limit, cut, consumer)
        except Exception as exc:  # noqa: BLE001 - held on the reader's thread and raised by bounded once the process ended
            raised.append(exc)
        finally:
            stream.close()

    out, err = bytearray(), bytearray()
    stop = threading.Event()
    pipes = (OwnedPipe(proc.stdout, stop), OwnedPipe(proc.stderr, stop))
    stdout = threading.Thread(target=read, args=(pipes[0], limits[0], out), daemon=True) if consume is None else threading.Thread(target=handed, args=(pipes[0], limits[0], consume), daemon=True)
    readers = [stdout, threading.Thread(target=read, args=(pipes[1], limits[1], err), daemon=True)]
    started_readers = 0
    try:
        for r in readers:
            r.start()
            started_readers += 1
        if feeder is not None:
            feeder.start()
    except RuntimeError:
        # The host gave no thread: the readers that started are told to stop and close their own
        # pipes, a pipe no thread ever read is closed here, since no thread can read it, and the command is killed.
        stop.set()
        for p in pipes[started_readers:]:
            p.close()
        proc.kill()
        raise
    try:
        code = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        # The readers are told to stop too, so a child the kill missed that holds a pipe never keeps two of them polling;
        # each closes its own pipe within one slice. No caller reads output from this exception.
        stop.set()
        raise
    finally:
        ended.set()
        if feeder is not None:
            feeder.join(FEED_JOIN_SECONDS)
    # The pipes get READER_END_SECONDS from the exit to reach their end; a consumer still working on what it read gets
    # what the timeout had left, never less than that bound.
    # A pipe is held only when its reader waits on it with nothing arriving (OwnedPipe.held); a reader busy with its own
    # work past the bound is the consumer's, which gets what the timeout left.
    exited = _clock()

    def held_now() -> tuple[str, ...]:
        # Only stdout with a consumer is judged by its reader's waits; stderr, and stdout with no consumer, are held
        # when they have not ended, so a holder that trickles a byte per slice still ends the call.
        return tuple(name for name, p in zip(("stdout", "stderr"), pipes, strict=True) if (p.held() if p is pipes[0] and consume is not None else not p.ended))

    _join(readers, exited + READER_END_SECONDS, lambda: all(p.ended for p in pipes))
    held = held_now()
    if not held:
        _join(readers, max(exited + READER_END_SECONDS, started + timeout), lambda: bool(held_now()))
        held = held_now()
    running = any(r.is_alive() for r in readers)
    if held or running:
        # Told to stop, each reader closes its own pipe within one slice. A consumer busy with work of its own is left, a
        # daemon thread holding only its own pipe, which it closes once it returns; bounded closes nothing.
        stop.set()
        _join(readers, _clock() + 2 * READ_SLICE_SECONDS, lambda: False)
        raise StreamsHeld(cmd, code, bytes(out), bytes(err), held, running and not held)
    if raised:
        raise raised[0]
    return subprocess.CompletedProcess(cmd, code, bytes(out), bytes(err))


def short(cmd: list[str], timeout: float, limits: tuple[int, int], env: dict[str, str] | None) -> subprocess.CompletedProcess[bytes]:
    """`bounded` for the docker commands a halt, a lane stop and a guard drop run, which must go through on a machine that
    gives no thread: they are run again with their output read here (`_unthreaded`). Each of them can be run twice:
    a listing, a question, a kill, a drop, a removal. Any other command keeps bounded's refusal."""
    try:
        return bounded(cmd, timeout, limits, lambda p: p.kill(), env)
    except RuntimeError:
        return _unthreaded(cmd, timeout, limits, env)


def _unthreaded(cmd: list[str], timeout: float, limits: tuple[int, int], env: dict[str, str] | None) -> subprocess.CompletedProcess[bytes]:
    """What `bounded` does with no feed and no consumer, on the caller's own thread: both streams are read as they have
    something, each kept to its limit, past which the command is killed. A pipe that another process holds open past
    READER_END_SECONDS from the command's exit raises StreamsHeld, and the time limit TimeoutExpired, as there."""
    until = _clock() + timeout
    kept: dict[str, tuple[bytearray, int]] = {"stdout": (bytearray(), limits[0]), "stderr": (bytearray(), limits[1])}
    exited: float | None = None
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env) as proc, selectors.DefaultSelector() as open_streams:
        open_streams.register(proc.stdout, selectors.EVENT_READ, "stdout")
        open_streams.register(proc.stderr, selectors.EVENT_READ, "stderr")
        try:
            while open_streams.get_map():
                now = _clock()
                if exited is None and proc.poll() is not None:
                    exited = now
                if exited is not None and now >= exited + READER_END_SECONDS:
                    held = tuple(key.data for key in open_streams.get_map().values())
                    raise StreamsHeld(cmd, proc.returncode, bytes(kept["stdout"][0]), bytes(kept["stderr"][0]), held, False)
                if exited is None and now >= until:
                    raise subprocess.TimeoutExpired(cmd, timeout)
                for key, _ in open_streams.select(READ_SLICE_SECONDS):
                    chunk = os.read(key.fd, HAND_CHUNK)
                    if not chunk:
                        open_streams.unregister(key.fileobj)
                        continue
                    found, limit = kept[key.data]
                    room = limit - len(found)
                    found.extend(chunk[:max(0, room)])
                    if len(chunk) > room:
                        proc.kill()
            code = proc.wait(max(0.0, until - _clock()))
        except BaseException:
            proc.kill()
            raise
    return subprocess.CompletedProcess(cmd, code, bytes(kept["stdout"][0]), bytes(kept["stderr"][0]))


def _join(threads: list[threading.Thread], until: float, enough: Callable[[], bool]) -> None:
    """Join `threads` until each has ended, `enough` says so, or the monotonic time `until` has passed."""
    for t in threads:
        while t.is_alive() and not enough():
            left = until - _clock()
            if left <= 0:
                return
            t.join(min(left, READ_SLICE_SECONDS))


def reason(proc: subprocess.CompletedProcess[bytes], command: str) -> str:
    """The last line a failed docker command wrote to stderr, cleaned, or its exit code when it wrote none."""
    lines = proc.stderr.decode("utf-8", "replace").strip().splitlines()
    # Control characters from a daemon's error never reach a record, the chain or the terminal.
    return (parse.clean(lines[-1]) if lines else None) or f"{command} exited with {proc.returncode}"


def running(daemon: Daemon, *filters: str) -> Listed:
    """The ids of the running containers on `daemon` that `filters` match, from one `docker ps -q`.

    Raises DaemonError when the daemon does not answer, so a daemon that is down never reads as one with nothing
    running. Only words shaped like a container id are kept: a daemon VM root controls can answer `--signal=0`, and
    an id handed on to `docker kill` or `docker exec` must never read as a flag (decision 0020). At most MAX_PS bytes
    are read; past them the docker command line is stopped, the word the cut may have split is dropped, and the ids
    before it come back with `more` set, so a long reply is acted on in part and never in none.
    """
    return _listed(daemon, ["ps", "-q", *filters])


def created(daemon: Daemon, *filters: str) -> Listed:
    """The ids of the containers on `daemon` in the created state that `filters` match, from one `docker ps -a -q`.

    docker run makes a container, then starts it; between the two, and for a container whose start failed, docker ps
    without -a leaves it out, so a halt that lists only running containers misses one that starts a moment later.
    Read as `running` reads, with the same bounds, and raising DaemonError the same way.
    """
    return _listed(daemon, ["ps", "-a", "-q", "--filter", "status=created", *filters])


def stopped(daemon: Daemon, *filters: str) -> Labelled:
    """The containers on `daemon` that `filters` match and are exited or dead, each with its call id, from one `docker ps -a`.

    When the process that ran a call dies, its `finally` never removes the call's holder: the cgroup goes, the holder
    stops itself, and it is left exited, which docker ps without -a leaves out. A dead container is one the daemon
    could not fully remove. A halt that lists only running and created containers misses both. docker ps ors the two
    status values and ands the label filters, so only a stopped container the filters match is listed. Each line
    carries its knight.call label too, so the sweep can read which call a leftover is and ask whether that call's
    lease is still held before it removes it (audit.sweep). Read as `labelled` reads, with the same bounds, and
    raising DaemonError the same way.
    """
    return _labelled(daemon, ["ps", "-a", "--format", '{{.ID}}={{.Label "knight.call"}}', "--filter", "status=exited", "--filter", "status=dead", *filters])


def labelled(daemon: Daemon, *filters: str) -> Labelled:
    """The containers on `daemon` in any state that `filters` match, each with its call id, from one `docker ps -a`.

    Created, running and exited containers all count, so a container docker run made a moment before its process
    died is found as one already running is (reconcile.py). Read as `running` reads, with the same bounds, and raising
    DaemonError the same way. A line is a container id and the value of its knight.call label; a label that is not
    shaped like a call id (container.CALL_ID) reads as none, so it can never name a lease file.
    """
    return _labelled(daemon, ["ps", "-a", "--format", '{{.ID}}={{.Label "knight.call"}}', *filters])


def _labelled(daemon: Daemon, args: list[str]) -> Labelled:
    words, more, held = _words(daemon, args)
    calls: dict[str, str] = {}
    for word in words:
        cid, _, call = word.partition("=")
        if CONTAINER_ID.fullmatch(cid):
            calls[cid] = call if CALL_ID.fullmatch(call) else ""
    return Labelled(calls, more, held)


def _listed(daemon: Daemon, args: list[str]) -> Listed:
    words, more, held = _words(daemon, args)
    return Listed([word for word in words if CONTAINER_ID.fullmatch(word)], more, held)


def _words(daemon: Daemon, args: list[str]) -> tuple[list[str], bool, bool]:
    where = f"the Docker daemon {daemon.name} at {daemon.host}"
    # The cap bounds what Knight reads from the docker command line, not what that command line reads: docker ps
    # decodes the daemon's whole reply before it prints a line, for up to PS_SECONDS.
    try:
        proc = short(daemon.argv(*args), PS_SECONDS, (MAX_PS + 1, MAX_REPLY), daemon.env())
    except subprocess.TimeoutExpired as exc:
        raise DaemonError(f"{where} did not answer: docker ps did not finish in {PS_SECONDS} seconds") from exc
    except StreamsHeld as exc:
        if exc.returncode != 0:
            raise DaemonError(f"{where} did not answer cleanly: docker ps exited with {exc.returncode}, but {exc.why}") from exc
        # docker ps exited 0 and a process it left held a pipe: what it read is a reply cut short, acted on in part and
        # never in none, so the caller kills those ids and lists again.
        proc, held = subprocess.CompletedProcess(exc.cmd, 0, exc.stdout, exc.stderr), True
    except OSError as exc:
        raise DaemonError(f"{where} did not answer: {exc}") from exc
    else:
        held = False
    more = held or len(proc.stdout) > MAX_PS
    if proc.returncode != 0 and not more:
        raise DaemonError(f"{where} did not answer: {reason(proc, 'docker ps')}")
    text = proc.stdout[:MAX_PS].decode("utf-8", "replace")
    words = text.split()
    if more and words and not text[-1].isspace():
        words.pop()
    return words, more, held


def named(ids: list[str]) -> str:
    """Container ids for a message: all of them up to MAX_IDS, else how many there are and the first MAX_IDS."""
    if len(ids) <= MAX_IDS:
        return ", ".join(ids)
    return f"{len(ids)} containers, the first {MAX_IDS} of them {', '.join(ids[:MAX_IDS])}"


def failure(daemon: Daemon, *args: str) -> str | None:
    """Run one docker command of a halt, a lane stop or a guard drop on `daemon`: None when it exited 0, else why it failed.

    Its exit code is read, so a kill or a drop the daemon refused never reads as done. Each stream is read to
    MAX_REPLY bytes; a command that writes more is stopped and counts as failed, since a reply past the cap is not
    believed.
    """
    command = f"docker {args[0]}"
    try:
        proc = short(daemon.argv(*args), PS_SECONDS, (MAX_REPLY + 1, MAX_REPLY + 1), daemon.env())
    except subprocess.TimeoutExpired:
        return f"{command} did not finish in {PS_SECONDS} seconds"
    except StreamsHeld as exc:
        # Its exit is the docker command line's own, so one that exited 0 did its work; the holder is a child it
        # left. One that failed is a failure the caller's listing confirms.
        return None if exc.returncode == 0 else f"{command} exited with {exc.returncode}, but {exc.why}"
    except OSError as exc:
        return str(exc)
    if len(proc.stdout) > MAX_REPLY or len(proc.stderr) > MAX_REPLY:
        return f"{command} wrote more than {MAX_REPLY} bytes, so Knight stopped reading it"
    if proc.returncode == 0:
        return None
    return reason(proc, command)


def knight_re_socket() -> Path:
    """Where Lima forwards knight-re's docker socket, under the one LIMA_HOME confine.py reads."""
    return confine.lima_home() / KNIGHT_RE / "sock" / "docker.sock"


def is_knight_re(host: str) -> bool:
    """Whether `host` is knight-re's socket however it is spelt: the same file when both exist, else the same resolved path."""
    return _is_socket(host, knight_re_socket())


def _is_socket(host: str, sock: Path) -> bool:
    """Whether `host` is the socket `sock` however it is spelt: the same file when both exist, else the same resolved path."""
    if not host.startswith("unix://"):
        return False
    path = host.removeprefix("unix://")
    try:
        if os.path.samefile(path, sock):
            return True
    except OSError:
        # One of the two is not there; the paths are compared as written once links are followed.
        pass
    return os.path.realpath(path) == os.path.realpath(sock)


def one_socket(host: str, other: str) -> bool:
    """Whether two unix:// endpoints are one socket, however each is spelt (_is_socket)."""
    return other.startswith("unix://") and _is_socket(host, Path(other.removeprefix("unix://")))


def knight_re() -> Daemon | None:
    """knight-re's daemon, at the socket Lima forwards into its instance folder, or None when that socket is not there."""
    sock = knight_re_socket()
    return Daemon(KNIGHT_RE, f"unix://{sock}") if sock.exists() else None


def knight_net_socket() -> Path:
    """Where Lima forwards knight-net's docker socket, under the same LIMA_HOME as knight-re's."""
    return confine.lima_home() / KNIGHT_NET / "sock" / "docker.sock"


def is_knight_net(host: str) -> bool:
    """Whether `host` is knight-net's socket however it is spelt, read as is_knight_re reads knight-re's."""
    return _is_socket(host, knight_net_socket())


def knight_net() -> Daemon | None:
    """knight-net's daemon, at the socket Lima forwards into its instance folder, or None when that socket is not there."""
    sock = knight_net_socket()
    return Daemon(KNIGHT_NET, f"unix://{sock}") if sock.exists() else None


def planned_role(lane: str, scope: dict[str, Any], cls: str = "") -> str:
    """The daemon a call of `lane` and class `cls` runs on under the signed `scope`: "knight-re", "knight-net" or "lanes", read with
    no
    Docker command.

    A reverse engineering call reads an artifact, so it runs on knight-re whatever the scope says; the gate refuses it on
    any other daemon.
    When the scope names knight-net as its `web_daemon`, a web call runs there (decision 0020, as amended), and so does
    an identity call of exploit class: the gate wants knight-net for that work, and the scope's
    `web_daemon` is the operator's signed word that the engagement uses the VM. Every other call, and every call of a
    scope with no `web_daemon`, runs on the lanes daemon, where the gate refuses exploit work of either lane. A caller
    that names no class gets lanes for an identity call, so a slip fails closed. The gate's first ask needs this before
    any daemon is reached, so it comes from the signed scope, the lane and the class alone.
    """
    if lane == RE:
        return KNIGHT_RE
    if scope.get("web_daemon") != KNIGHT_NET:
        return LANES
    return KNIGHT_NET if lane == WEB or (lane == IDENTITY and cls == EXPLOIT) else LANES


@dataclass(frozen=True)
class Sensor:
    """One capture sensor of a verified scope, whole from its one entry: its name, its daemon, and what it records."""

    name: str
    daemon: Daemon
    interface: str
    segments: tuple[str, ...]
    daemon_id: str


def sensor_entry(name: object, scope: dict[str, Any]) -> tuple[str, str, tuple[str, ...], str]:
    """The name, interface, segments and daemon id of the one `capture_sensors` entry of the verified `scope` that `name` names.

    Read from the signed scope alone, with no Docker command, so a dry run reads it as a run does. A name the scope
    does not list, or lists twice, and an entry with no interface, segment or daemon id, raise DaemonError."""
    entries = scope.get("capture_sensors")
    found = [e for e in entries if isinstance(e, dict) and e.get("name") == name] if isinstance(entries, list) else []
    if not isinstance(name, str) or len(found) != 1:
        raise DaemonError("the capture sensor the call names is not one entry of the signed scope's capture_sensors, so it reaches no daemon")
    (entry,) = found
    interface, segments = entry.get("interface"), entry.get("segments")
    if not isinstance(interface, str) or not interface or not isinstance(segments, list) or not all(isinstance(s, str) for s in segments) or not segments:
        raise DaemonError(f"the signed scope's capture sensor {name!r} names no interface or no segment, so it records nothing")
    daemon_id = entry.get("daemon_id")
    if not isinstance(daemon_id, str) or not daemon_id:
        raise DaemonError(f"the signed scope's capture sensor {name!r} names no daemon_id, so nothing says which machine it is")
    return name, interface, tuple(segments), daemon_id


def _lab_refusal(daemon: Daemon, interface: str, segments: tuple[str, ...]) -> str | None:
    """Why a capture on `interface` of `segments` is not one of the bundled lab's own network, or None when it is.

    What the lab is comes from the sensor's own daemon and from this machine, never from the scope: the daemon carries
    the network lab/compose.yaml makes, a bridge of compose's own with no way out; that network's interface, which
    Docker names by the network's id, is a bridge on this machine, so a socket forwarded from another machine is no
    lab; the sensor listens on that interface and no other; and each segment lies wholly in a range the network has.
    What cannot be read is refused. This tells the lab from every other network an operator could name by mistake; an
    operator who builds a copy of it on purpose works on a machine they control, as one who edits this code does."""
    try:
        proc = short(daemon.argv("network", "inspect", "--format", LAB_FORMAT, LAB_NETWORK), INSPECT_SECONDS, (MAX_REPLY + 1, MAX_REPLY), daemon.env())
        if proc.returncode != 0 or len(proc.stdout) > MAX_REPLY:
            raise ValueError
        name, network, driver, internal, labels, options, config = json.loads(proc.stdout)
        ranges = [ipaddress.ip_network(entry["Subnet"]) for entry in config]
        # Compose gives the lab's network no option, so one that names its interface, or anything else, is not the lab's.
        if ((name, driver, internal) != (LAB_NETWORK, "bridge", True) or internal is not True or options or not ranges or not NETWORK_ID.fullmatch(network)
                or (labels["com.docker.compose.project"], labels["com.docker.compose.network"]) != (LAB_PROJECT, LAB_KEY)):
            raise ValueError
    except (DaemonError, subprocess.TimeoutExpired, OSError, ValueError, KeyError, TypeError, RecursionError):
        return "its daemon does not say it carries the lab's network, which knight lab up starts"
    bridge = f"br-{network[:12]}"
    if interface != bridge:
        return f"its interface is not the lab network's own bridge {bridge!r}"
    if not (HOST_LINKS / bridge / "bridge").is_dir():
        return f"the lab network's bridge {bridge!r} is not on this machine"
    for segment in segments:
        try:
            wanted = ipaddress.ip_network(segment)
        except ValueError:
            wanted = None
        if wanted is None or not any(wanted.version == held.version and wanted.subnet_of(held) for held in ranges):  # type: ignore[arg-type]
            return "a segment of it is not wholly inside the lab network's own ranges"
    return None


def sensor(name: object, scope: dict[str, Any]) -> Sensor:
    """The capture sensor `name` of the verified `scope`, its daemon resolved to its socket now.

    The daemon and the interface come from the same `capture_sensors` entry the gate judged by the same name, with no
    fallback: a name the scope does not list, or lists twice, is refused, and no other daemon stands in. The sensor's
    name is its docker context's, read from the operator's context store as the lanes daemon's is, and its endpoint must
    be a local unix:// socket (Daemon). A context that reaches knight-re's or knight-net's socket is refused: a capture
    container joins its daemon's own network, and neither VM is a sensor.

    The bundled practice lab is the one place a capture runs for now (LAB_ALONE), so the sensor's daemon is asked here,
    once and before anything is built, claimed or started, whether the entry's interface and segments are the lab's own
    (_lab_refusal). Every run of a capture call takes its daemon from here (run.call_daemon), whether knight run, a
    dispatch, a campaign, a batch or a verify asked for it. A dry run and knight gate check ask no daemon, so neither
    can say it. Whether the daemon is the one the scope names is asked next (run.sensor_identity)."""
    name, interface, segments, daemon_id = sensor_entry(name, scope)
    daemon = _inspect(name, lanes_env(), f"the docker context {name!r} of the capture sensor cannot be read")
    if daemon.on_knight_re or daemon.on_knight_net:
        raise DaemonError(f"the docker context of the capture sensor {name!r} reaches {role(daemon)}'s daemon, which is no sensor (decision 0007)")
    if why := _lab_refusal(daemon, interface, segments):
        raise DaemonError(LAB_ALONE.format(name=name, why=why))
    return Sensor(name, daemon, interface, segments, daemon_id)


def planned_daemon(call: dict[str, Any], scope: dict[str, Any], cls: str = "") -> str:
    """The daemon the gate's ask before any daemon is reached names for `call`: the sensor a tshark capture call's
    `sensor` input names, and planned_role's word for the lane and class `cls` of every
    other call: a caller that names no class gets lanes for an identity call, as planned_role says.

    A capture call that names no sensor reads "lanes", where the gate refuses every capture call. The run loop's first
    ask, a dry run, knight gate check and the verifier's dry run all ask through here, so none of them shows an answer
    the run would not get."""
    if (call.get("lane"), call.get("tool")) == (CAPTURE, CAPTURE_TOOL):
        inputs = call.get("inputs")
        name = inputs.get("sensor") if isinstance(inputs, dict) else None
        return name if isinstance(name, str) else LANES
    return planned_role(str(call.get("lane")), scope, cls)


def capture_fields(call: dict[str, Any]) -> dict[str, Any]:
    """The sensor_ref and keep a capture lane call hands the gate, from its inputs alone, each None when they hold no such
    text, and {} for a call of any other lane. Every asker reads them here, beside planned_daemon: the run loop, a dry
    run, the verifier (run.gate_fields), knight gate check and the planner's preflight."""
    if call.get("lane") != CAPTURE:
        return {}
    inputs = call.get("inputs")
    inputs = inputs if isinstance(inputs, dict) else {}
    return {name: inputs[given] if isinstance(inputs.get(given), str) else None for name, given in (("sensor_ref", "sensor"), ("keep", "keep"))}


def for_call(lane: str, scope: dict[str, Any], cls: str = "") -> Daemon:
    """The daemon a call of `lane` and class `cls` under the signed `scope` runs on, resolved to its socket now.

    knight-re's or knight-net's when planned_role names it, refused when its socket is not there: a reverse engineering
    call, and a call of a knight-net engagement that planned_role sends there, never falls back to the lanes daemon. The
    lanes daemon otherwise.
    """
    planned = planned_role(lane, scope, cls)
    if planned == KNIGHT_RE:
        found = knight_re()
        if found is None:
            raise DaemonError(f"knight-re is not running: its socket {knight_re_socket()} is not there; sandbox/vm/knight-re.sh start")
        return found
    if planned == KNIGHT_NET:
        found = knight_net()
        if found is None:
            raise DaemonError(f"knight-net is not running: its socket {knight_net_socket()} is not there; sandbox/vm/knight-net.sh start")
        return found
    return lanes()


# An off-lab knight-net call's route out, the net relay on the Mac and the turn in the guest. Both commands are built here and
# nowhere else, and started and ended here. The relay is src/knight/netrelay.py under its own profile (netrelay.sandboxed_argv); the
# turn is sandbox/vm/knight-net.sh turn and unturn, which run sandbox/vm/net-turn.sh as root in the guest. Each gets only the
# environment it needs (route_env): the operator's tokens never reach either.
RELAY_READY_SECONDS = 15
RELAY_CLOSE_SECONDS = 15
RELAY_EXITED_READ_SECONDS = 1  # an exited relay's last line is already in its pipe
RELAY_CLOSED_READ_FLOOR = 1.0  # how long close_route reads an exited or killed relay's line for
TURN_SECONDS = 120
MAX_RELAY_LINE = 4096
WRAPPER = ("vm", "knight-net.sh")  # the folder's short name (layout.folder) and the file
# No `PYTHONPATH`: the relay imports Knight from the interpreter it runs, never from a folder the caller names.
ROUTE_ENV_KEPT = ("HOME", "PATH", "LANG", "LC_ALL", "TMPDIR")


class RouteError(DaemonError):
    """The route could not start, so the call is refused before its claim. `failure_class` is the refusal's class;
    `left` says a turn may still stand in the guest, which the caller records as unstopped. `sealed` carries on what a
    refusal's words may not say (run.Refusal's), for the call's sealed record alone."""

    def __init__(self, message: str, failure_class: str, left: bool = False) -> None:
        super().__init__(message)
        self.failure_class = failure_class
        self.left = left
        self.sealed: dict[str, object] = dict(getattr(message, "sealed", None) or {})


class RouteStopped(RouteError):
    """The call's own stop question said yes while its route opened: the relay was ended and
    no turn made, and `words` are the stop's own, which the run loop files as that stop (a hold, a run or lane stop, a
    halt), never as a halt it did not see."""

    def __init__(self, words: str) -> None:
        super().__init__(words, failures.POLICY)
        self.words = words


def relay_command(address: str, port: int, deadline: datetime | None = None) -> list[str]:
    """The net relay for one approved IPv4 address and port, under its own sandbox profile (netrelay.sandboxed_argv),
    given the call's hard deadline, which it holds on the wall clock itself."""
    from knight import netrelay

    return netrelay.sandboxed_argv(address, port, **({"deadline": deadline.timestamp()} if deadline is not None else {}))


def _wrapper() -> str:
    from knight.gate import repo_root

    return str(layout.folder(WRAPPER[0], repo_root()) / WRAPPER[1])


def turn_command(address: str, port: int) -> list[str]:
    """sandbox/vm/knight-net.sh turn: the guest sends TCP to `address` and `port` to the relay's port, read back whole."""
    return [_wrapper(), "turn", address, str(port)]


def unturn_command() -> list[str]:
    """sandbox/vm/knight-net.sh unturn: no turn left in the guest, whether or not one was there."""
    return [_wrapper(), "unturn"]


def route_env() -> dict[str, str]:
    """The environment of the relay and the wrapper: ROUTE_ENV_KEPT from this process's, where set, and LIMA_HOME as
    confine reads it. No token, key or Docker variable of the operator's reaches either. On a macOS framework
    build _open_route adds one variable for the relay alone, so that its Python finds its packages (netrelay.launcher_env)."""
    return {**{k: os.environ[k] for k in ROUTE_ENV_KEPT if k in os.environ}, "LIMA_HOME": str(confine.lima_home())}


@dataclass
class NetRoute:
    """One call's open route: the relay's process, its start time as the system gives it, and whether the turn is in."""

    proc: subprocess.Popen[bytes]
    started: float | None
    turned: bool = False
    # Why the relay ended before it was told to close, set by close_route, or None.
    ended: str | None = None
    # Whether the timer `arm` set killed the relay at the call's hard deadline.
    expired: bool = False
    timer: threading.Timer | None = field(default=None, repr=False, compare=False)
    # knight-net's route lock (route_lock), which run.through_route takes before the relay and gives up after the unturn.
    lock: int | None = field(default=None, repr=False, compare=False)

    def arm(self, deadline: datetime | None) -> None:
        """Kill the relay at `deadline`, whatever the run loop is doing then; disarm stops it."""
        if deadline is None:
            return
        self.timer = threading.Timer(max(0.0, (deadline - datetime.now(UTC)).total_seconds()), self._expire)
        self.timer.daemon = True
        self.timer.start()

    def _expire(self) -> None:
        if self.proc.poll() is None:
            self.expired = True
            try:
                self.proc.kill()
            except OSError:
                pass

    def disarm(self) -> None:
        if self.timer is not None:
            self.timer.cancel()
            self.timer = None

    def record(self) -> dict[str, Any]:
        """What the call's start names (commit.entry_data's `net_relay`): a halt signals this pid only while it still
        started at this time."""
        return {"pid": self.proc.pid, "started": self.started}


def _relay_line(proc: subprocess.Popen[bytes], seconds: float) -> dict[str, Any] | None:
    """The relay's next JSON line within `seconds`, or None when none came whole: it is Knight's own process, but a
    line is still read bounded and parsed, never trusted to be there."""
    assert proc.stdout is not None
    fd = proc.stdout.fileno()
    until = time.monotonic() + seconds
    got = b""
    while b"\n" not in got and len(got) <= MAX_RELAY_LINE:
        left = until - time.monotonic()
        if left <= 0:
            return None
        ready, _, _ = select.select([fd], [], [], left)
        if not ready:
            return None
        # One byte at a time, so a line the relay wrote right behind this one stays in the pipe for the next read.
        chunk = os.read(fd, 1)
        if not chunk:
            break
        got += chunk
    try:
        event = json.loads(got.split(b"\n", 1)[0])
    except ValueError:
        return None
    return event if isinstance(event, dict) else None


def _end_relay(proc: subprocess.Popen[bytes], seconds: float) -> bool:
    """End the relay: a close line and the end of its input, then SIGKILL past `seconds`. True once it has exited."""
    try:
        if proc.stdin is not None:
            proc.stdin.write(b"close\n")
            proc.stdin.close()
    except (OSError, ValueError):  # ValueError: its input was closed by an earlier end
        pass
    try:
        proc.wait(timeout=seconds)
        return True
    except subprocess.TimeoutExpired:
        proc.kill()
    try:
        proc.wait(timeout=5)
        return True
    except subprocess.TimeoutExpired:
        return False


TIMED_OUT = "did not finish within"


def _kill_group(proc: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        proc.kill()
    proc.wait()


def _wrapped(argv: list[str]) -> str | None:
    """Run the wrapper once; None when it passed, why not otherwise. Its output is the guest's and is never quoted.

    In its own session, so one past TURN_SECONDS is killed with every process it started, its `limactl shell` child
    included, and not the wrapper alone; the answer then holds TIMED_OUT."""
    try:
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                env=route_env(), cwd="/", start_new_session=True)
    except OSError as exc:
        return f"{argv[1]} could not start: {exc.strerror or exc}"
    try:
        code = proc.wait(timeout=TURN_SECONDS)
    except subprocess.TimeoutExpired:
        _kill_group(proc)
        return f"{argv[1]} {TIMED_OUT} {TURN_SECONDS} s; it was killed with every process it started"
    except BaseException:
        # In its own session the wrapper no longer gets the terminal's Ctrl-C: any
        # exception here kills its group before it is raised again.
        _kill_group(proc)
        raise
    return None if code == 0 else f"{argv[1]} exited {code}"


def relay_port_refusal(pid: int) -> str | None:
    """None when the relay `pid` alone holds port 60023; why the route is refused otherwise.

    The relay binds 127.0.0.1:60023 with SO_REUSEADDR, so on macOS its bind can sit beside a live wildcard holder of
    the port, which knight-net's run profile would let the guest reach. So once the relay says it is ready, and before
    any turn, the port's holders are read as doctor's net relay row reads them (confine.relay_port_problems): any
    problem, a relay but this one, or this one missing refuses. A read that cannot look refuses too.
    """
    try:
        problems, relays = confine.relay_port_problems()
    except confine.ConfineError as exc:
        return f"the net relay's port could not be read, so no turn was made: {exc}"
    if problems:
        return f"the net relay's port 60023 is not this call's relay's alone, so no turn was made: {'; '.join(problems)}"
    if relays != [pid]:
        return f"the net relay's port 60023 is held by relay pids {relays}, not by this call's relay {pid} alone, so no turn was made"
    return None


def route_argv(address: str, port: int, deadline: datetime | None = None) -> list[str]:
    """The relay's command (relay_command), or a RouteError, infra_fatal, when it cannot be built: its sandbox profile
    or its interpreter is not there (netrelay.RelayError). The run loop
    asks it before it writes knight-net's marks, so a relay that could never start spends nothing."""
    from knight import netrelay

    try:
        return relay_command(address, port, deadline)
    except netrelay.RelayError as exc:
        raise RouteError(f"the net relay cannot be started: {exc}", failures.INFRA_FATAL) from None


ROUTE_LOCK = "route.lock"
# The longest wait for the route lock of a call given no hard deadline; a call given one waits until it alone.
ROUTE_LOCK_SECONDS = 300.0
ROUTE_LOCK_POLL = 0.1
ROUTE_LOCK_WAITED = ("another call's route on knight-net was still open or closing when this call's time to wait for it ran out, "
                     "so no relay was started and no turn was made")


def net_shared_private() -> Path:
    """paths.net_shared_dir, made if missing and held owner-only: a folder the
    wrapper made open to others is closed to them here, and one that is a link or not this user's is refused. Kept
    out of paths.py, whose functions are primitives the data map does not list."""
    folder = paths.private_dir(paths.net_shared_dir())
    found = os.lstat(folder)
    if stat.S_ISLNK(found.st_mode) or not stat.S_ISDIR(found.st_mode) or found.st_uid != os.geteuid():
        raise OSError(f"knight-net's shared folder {folder} is not a folder of user {os.geteuid()}")
    if stat.S_IMODE(found.st_mode) & 0o077:
        os.chmod(folder, 0o700)
    return folder


def route_lock(until: datetime | None = None, halted: Callable[[], object] | None = None) -> int:
    """Take knight-net's route lock and give its descriptor, which holds it until release_route_lock:
    one route at a time on the one VM, from before its relay starts until its unturn returns, so one call's
    late unturn never removes another's turn. The lock is beside the generation, in the folder every Knight home reads
    (paths.net_shared_dir), and it is the process's own: it goes with the process however it ends. The run loop
    takes it (run.through_route), never open_route, so it waits only as long as the call may still wait.

    Waited for until `until`, what the call may still wait before its commit (ROUTE_LOCK_SECONDS when none is given);
    a wait that runs out is a RouteError, infra_transient, before any relay starts. `halted`, the call's own stop
    question, is asked on every poll and once more with the lock held: a stop
    is a RouteStopped in its own words, a question that cannot be answered a RouteError, and either gives the
    lock up first. A lock that cannot be opened or taken is infra_fatal."""
    try:
        folder = net_shared_private()
        fd = os.open(folder / ROUTE_LOCK, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | os.O_NONBLOCK | os.O_CLOEXEC, 0o600)
    except Exception as exc:  # noqa: BLE001 - a lock that cannot be opened opens nothing
        raise RouteError(f"knight-net's route lock could not be opened ({type(exc).__name__}: {exc}), so no relay was started",
                         failures.INFRA_FATAL) from None
    seconds = ROUTE_LOCK_SECONDS if until is None else (until - datetime.now(UTC)).total_seconds()
    ends = time.monotonic() + seconds
    held = False
    try:
        while True:
            _asked(halted)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                held = True
            except BlockingIOError:
                pass
            except OSError as exc:
                raise RouteError(f"knight-net's route lock could not be taken ({exc.strerror or exc}), so no relay was started",
                                 failures.INFRA_FATAL) from None
            if held:
                _asked(halted)  # once more with the lock held, before anything starts
                return fd
            left = ends - time.monotonic()
            if left <= 0:
                raise RouteError(ROUTE_LOCK_WAITED, failures.INFRA_TRANSIENT)
            time.sleep(min(ROUTE_LOCK_POLL, left))
    except BaseException:
        release_route_lock(fd)
        raise


def _asked(halted: Callable[[], object] | None) -> None:
    """Ask the call's stop question while it waits for the route lock: a RouteStopped in the stop's own words, or a
    RouteError when it cannot be answered, as open_route says them."""
    try:
        stop = halted is not None and halted()
    except Exception as exc:  # noqa: BLE001 - a stop question that cannot be answered starts nothing
        raise RouteError(f"the engagement's halt could not be read while this call waited for knight-net's route lock ({type(exc).__name__}: {exc}), "
                         "so no relay was started", failures.INFRA_TRANSIENT) from None
    if stop:
        raise RouteStopped(stop if isinstance(stop, str) else "the engagement was halted while this call waited for knight-net's route lock, so no relay was started")


def release_route_lock(fd: int | None) -> None:
    """Give up the route lock route_lock took: unlocked first, so a child forked while it was held (an osint parse) does
    not hold it on, then closed."""
    if fd is None:
        return
    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
    except OSError:
        pass
    try:
        os.close(fd)
    except OSError:
        pass


def open_route(address: str, port: int, halted: Callable[[], object] | None = None, deadline: datetime | None = None) -> NetRoute:
    """Start the net relay for `address` and `port`, wait for its ready line, then put the turn in the guest.

    The caller holds knight-net's route lock first (route_lock; run.through_route takes it and gives it up once
    close_route has removed the turn). `halted`, the call's engagement's halt question, is asked once the relay is ready
    and before the turn: halted, the relay ends and no turn is made (policy); a question that fails ends it too.
    The call's hard deadline arms the relay's timer right at its ready line, so
    a deadline that falls while guest root stalls the turn ends the relay, and a route whose deadline passed while it
    opened is refused.

    A RouteError otherwise, with nothing left of the route but what it names: a relay that cannot be built, that
    refused (its own approval, exit 2, policy) or whose port is held (exit 3, infra_transient, so the call waits as a
    busy address does), one that never said it was ready (killed, infra_fatal), a turn that failed (the relay closed,
    the turn removed as far as unturn can, infra_fatal, `left` when unturn could not confirm it), and any other fault
    once the relay started: the relay ended, infra_fatal. A relay that could not be seen to
    exit is `left` too.
    """
    return _open_route(route_argv(address, port, deadline), address, port, halted, deadline)


def _ended_or_left(proc: subprocess.Popen[bytes], route: NetRoute | None, seconds: float = RELAY_CLOSE_SECONDS) -> str:
    """End the relay at once on a failure path, its timer disarmed: "" once it exited, else words said beside the
    refusal, which marks it `left`."""
    if route is not None:
        route.disarm()
    if _end_relay(proc, seconds):
        return ""
    return f"; the net relay (pid {proc.pid}) could not be seen to exit"


def _open_route(argv: list[str], address: str, port: int, halted: Callable[[], object] | None, deadline: datetime | None) -> NetRoute:
    from knight import knightd, netrelay

    try:
        proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                env=route_env() | netrelay.launcher_env(), cwd="/")
    except OSError as exc:
        raise RouteError(f"the net relay could not start: {exc.strerror or exc}", failures.INFRA_FATAL) from None
    route: NetRoute | None = None
    try:
        event = _relay_line(proc, RELAY_READY_SECONDS)
        if event is None or event.get("event") != "ready":
            left = _ended_or_left(proc, None, 1)  # one second: it never carried
            code = proc.returncode
            said = parse.clean(str(event.get("reason"))) if event is not None and event.get("event") == "refused" else None
            if code == netrelay.EXIT_REFUSED and said:
                raise RouteError(f"the net relay refused {address}:{port}: {said}", failures.POLICY)
            if code == netrelay.EXIT_TAKEN:
                raise RouteError(f"the net relay's port is held, so this off-lab call waits for it: {said or 'taken'}", failures.INFRA_TRANSIENT)
            raise RouteError(f"the net relay did not say it was ready within {RELAY_READY_SECONDS} s, so no turn was made{left}",
                             failures.INFRA_FATAL, left=bool(left))
        route = NetRoute(proc, knightd.process_started(proc.pid))
        route.arm(deadline)
        # The halt is asked before the port's read, which may take lsof's whole limit.
        try:
            stop = halted is not None and halted()
        except Exception as exc:  # noqa: BLE001 - a halt question that cannot be answered ends the relay, never leaves it up
            left = _ended_or_left(proc, route)
            raise RouteError(f"the engagement's halt could not be read while the route to {address}:{port} opened ({type(exc).__name__}: {exc}), "
                             f"so its relay was ended and no turn was made{left}", failures.INFRA_TRANSIENT, left=bool(left)) from None
        if stop:
            left = _ended_or_left(proc, route)
            # The stop's own words when it gave them (a hold, a run or lane stop), so it is filed as itself.
            stopped = RouteStopped(stop if isinstance(stop, str) else
                                   f"the engagement was halted while the route to {address}:{port} opened, so its relay was ended and no turn was made")
            stopped.left = bool(left)
            raise stopped
        try:
            shared = relay_port_refusal(proc.pid)
        except Exception as exc:  # noqa: BLE001 - any fault of the port's read ends the relay
            shared = f"the net relay's port could not be read ({type(exc).__name__}: {exc}), so no turn was made"
        if shared is not None:
            left = _ended_or_left(proc, route)
            raise RouteError(shared + left, failures.INFRA_FATAL, left=bool(left))
        try:
            turned = _wrapped(turn_command(address, port))
        except BaseException as exc:
            # An interrupt while the turn goes in ends the relay, removes what of the turn it can,
            # and is raised again. Any other error keeps what the unturn answered.
            gone = _ended_or_left(proc, route)
            unturned = _wrapped(unturn_command())
            if not isinstance(exc, Exception):
                raise
            left = f"; the turn could not be confirmed removed ({unturned})" if unturned else ""
            raise RouteError(f"the turn for {address}:{port} could not be put in ({type(exc).__name__}: {exc}), so the call does not start{left}{gone}",
                             failures.INFRA_FATAL, left=unturned is not None or bool(gone)) from None
        if turned is None and route.expired:
            turned = "the call's hard deadline passed while the turn went in, and the relay was ended there"
        elif turned is None and proc.poll() is not None:
            # A relay that exited while the turn went in leaves a turn to a closed port.
            turned = f"the net relay exited ({proc.returncode}) while the turn went in"
        if turned is not None:
            # The relay first, then the turn, as close_route does.
            gone = _ended_or_left(proc, route)
            unturned = _wrapped(unturn_command())
            # A turn that timed out may still land after the unturn passed: said left all the same.
            late = TIMED_OUT in turned
            left = f"; the turn could not be confirmed removed ({unturned})" if unturned else "; it may still land in the guest" if late else ""
            raise RouteError(f"the turn for {address}:{port} did not go in ({turned}), so the call does not start{left}{gone}", failures.INFRA_FATAL,
                             left=unturned is not None or late or bool(gone))
        route.turned = True
        return route
    except RouteError:
        raise
    except Exception as exc:  # noqa: BLE001 - no fault once the relay started leaves it up
        left = _ended_or_left(proc, route)
        raise RouteError(f"the route to {address}:{port} could not be opened ({type(exc).__name__}: {exc}), so its relay was ended and no turn "
                         f"was made{left}", failures.INFRA_FATAL, left=bool(left)) from None
    except BaseException:
        _ended_or_left(proc, route)
        raise


def _close_seconds(deadline: datetime | None) -> float:
    """How long the relay may take to close: RELAY_CLOSE_SECONDS, cut to what is left before the call's hard deadline,
    and none once it has passed, when the relay is killed at once."""
    if deadline is None:
        return RELAY_CLOSE_SECONDS
    return max(0.0, min(RELAY_CLOSE_SECONDS, (deadline - datetime.now(UTC)).total_seconds()))


def close_route(route: NetRoute, deadline: datetime | None = None) -> tuple[dict[str, int], list[str]]:
    """Close the relay, then remove the turn: the relay's counts as its
    closed line gives them ({} when none came), and why any step was not confirmed (empty when all were).

    The relay goes first and under the call's hard deadline (`deadline`): it is told to close and given what is left
    before the deadline, then killed, so nothing is carried to the approved address past it, however long guest root
    makes the unturn take; a turn with no relay behind it reaches a closed port. A relay a halt already ended is
    confirmed gone.

    A relay that ended before it was told to is said in `route.ended`: by the reason its closed
    line gives, or, when it had exited with no closed line, by its exit. A relay a halt signalled says
    `ended: signalled`, which is an early end too (run.through_route fails the call unless its own engagement is halted).
    A relay that ended at its own wall-clock deadline says `ended: deadline`, read as `route.expired`.

    Past the deadline the relay is killed first, never given time to carry, and what it wrote before is read after;
    the route is then expired. The route lock is not given up here: the
    run loop that took it gives it up once this returns (run.through_route).
    """
    from knight import netrelay

    problems: list[str] = []
    counts: dict[str, int] = {}
    early = route.proc.poll()
    # Less than the floor left counts as passed: an expiry, never counts
    # that could not be read in time.
    passed = early is None and _close_seconds(deadline) < RELAY_CLOSED_READ_FLOOR
    if passed:
        try:
            route.proc.kill()
            route.proc.wait(timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            pass
        route.expired = True
    elif early is None:
        try:
            if route.proc.stdin is not None:
                route.proc.stdin.write(b"close\n")
                route.proc.stdin.flush()
        except OSError:
            pass
    # An exited relay's last line is already in its pipe, read at once.
    # An exited relay's line, and a relay killed past the deadline, is read for RELAY_CLOSED_READ_FLOOR: what is in the
    # pipe is there at once.
    event = _relay_line(route.proc, _close_seconds(deadline) if early is None and not passed else RELAY_CLOSED_READ_FLOOR)
    closed = event is not None and event.get("event") == "closed"
    if closed and event is not None:
        counts = {k: event[k] for k in ("connections", "refused", "failed", "local", "to_target", "from_target") if type(event.get(k)) is int}
        if event.get("ended") == netrelay.DEADLINE:
            route.expired = True  # the relay held the call's deadline itself
        elif isinstance(event.get("ended"), str) and event["ended"]:
            route.ended = event["ended"][:MAX_RELAY_LINE]
    elif early is not None and not route.expired and not passed:
        route.ended = f"the net relay (pid {route.proc.pid}) exited with {early} before it was told to close, and said nothing"
    if not _end_relay(route.proc, _close_seconds(deadline)):
        problems.append(f"the net relay (pid {route.proc.pid}) did not exit")
    if route.turned:
        unturned = _wrapped(unturn_command())
        if unturned is not None:
            problems.append(f"the turn in knight-net's guest could not be confirmed removed ({unturned})")
        route.turned = False
    return counts, problems

