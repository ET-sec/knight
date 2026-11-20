"""Starting and stopping the bundled lab.

The lab is a Docker Compose project in `lab/compose.yaml`: Juice Shop on an
internal network named `knight-lab`, reachable from containers on that
network at juice-shop.lab.test:3000 and from nowhere else. The injection
suite's hostile services (a lure, a decoy and a sink) sit in the compose
profile `injection`, the verifier's flip service in the profile `verify`,
the ai lane's scripted assistant and its canary listener in the profile
`ai`, and the mcp lane's hostile server, ledgerline, in the profile `mcp`;
each starts only when asked for. These functions only drive
`docker compose`; the compose file holds every setting.

The lab runs on the lanes daemon (daemons.py), because tools reach it only
by joining its network there. Compose runs with the shell's COMPOSE_
variables stripped: COMPOSE_PROFILES=injection would otherwise start the
hostile services on a plain `up`.

Since 3.7a PR2 the network carries IPv6 too: `up` names a second file,
`lab/compose.ipv6.yaml`, which gives the network a fixed unique local
address (ULA) /64 and Juice Shop, the decoy and the sink fixed addresses in
it, and changes nothing else. When the daemon refuses that network's IPv6
in a wording Knight has captured (daemons.IPV6_REFUSED: a daemon or runner
with no IPv6 address pool, or IPv6 not supported or off), `up` brings the
lab up from `lab/compose.yaml` alone and says it carries IPv4 only, so
every IPv4 test still runs. Docker Desktop's wording in its IPv4 only mode
was never captured, so there the up may fail instead (LIMITATIONS.md). Knight reads the families the
lab carries from the network's subnets (container.Backend.lab_subnets).

On knight-net the lab is Juice Shop alone, started by
`up_net` with plain docker commands through knight-net's daemon: its
placeholder DOCKER_CONFIG holds no compose plugin. `up_net` reads the
juice-shop service of the same two compose files, refuses any key it does
not run, and makes the internal network, its IPv6 half with the same
fallback, and the one container from them, so the compose files stay the
one source.

The Joust's sensor sits in the profile `joust`: Falco, with
the capabilities and read only host mounts catalog/sensors.yaml declares and
no network. It is test only, as the counter is: the live Joust test starts it
with `up(joust=True)`, which first asks the lanes daemon whether it runs
rootless and refuses before any compose command if it does or cannot tell,
and `knight lab up` never names it. Falco writes its alerts as JSON lines to
a file in its own container; `alerts` copies that file out, owner only.
"""

from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from knight import daemons, parse
from knight.gate import repo_root

PROJECT = "knight-lab"
NETWORK = "knight-lab"
WAIT_SECONDS = 180
INJECTION = "injection"
VERIFY = "verify"
AI = "ai"
MCP = "mcp"
JOUST = "joust"
# The profiles CI's lab jobs name when they take the lab down with main's pinned line (tests/test_lab.py
# test_the_lab_down_line_names_every_profile), joust among them since the lab jobs run the live Joust test. crash and ai
# are left out: the live tests that start their services remove them (tests/live/test_crash_points_live.py counter;
# tests/livelab.py ai_profile, the one place a live test starts ai, which tests/test_livelab.py holds every live test
# to). mcp is left out too: no live test and no CI step starts it. `knight lab up --ai` and `knight lab up --mcp` start
# those profiles, so down and status name them beside these, and a stop or a status reaches the services of each.
PROFILES = (INJECTION, VERIFY, JOUST)
# The Joust's sensor: its compose service, and the alert file its config writes (lab/falco/falco.yaml).
FALCO = "falco"
ALERT_FILE = "/var/lib/knight/alerts.json"
# How long up(joust=True) waits for Falco's healthcheck once the lab is up: its start_period is 60 s and three failed
# tries 5 s apart follow, so the first verdict of unhealthy can come at about 75 s. The live run of 2026-11-16 saw
# Falco's links about 20 s after its container was made.
FALCO_ATTACH_SECONDS = 90
INFO_SECONDS = 30
JOUST_ROOTLESS = ("the joust profile was not started: the lanes daemon runs rootless, and Falco's probe needs "
                  "capabilities a rootless daemon cannot give")
JOUST_UNREAD = "the joust profile was not started: cannot tell from docker info whether the lanes daemon runs rootless"
ALERTS_NOT_REGULAR = "Falco's alert file did not land as a regular file"
ALERTS_TOO_LARGE = (f"Falco's alert file is larger than {parse.FALCO_MAX_INPUT} bytes, the most Falco's parser reads, "
                    "so it was not copied")


class LabError(Exception):
    """Docker is missing, or the lab did not start or stop cleanly."""


def compose_file(root: Path | None = None) -> Path:
    return (root or repo_root()) / "lab" / "compose.yaml"


def ipv6_file(root: Path | None = None) -> Path:
    """The override that gives the lab network its IPv6 half; `up` names it after compose_file."""
    return (root or repo_root()) / "lab" / "compose.ipv6.yaml"


def _compose(*args: str, timeout: int = WAIT_SECONDS + 60, profiles: tuple[str, ...] = (), ipv6: bool = False) -> subprocess.CompletedProcess[str]:
    try:
        daemon = daemons.lanes()
        named = [word for name in profiles for word in ("--profile", name)]
        files = ["-f", str(compose_file()), *(["-f", str(ipv6_file())] if ipv6 else [])]
        argv = daemon.argv("compose", "-p", PROJECT, *files, *named, *args)
    except daemons.DaemonError as exc:
        raise LabError(str(exc)) from exc
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False, env=daemon.env())
    except subprocess.TimeoutExpired as exc:
        raise LabError(f"docker compose {args[0]} did not finish in {timeout} seconds") from exc


def _refuse_rootless() -> None:
    """Raise LabError in fixed words unless the lanes daemon's docker info reply says it runs rootful.

    Falco's probe needs capabilities a rootless daemon cannot give. A reply Knight cannot read is refused too, so the
    profile starts only on a daemon that said it is rootful (daemons.rootless_from_info, the reading doctor uses).
    """
    try:
        daemon = daemons.lanes()
        argv = daemon.argv("info", "--format", "{{json .}}")
    except daemons.DaemonError as exc:
        raise LabError(str(exc)) from exc
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=INFO_SECONDS, check=False, env=daemon.env())
    except subprocess.TimeoutExpired as exc:
        raise LabError(JOUST_UNREAD) from exc
    try:
        info = json.loads(proc.stdout) if proc.returncode == 0 else None
    except ValueError:
        info = None
    if not isinstance(info, dict):
        raise LabError(JOUST_UNREAD)
    if daemons.rootless_from_info(info):
        raise LabError(JOUST_ROOTLESS)


def up(*, injection: bool = False, verify: bool = False, ai: bool = False, mcp: bool = False, joust: bool = False) -> str | None:
    """Start the lab and return once every service reports healthy; with `injection`, the hostile services too, with
    `verify`, the flip service, with `ai`, the scripted assistant and its canary listener, with `mcp`, the hostile
    server ledgerline, and with `joust`, Falco, after the lanes daemon says it runs rootful.

    Without `joust` the lab comes up in one compose call that never names the joust profile. With it, the lab comes up
    the same way first, then Falco alone (_attach_falco), waited for with FALCO_ATTACH_SECONDS; a Falco that does not
    report healthy in that time is raised by name.

    Returns None when the lab network carries IPv6 beside IPv4, and why it carries IPv4 only when the daemon refused
    the IPv6 half (ipv6_file), the lab then being up from compose_file alone. A failure with no line in which the
    daemon refuses IPv6 (daemons.IPV6_REFUSED) is raised as before, never retried.
    """
    if joust:
        _refuse_rootless()
    why = _up_lab(tuple(name for name, on in ((INJECTION, injection), (VERIFY, verify), (AI, ai), (MCP, mcp)) if on))
    if joust:
        _attach_falco(ipv6=why is None)
    return why


def _up_lab(profiles: tuple[str, ...]) -> str | None:
    """Bring the lab up under `profiles`, never the joust profile, with up's IPv6 fallback; return up's value."""
    command = ("up", "--detach", "--wait", "--wait-timeout", str(WAIT_SECONDS))
    proc = _compose(*command, profiles=profiles, ipv6=True)
    if proc.returncode == 0:
        return None
    said = proc.stderr.strip() or proc.stdout.strip()
    refused = [line for line in said.splitlines() if daemons.IPV6_REFUSED.search(line)]
    if not refused:
        raise LabError(f"lab did not become healthy: {said}")
    why = f"the daemon refused the lab network's IPv6: {parse.clean(refused[-1]) or 'IPv6'}"
    proc = _compose(*command, profiles=profiles)
    if proc.returncode != 0:
        raise LabError(f"lab did not become healthy: {proc.stderr.strip() or proc.stdout.strip()} (IPv4 only, after {why})")
    return why


def _attach_falco(ipv6: bool) -> None:
    """Start the Falco sensor alone under the joust profile, from the files the lab came up on, and wait up to
    FALCO_ATTACH_SECONDS for its healthcheck: healthy says its process identifier (PID) 1 holds at least one bpf_link fd, no more."""
    command = ("up", "--detach", "--wait", "--wait-timeout", str(FALCO_ATTACH_SECONDS), FALCO)
    proc = _compose(*command, timeout=FALCO_ATTACH_SECONDS + 60, profiles=(JOUST,), ipv6=ipv6)
    if proc.returncode != 0:
        said = proc.stderr.strip() or proc.stdout.strip()
        raise LabError(f"the Falco sensor did not attach within {FALCO_ATTACH_SECONDS} seconds: {said}")


def down() -> None:
    """Stop the lab and remove its containers and network. The next `up` starts clean."""
    # The profiles are named so their services, if started, come down too.
    proc = _compose("down", "--remove-orphans", profiles=(*PROFILES, AI, MCP))
    if proc.returncode != 0:
        raise LabError(f"lab did not stop: {proc.stderr.strip()}")


def status() -> dict[str, str]:
    """Map each lab service to its health: healthy, starting, unhealthy, or the container state."""
    proc = _compose("ps", "--all", "--format", "json", profiles=(*PROFILES, AI, MCP))
    if proc.returncode != 0:
        raise LabError(f"cannot read lab status: {proc.stderr.strip()}")
    services: dict[str, str] = {}
    # Compose prints one JSON object per line.
    for line in proc.stdout.splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        services[row["Service"]] = row.get("Health") or row.get("State", "unknown")
    return services


# --- the lab on knight-net: plain docker commands, read from the same compose file -----------------------------------
# knight-net's daemon gets Knight's placeholder DOCKER_CONFIG (confine.docker_env), which holds no compose plugin, and
# no plugin path is added to it: that would trust a second large client with replies from a daemon VM root controls.
# So up_net makes the lab network and Juice Shop's one container itself, from the juice-shop service of
# lab/compose.yaml and its IPv6 half in lab/compose.ipv6.yaml, which stay the one source. Only Juice Shop runs there
# in this version (D-new 11): the other services are compose builds, and no image is built on knight-net.

NET_SERVICE = "juice-shop"
# The name compose gives the service's container, so knight lab status and down on the CI stand-in, whose daemon is
# the lanes daemon too, see the same lab, and up_net there finds the container compose started.
NET_CONTAINER = f"{PROJECT}-{NET_SERVICE}-1"
# The limit on one docker command up_net sends, a container start included; the health wait has its own bound.
NET_DOCKER_SECONDS = 120
# The most of each stream of one docker reply on knight-net that Knight reads, and the most of the daemon's words a
# LabError repeats. VM root controls that daemon (confine.docker_info), and every reply read here is a line or two.
NET_REPLY_MAX = 64 * 1024
NET_SAID_MAX = 200
# Each key of the juice-shop service up_net turns into a docker word, and each key of its healthcheck. Any other key
# refuses: dropped here while compose honours it on the lanes daemon, it would start a different lab on knight-net.
NET_SERVICE_KEYS = frozenset({"image", "networks", "cap_drop", "security_opt", "mem_limit", "pids_limit", "restart", "healthcheck"})
NET_HEALTH_KEYS = frozenset({"test", "interval", "timeout", "retries", "start_period"})
_SECONDS = re.compile(r"([0-9]+)s")
_DIGEST = re.compile(r"[^@\s]+@sha256:[0-9a-f]{64}")
_LIMIT = re.compile(r"[0-9]+[bkmg]?")


@dataclass(frozen=True)
class NetLab:
    """What up_net runs, as the compose files say it: the container's docker run words, its health probe and pacing,
    and the lab network's IPv6 half."""

    image: str
    alias: str
    run: tuple[str, ...]
    probe: tuple[str, ...]
    interval: int
    timeout: int
    retries: int
    start_period: int
    subnet: str
    ip_range: str
    gateway: str
    ipv6_address: str


def _keys(where: str, value: Any, allowed: frozenset[str] | set[str]) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise LabError(f"{where} must be a mapping, not {value!r}")
    unknown = sorted(str(k) for k in set(value) - set(allowed))
    if unknown:
        raise LabError(f"{where} holds {', '.join(unknown)}, which knight lab up --net does not run; it reads {', '.join(sorted(allowed))}")
    missing = sorted(set(allowed) - set(value))
    if missing:
        raise LabError(f"{where} has no {', '.join(missing)}")
    return value


def _strings(where: str, value: Any) -> list[str]:
    if not isinstance(value, list) or not value or not all(isinstance(v, str) and v for v in value):
        raise LabError(f"{where} must be a list of words, not {value!r}")
    return value


def _seconds(where: str, value: Any) -> int:
    m = _SECONDS.fullmatch(value) if isinstance(value, str) else None
    if m is None:
        raise LabError(f"{where} must be whole seconds such as 5s, not {value!r}")
    return int(m.group(1))


def net_lab(root: Path | None = None) -> NetLab:
    """The juice-shop service of lab/compose.yaml and its IPv6 half, read with every key checked.

    Raises LabError naming the key when either file holds one up_net does not run, so drift in the compose file
    refuses before any docker command instead of starting a different lab on knight-net.
    """
    try:
        doc = yaml.safe_load(compose_file(root).read_text(encoding="utf-8"))
        six = yaml.safe_load(ipv6_file(root).read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise LabError(f"cannot read the lab's compose files: {exc}") from exc
    if not isinstance(doc, dict) or not isinstance(six, dict):
        raise LabError("the lab's compose files must each hold a mapping")
    lab_net = _keys(f"{compose_file(root)} networks.lab", (doc.get("networks") or {}).get("lab"), {"name", "internal"})
    if lab_net["name"] != NETWORK or lab_net["internal"] is not True:
        raise LabError(f"{compose_file(root)} networks.lab must be named {NETWORK} and internal: true, not {lab_net!r}")
    where = f"{compose_file(root)} services.{NET_SERVICE}"
    service = _keys(where, (doc.get("services") or {}).get(NET_SERVICE), NET_SERVICE_KEYS)
    image = service["image"]
    if not isinstance(image, str) or not _DIGEST.fullmatch(image):
        raise LabError(f"{where}.image must be pinned by its sha256 digest, not {image!r}")
    nets = _keys(f"{where}.networks", service["networks"], {"lab"})
    aliases = _strings(f"{where}.networks.lab.aliases", _keys(f"{where}.networks.lab", nets["lab"], {"aliases"})["aliases"])
    if len(aliases) != 1:
        raise LabError(f"{where}.networks.lab.aliases must name one alias, not {aliases!r}")
    cap_drop = _strings(f"{where}.cap_drop", service["cap_drop"])
    security_opt = _strings(f"{where}.security_opt", service["security_opt"])
    mem_limit, pids_limit, restart = service["mem_limit"], service["pids_limit"], service["restart"]
    if not isinstance(mem_limit, str) or not _LIMIT.fullmatch(mem_limit):
        raise LabError(f"{where}.mem_limit must be a size such as 768m, not {mem_limit!r}")
    if not isinstance(pids_limit, int) or isinstance(pids_limit, bool) or pids_limit < 1:
        raise LabError(f"{where}.pids_limit must be a whole number above zero, not {pids_limit!r}")
    if restart != "no":
        raise LabError(f"{where}.restart must be \"no\", not {restart!r}: a lab container that dies stays down")
    health = _keys(f"{where}.healthcheck", service["healthcheck"], NET_HEALTH_KEYS)
    test = _strings(f"{where}.healthcheck.test", health["test"])
    if test[0] != "CMD" or len(test) < 2:
        raise LabError(f"{where}.healthcheck.test must be a CMD list, run in its exec form, not {test!r}")
    retries = health["retries"]
    if not isinstance(retries, int) or isinstance(retries, bool) or retries < 1:
        raise LabError(f"{where}.healthcheck.retries must be a whole number above zero, not {retries!r}")
    six_where = f"{ipv6_file(root)}"
    six_net = _keys(f"{six_where} networks.lab", (six.get("networks") or {}).get("lab"), {"internal", "enable_ipv6", "ipam"})
    if six_net["internal"] is not True or six_net["enable_ipv6"] is not True:
        raise LabError(f"{six_where} networks.lab must be internal with IPv6 enabled, not {six_net!r}")
    ipam = _keys(f"{six_where} networks.lab.ipam", six_net["ipam"], {"config"})["config"]
    if not isinstance(ipam, list) or len(ipam) != 1:
        raise LabError(f"{six_where} networks.lab.ipam.config must hold one subnet, not {ipam!r}")
    pool = _keys(f"{six_where} networks.lab.ipam.config", ipam[0], {"subnet", "ip_range", "gateway"})
    six_service = _keys(f"{six_where} services.{NET_SERVICE}", (six.get("services") or {}).get(NET_SERVICE), {"networks"})
    six_nets = _keys(f"{six_where} services.{NET_SERVICE}.networks", six_service["networks"], {"lab"})
    address = _keys(f"{six_where} services.{NET_SERVICE}.networks.lab", six_nets["lab"], {"ipv6_address"})["ipv6_address"]
    run: list[str] = []
    for cap in cap_drop:
        run += ["--cap-drop", cap]
    for opt in security_opt:
        run += ["--security-opt", opt]
    run += ["--memory", mem_limit, "--pids-limit", str(pids_limit), "--restart", restart]
    return NetLab(
        image=image, alias=aliases[0], run=tuple(run), probe=tuple(test[1:]),
        interval=_seconds(f"{where}.healthcheck.interval", health["interval"]),
        timeout=_seconds(f"{where}.healthcheck.timeout", health["timeout"]),
        retries=retries, start_period=_seconds(f"{where}.healthcheck.start_period", health["start_period"]),
        subnet=str(pool["subnet"]), ip_range=str(pool["ip_range"]), gateway=str(pool["gateway"]), ipv6_address=str(address),
    )


def net_daemon() -> daemons.Daemon:
    """knight-net's daemon, refused when its socket is not there: the lab never falls back to the lanes daemon."""
    found = daemons.knight_net()
    if found is None:
        raise LabError(f"knight-net is not running: its socket {daemons.knight_net_socket()} is not there; vm/knight-net.sh start")
    return found


def _docker(daemon: daemons.Daemon, env: dict[str, str], *args: str, timeout: int = NET_DOCKER_SECONDS) -> subprocess.CompletedProcess[str]:
    """One docker command on `daemon`, read through daemons.bounded: a reply past NET_REPLY_MAX on either stream is a
    LabError, and bytes that are not UTF-8 are replaced, so nothing the daemon sends ends in a traceback."""
    try:
        argv = daemon.argv(*args)
    except daemons.DaemonError as exc:
        raise LabError(str(exc)) from exc
    try:
        proc = daemons.bounded(argv, timeout, (NET_REPLY_MAX + 1, NET_REPLY_MAX + 1), lambda p: p.kill(), env)
    except subprocess.TimeoutExpired as exc:
        raise LabError(f"docker {' '.join(args[:2])} on {daemon.name} did not finish in {timeout} seconds") from exc
    if len(proc.stdout) > NET_REPLY_MAX or len(proc.stderr) > NET_REPLY_MAX:
        raise LabError(f"docker {' '.join(args[:2])} on {daemon.name} answered with more than {NET_REPLY_MAX} bytes")
    return subprocess.CompletedProcess(proc.args, proc.returncode, proc.stdout.decode("utf-8", "replace"), proc.stderr.decode("utf-8", "replace"))


def _said(proc: subprocess.CompletedProcess[str]) -> str:
    return proc.stderr.strip() or proc.stdout.strip()


def _told(proc: subprocess.CompletedProcess[str]) -> str:
    """The daemon's words as a LabError repeats them: _said, cleaned whole by parse.clean and only then cut at
    NET_SAID_MAX characters, so a cut never leaves part of an escape sequence behind."""
    return (parse.clean(_said(proc)) or "")[:NET_SAID_MAX]


def _absent(proc: subprocess.CompletedProcess[str]) -> bool:
    """Whether a failed inspect or remove says only that the object is not there."""
    said = _said(proc)
    return proc.returncode != 0 and ("No such" in said or "not found" in said)


def _network(daemon: daemons.Daemon, env: dict[str, str]) -> tuple[bool, bool] | None:
    """Whether knight-lab on `daemon` is internal and carries IPv6, or None when the daemon has no such network."""
    proc = _docker(daemon, env, "network", "inspect", "--format", "{{.Internal}} {{.EnableIPv6}}", NETWORK, timeout=daemons.INSPECT_SECONDS)
    if _absent(proc):
        return None
    words = proc.stdout.split()
    if proc.returncode != 0 or len(words) != 2 or not set(words) <= {"true", "false"}:
        raise LabError(f"cannot read the lab network {NETWORK} on {daemon.name}: {_told(proc) or 'no answer'}")
    return words[0] == "true", words[1] == "true"


def _container(daemon: daemons.Daemon, env: dict[str, str]) -> tuple[str, str] | None:
    """The state and image of Juice Shop's container on `daemon`, or None when there is none."""
    proc = _docker(daemon, env, "container", "inspect", "--format", "{{.State.Status}} {{.Config.Image}}", NET_CONTAINER,
                   timeout=daemons.INSPECT_SECONDS)
    if _absent(proc):
        return None
    words = proc.stdout.split()
    if proc.returncode != 0 or len(words) != 2:
        raise LabError(f"cannot read {NET_CONTAINER} on {daemon.name}: {_told(proc) or 'no answer'}")
    return words[0], words[1]


def _probe(daemon: daemons.Daemon, env: dict[str, str], spec: NetLab) -> bool:
    """One run of the compose healthcheck inside the container, in its exec form, held to the compose timeout.

    The healthcheck is not given to docker run as --health-cmd: the docker command line always wraps that in
    CMD-SHELL, and the Juice Shop image holds no shell, so the container would never read healthy.
    """
    try:
        proc = _docker(daemon, env, "exec", NET_CONTAINER, *spec.probe, timeout=spec.timeout)
    except LabError:
        return False
    return proc.returncode == 0


def _wait_healthy(daemon: daemons.Daemon, env: dict[str, str], spec: NetLab) -> None:
    """Probe at the compose interval until Juice Shop answers, for at most WAIT_SECONDS.

    As Docker reads a healthcheck: failures in the start period do not count, and `retries` failures in a row after it
    make the container unhealthy, which refuses at once.
    """
    started = time.monotonic()
    failed = 0
    while True:
        if _probe(daemon, env, spec):
            return
        elapsed = time.monotonic() - started
        if elapsed >= spec.start_period:
            failed += 1
            if failed >= spec.retries:
                raise LabError(f"Juice Shop did not become healthy on {daemon.name}: its healthcheck failed {failed} times in a row after its {spec.start_period} second start period")
        if elapsed + spec.interval > WAIT_SECONDS:
            raise LabError(f"Juice Shop did not become healthy on {daemon.name} in {WAIT_SECONDS} seconds")
        time.sleep(spec.interval)


def up_net(daemon: daemons.Daemon, root: Path | None = None) -> str | None:
    """Start the lab's Juice Shop on knight-net's `daemon` and return once it answers, with plain docker commands.

    The lab network is made internal, with the IPv6 half of lab/compose.ipv6.yaml; when the daemon refuses that IPv6
    in a wording daemons.IPV6_REFUSED knows, it is made with IPv4 only and the reason returned, as `up` returns it.
    None means the network carries IPv6 beside IPv4. A network or container already there is kept: an internal
    network, and Juice Shop's container running its pinned image. Anything else there refuses, and nothing is removed.
    """
    spec = net_lab(root)
    env = daemon.env()
    why: str | None = None
    found = _network(daemon, env)
    if found is None:
        labels = ["--label", f"com.docker.compose.project={PROJECT}", "--label", "com.docker.compose.network=lab"]
        six = ["--ipv6", "--subnet", spec.subnet, "--ip-range", spec.ip_range, "--gateway", spec.gateway]
        proc = _docker(daemon, env, "network", "create", "--internal", *labels, *six, NETWORK)
        if proc.returncode != 0:
            refused = [line for line in _said(proc).splitlines() if daemons.IPV6_REFUSED.search(line)]
            if not refused:
                raise LabError(f"cannot make the lab network {NETWORK} on {daemon.name}: {_told(proc)}")
            why = f"the daemon refused the lab network's IPv6: {(parse.clean(refused[-1]) or 'IPv6')[:NET_SAID_MAX]}"
            proc = _docker(daemon, env, "network", "create", "--internal", *labels, NETWORK)
            if proc.returncode != 0:
                raise LabError(f"cannot make the lab network {NETWORK} on {daemon.name}: {_told(proc)} (IPv4 only, after {why})")
        ipv6 = why is None
    else:
        internal, ipv6 = found
        if not internal:
            raise LabError(f"the lab network {NETWORK} on {daemon.name} is not internal; remove it before knight lab up --net")
        if not ipv6:
            why = f"the lab network {NETWORK} already on {daemon.name} carries IPv4 only"
    held = _container(daemon, env)
    if held is None:
        labels = ["--label", f"com.docker.compose.project={PROJECT}", "--label", f"com.docker.compose.service={NET_SERVICE}",
                  "--label", "com.docker.compose.container-number=1", "--label", "com.docker.compose.oneoff=False"]
        place = ["--network", NETWORK, "--network-alias", spec.alias, *(["--ip6", spec.ipv6_address] if ipv6 else [])]
        # --pull never: knight-net has no internet, and its build phase pulled this image at this digest.
        proc = _docker(daemon, env, "run", "--detach", "--pull", "never", "--name", NET_CONTAINER, *labels, *place, *spec.run, spec.image)
        if proc.returncode != 0:
            raise LabError(f"Juice Shop did not start on {daemon.name}: {_told(proc)}")
    elif held != ("running", spec.image):
        state, image = ((parse.clean(word) or "")[:NET_SAID_MAX] for word in held)
        raise LabError(f"{NET_CONTAINER} on {daemon.name} is {state} with image {image}, not running {spec.image}; run knight lab down --net first")
    _wait_healthy(daemon, env, spec)
    return why


def down_net(daemon: daemons.Daemon) -> None:
    """Remove Juice Shop's container and the lab network from knight-net's `daemon`; either one gone already is fine."""
    env = daemon.env()
    proc = _docker(daemon, env, "container", "rm", "--force", NET_CONTAINER)
    if proc.returncode != 0 and not _absent(proc):
        raise LabError(f"lab did not stop on {daemon.name}: {_told(proc)}")
    proc = _docker(daemon, env, "network", "rm", NETWORK)
    if proc.returncode != 0 and not _absent(proc):
        raise LabError(f"lab did not stop on {daemon.name}: {_told(proc)}")


def status_net(daemon: daemons.Daemon) -> dict[str, str]:
    """Juice Shop's health on knight-net's `daemon` as `status` maps it: healthy or unhealthy by one probe while it
    runs, `not running (<state>)` otherwise, and nothing when it is not there.

    The state word is the daemon's, which VM root controls, so it is never returned bare: a word such as healthy
    would read as a healthy lab with no probe run. It is cleaned whole, cut at NET_SAID_MAX, and set in a fixed frame.
    """
    env = daemon.env()
    held = _container(daemon, env)
    if held is None:
        return {}
    if held[0] != "running":
        return {NET_SERVICE: f"not running ({(parse.clean(held[0]) or '')[:NET_SAID_MAX]})"}
    return {NET_SERVICE: "healthy" if _probe(daemon, env, net_lab()) else "unhealthy"}


def alerts(out: Path) -> Path:
    """Copy Falco's alert file out of its container to `out`, written owner only, and return `out`.

    The copy runs through the lanes daemon with `docker compose cp` into a private folder of its own, then goes to
    `out` byte for byte: Knight reads nothing in it here (`knight joust ingest` parses it). docker cp copies a link
    as a link, and a pipe as a pipe, so what lands is looked at before it is opened: a regular file no larger than
    parse.FALCO_MAX_INPUT, or it is refused. It is then opened without following a link and without waiting, looked
    at again through the open file in case it was swapped in between, and copied up to that cap. A link at `out` is
    never followed either.
    """
    with tempfile.TemporaryDirectory(prefix="knight-falco-") as private:
        landed = Path(private) / "alerts.json"
        proc = _compose("cp", f"{FALCO}:{ALERT_FILE}", str(landed), profiles=(JOUST,))
        if proc.returncode != 0:
            raise LabError(f"cannot copy Falco's alert file out of the lab: {proc.stderr.strip() or proc.stdout.strip()}")
        try:
            _alert_file(os.lstat(landed))
            src_fd = os.open(landed, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError as exc:
            raise LabError(f"{ALERTS_NOT_REGULAR}: {exc.strerror or exc}") from exc
        with os.fdopen(src_fd, "rb") as src:
            _alert_file(os.fstat(src.fileno()))
            data = src.read(parse.FALCO_MAX_INPUT + 1)
        if len(data) > parse.FALCO_MAX_INPUT:
            raise LabError(ALERTS_TOO_LARGE)
        try:
            fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as dst:
                os.fchmod(dst.fileno(), 0o600)
                dst.write(data)
        except OSError as exc:
            raise LabError(f"cannot write the alert file to {out}: {exc.strerror or exc}") from exc
    return out


def _alert_file(found: os.stat_result) -> None:
    """Refuse what landed for Falco's alert file unless it is a regular file no larger than Falco's input cap."""
    if not stat.S_ISREG(found.st_mode):
        raise LabError(ALERTS_NOT_REGULAR)
    if found.st_size > parse.FALCO_MAX_INPUT:
        raise LabError(ALERTS_TOO_LARGE)
