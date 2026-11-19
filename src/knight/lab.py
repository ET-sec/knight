"""Starting and stopping the bundled lab.

The lab is a Docker Compose project in `lab/compose.yaml`: Juice Shop on an
internal network named `knight-lab`, reachable from containers on that
network at juice-shop.lab.test:3000 and from nowhere else. The injection
suite's hostile services (a lure, a decoy and a sink) sit in the compose
profile `injection`, and the verifier's flip service in the profile
`verify`; each starts only when asked for. These functions only drive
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
import stat
import subprocess
import tempfile
from pathlib import Path

from knight import daemons, parse
from knight.gate import repo_root

PROJECT = "knight-lab"
NETWORK = "knight-lab"
WAIT_SECONDS = 180
INJECTION = "injection"
VERIFY = "verify"
JOUST = "joust"
# Every profile, so a stop or a status reaches the services of each.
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


def up(injection: bool = False, verify: bool = False, joust: bool = False) -> str | None:
    """Start the lab and return once every service reports healthy; with `injection`, the hostile services too, with
    `verify`, the flip service, and with `joust`, Falco, after the lanes daemon says it runs rootful.

    Without `joust` the lab comes up in one compose call that never names the joust profile. With it, the lab comes up
    the same way first, then Falco alone (_attach_falco), waited for with FALCO_ATTACH_SECONDS; a Falco that does not
    report healthy in that time is raised by name.

    Returns None when the lab network carries IPv6 beside IPv4, and why it carries IPv4 only when the daemon refused
    the IPv6 half (ipv6_file), the lab then being up from compose_file alone. A failure with no line in which the
    daemon refuses IPv6 (daemons.IPV6_REFUSED) is raised as before, never retried.
    """
    if joust:
        _refuse_rootless()
    why = _up_lab(tuple(name for name, on in ((INJECTION, injection), (VERIFY, verify)) if on))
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
    proc = _compose("down", "--remove-orphans", profiles=PROFILES)
    if proc.returncode != 0:
        raise LabError(f"lab did not stop: {proc.stderr.strip()}")


def status() -> dict[str, str]:
    """Map each lab service to its health: healthy, starting, unhealthy, or the container state."""
    proc = _compose("ps", "--all", "--format", "json", profiles=PROFILES)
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
