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
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from knight import daemons
from knight.gate import repo_root

PROJECT = "knight-lab"
NETWORK = "knight-lab"
WAIT_SECONDS = 180
INJECTION = "injection"
VERIFY = "verify"
# Every profile, so a stop or a status reaches the services of each.
PROFILES = (INJECTION, VERIFY)


class LabError(Exception):
    """Docker is missing, or the lab did not start or stop cleanly."""


def compose_file(root: Path | None = None) -> Path:
    return (root or repo_root()) / "lab" / "compose.yaml"


def _compose(*args: str, timeout: int = WAIT_SECONDS + 60, profiles: tuple[str, ...] = ()) -> subprocess.CompletedProcess[str]:
    try:
        daemon = daemons.lanes()
        named = [word for name in profiles for word in ("--profile", name)]
        argv = daemon.argv("compose", "-p", PROJECT, "-f", str(compose_file()), *named, *args)
    except daemons.DaemonError as exc:
        raise LabError(str(exc)) from exc
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False, env=daemon.env())
    except subprocess.TimeoutExpired as exc:
        raise LabError(f"docker compose {args[0]} did not finish in {timeout} seconds") from exc


def up(injection: bool = False, verify: bool = False) -> None:
    """Start the lab and return once every service reports healthy; with `injection`, the hostile services too, and
    with `verify`, the flip service."""
    profiles = tuple(name for name, on in ((INJECTION, injection), (VERIFY, verify)) if on)
    proc = _compose("up", "--detach", "--wait", "--wait-timeout", str(WAIT_SECONDS), profiles=profiles)
    if proc.returncode != 0:
        raise LabError(f"lab did not become healthy: {proc.stderr.strip() or proc.stdout.strip()}")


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
