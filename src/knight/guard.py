"""The egress guard: one firewall per call, open to one address.

Before a tool starts, the harness starts a guard container on the right
network and gives it the address the gate approved, and the one TCP port
the call may reach there when it has one: for a one-port profile (catalog
`single_port`) the port its typed input names, and for an osint source
443, the only port Knight's fetcher dials. The guard sets its firewall to
drop everything except loopback and that address, or that address and
port, prints `ready`, and waits. The tool then runs inside the guard's network namespace
(`--network container:<guard>`) with no capabilities, so it cannot change
the rules, and every packet it sends to any other address is dropped.

On a halt the harness tells every guard of the engagement, on every daemon
the halt sweeps (audit.py), to drop all traffic before it kills the
containers, so packets stop even before the tool process dies.

Every function that runs docker takes the daemon it works on (daemons.py),
so a guard starts, stops and drops on the daemon its tool runs on.
"""

from __future__ import annotations

import subprocess
import time
from pathlib import Path

from knight import daemons, images

LAB_NETWORK = "knight-lab"
EGRESS_NETWORK = "knight-egress"
READY_SECONDS = 15


class GuardError(Exception):
    """The guard image could not be built, or a guard did not come up."""


def image_tag(root: Path | None = None) -> str:
    """Tagged by the hash of its folder, so a changed guard is always rebuilt (images.py)."""
    return images.tag("guard", root)


def ensure_image(*, daemon: daemons.Daemon) -> str:
    try:
        return images.ensure("guard", daemon=daemon)
    except images.ImageError as exc:
        raise GuardError(f"cannot build the egress guard: {exc}") from exc


def ensure_egress_network(*, daemon: daemons.Daemon) -> None:
    env = daemon.env()
    have = subprocess.run(daemon.argv("network", "inspect", EGRESS_NETWORK), capture_output=True, check=False, env=env)
    if have.returncode != 0:
        subprocess.run(daemon.argv("network", "create", EGRESS_NETWORK), capture_output=True, check=False, env=env)


def start(
    address: str,
    network: str,
    name: str,
    run_id: str,
    engagement: str,
    lane: str = "",
    port: int | None = None,
    image: str | None = None,
    network_ready: bool = False,
    *,
    daemon: daemons.Daemon,
) -> str:
    """Start a guard open only to `address`, and only to TCP `port` there when one is given; return its name once its firewall is in place.

    `image` is the guard image the caller already made ready, and `network_ready` says the caller already made
    the egress network exist, so one call checks each once (container.py). Without them start does both itself.
    `daemon` is the daemon the guard's tool will run on.
    """
    if port is not None and (type(port) is not int or not 1 <= port <= 65535):
        raise GuardError(f"egress port {port!r} is not a whole number from 1 to 65535")
    env = daemon.env()
    tag = image or ensure_image(daemon=daemon)
    if network == EGRESS_NETWORK and not network_ready:
        ensure_egress_network(daemon=daemon)
    proc = subprocess.run(
        daemon.argv(
            "run", "-d", "--rm", "--name", name,
            "--label", f"knight.run={run_id}",
            "--label", f"knight.engagement={engagement}",
            "--label", "knight.role=guard",
            "--label", f"knight.lane={lane}",
            "--network", network,
            "--cap-drop", "ALL", "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW",
            "--security-opt", "no-new-privileges:true",
            "--read-only", "--tmpfs", "/run:rw,noexec,nosuid,size=1m",
            "--memory", "32m", "--pids-limit", "16",
            tag, address, *([str(port)] if port is not None else []),
        ),
        capture_output=True, text=True, timeout=60, check=False, env=env,
    )
    if proc.returncode != 0:
        raise GuardError(f"egress guard did not start: {proc.stderr.strip()}")
    deadline = time.monotonic() + READY_SECONDS
    while time.monotonic() < deadline:
        logs = subprocess.run(daemon.argv("logs", name), capture_output=True, text=True, check=False, env=env)
        if "ready" in logs.stdout:
            return name
        if subprocess.run(daemon.argv("inspect", name), capture_output=True, check=False, env=env).returncode != 0:
            raise GuardError(f"egress guard exited before its firewall was ready: {logs.stderr.strip()[-300:]}")
        time.sleep(0.1)
    stop(name, daemon=daemon)
    raise GuardError("egress guard did not report ready")


def stop(name: str, *, daemon: daemons.Daemon) -> None:
    subprocess.run(daemon.argv("rm", "-f", name), capture_output=True, check=False, env=daemon.env())


def drop_all(engagement: str, *, daemon: daemons.Daemon) -> list[str]:
    """Tell every guard of the engagement on `daemon` to drop all traffic. Returns the guards told.

    Raises daemons.DaemonError when no docker command line can be found or the daemon does not answer, so a halt
    can say it did not reach that daemon's guards instead of reading it as one with none.
    """
    env = daemon.env()
    ids = daemons.running(daemon, "--filter", f"label=knight.engagement={engagement}", "--filter", "label=knight.role=guard")
    for cid in ids:
        subprocess.run(daemon.argv("exec", cid, "/bin/sh", "/usr/local/bin/guard.sh", "drop"), capture_output=True, timeout=10, check=False, env=env)
    return ids
