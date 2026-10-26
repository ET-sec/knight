"""What the live lab tests (KNIGHT_LAB_TESTS=1) share, so runs on one Docker host never reach into each other.

A halt or a lane stop kills every container labelled with its engagement on
the whole Docker host, whatever the Knight home (audit.stop_containers). So
every live test runs under an engagement id of its own: two test processes on
one machine, or two tests in one process, can never kill each other's tools.

The lab itself is shared, so a session that runs live tests holds LOCK, an
exclusive file lock at /tmp/knight-lab-tests-<uid>.lock, from its first test
to its end (tests/conftest.py). Another session that uses the lab waits for
it, so no teardown overlaps someone else's tests. The test that takes the lab down
runs last, and skips when another run's tools are still attached.

Every docker command a live test's helper or probe sends goes through `docker`
here, built by daemons.Daemon.argv from the lanes daemon Knight itself
resolves, with that daemon's environment. A bare `docker` would reach the
shell's current context, which can be another daemon than the one Knight's
halt reached, and a poll there would see no containers and pass.
"""

from __future__ import annotations

import fcntl
import os
import secrets
import sys
import time
from contextlib import contextmanager
import shutil
import subprocess
from pathlib import Path
from typing import Any

import yaml

from knight import daemons, scope

ROOT = Path(__file__).resolve().parents[1]
ENABLED = os.environ.get("KNIGHT_LAB_TESTS") == "1" and shutil.which("docker") is not None
# A fixed path per user: TMPDIR differs between shells and tools on one machine, and every session must find one lock.
LOCK = Path(f"/tmp/knight-lab-tests-{os.getuid()}.lock")
# The one live test that removes the lab; conftest.py runs it last.
LAB_DOWN_TEST = "test_real_lab_comes_up_isolated_and_goes_down"
# The default limit on one docker command a helper sends; a probe container that runs a scan passes its own.
DOCKER_SECONDS = 120


@contextmanager
def hold(lock: Path | None = None):
    """Hold the lab lock exclusively until the block ends, waiting (and saying so) while another session holds it."""
    with open(lock or LOCK, "a+") as fh:
        try:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print(f"\nwaiting for {lock or LOCK}: another test session is using the lab", file=sys.stderr)
            fcntl.flock(fh, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fh, fcntl.LOCK_UN)


def engagement(tag: str = "lab") -> str:
    """An engagement id no other test and no other process uses."""
    return f"{tag}-{os.getpid()}-{secrets.token_hex(4)}"


def signed(tmp_path: Path, engagement_id: str, source: Path | None = None, **changes: Any) -> tuple[Path, Path, dict[str, Any]]:
    """The lab scope (or `source`) under this engagement, with changes, signed by a new operator key: path, public key, verified scope."""
    doc = yaml.safe_load((source or ROOT / "examples" / "scope" / "lab.yaml").read_text())
    doc["scope"].update(changes, engagement=engagement_id)
    path = tmp_path / f"{engagement_id}.yaml"
    path.write_text(yaml.safe_dump(doc))
    private, public = tmp_path / f"{engagement_id}.key", tmp_path / f"{engagement_id}.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    return path, public, scope.verify(path, public)


def docker(*args: str, daemon: daemons.Daemon | None = None, **options: Any) -> subprocess.CompletedProcess[str]:
    """One docker command on the lanes daemon Knight uses (daemons.lanes), with its --host and its environment.

    Text output is captured and the command has a time limit; a caller reads the return code itself.
    """
    daemon = daemon or daemons.lanes()
    options = {"capture_output": True, "text": True, "timeout": DOCKER_SECONDS, **options}
    return subprocess.run(daemon.argv(*args), env=daemon.env(), check=False, **options)


def ps(*args: str, daemon: daemons.Daemon | None = None) -> list[str]:
    """What one docker ps prints, word by word; a docker ps that fails fails the test, since it proves nothing about what runs."""
    out = docker("ps", *args, daemon=daemon)
    if out.returncode != 0:
        raise AssertionError(f"docker ps {' '.join(args)} failed: {out.stderr.strip()[-300:]}")
    return out.stdout.split()


def tool_running(engagement_id: str) -> bool:
    """Whether a tool container of this engagement runs on the lanes daemon now: neither a guard nor a name lookup's container.

    A hostname call starts the lookup's guard and the lookup before the tool's guard and the tool, so two labelled
    containers can be the lookup alone; a halt test that waits for the tool waits for this.
    """
    names = ps("--filter", f"label=knight.engagement={engagement_id}", "--format", "{{.Names}}")
    return any(not name.startswith("knight-resolve-") and not name.endswith("-guard") for name in names)


def attached() -> list[str]:
    """Engagements whose Knight tool or guard containers are running on the lanes daemon right now."""
    return sorted(set(ps("--filter", "label=knight.engagement", "--format", '{{.Label "knight.engagement"}}')))


def wait_stopped(engagement_id: str, started: float, seconds: float) -> float:
    """Seconds from `started` (a time.monotonic reading) until no container of this engagement runs on the lanes daemon.

    The wait fails once `seconds` have passed with a container still listed, and when a docker ps fails, so a
    halt that stopped nothing never passes.
    """
    daemon = daemons.lanes()
    while True:
        left = ps("-q", "--filter", f"label=knight.engagement={engagement_id}", daemon=daemon)
        elapsed = time.monotonic() - started
        if not left:
            return elapsed
        if elapsed >= seconds:
            raise AssertionError(f"containers {left} still running {elapsed:.1f} seconds after the halt")
        time.sleep(0.1)
