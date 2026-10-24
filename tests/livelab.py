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
"""

from __future__ import annotations

import fcntl
import os
import secrets
import sys
from contextlib import contextmanager
import shutil
import subprocess
from pathlib import Path
from typing import Any

import yaml

from knight import scope

ROOT = Path(__file__).resolve().parents[1]
ENABLED = os.environ.get("KNIGHT_LAB_TESTS") == "1" and shutil.which("docker") is not None
# A fixed path per user: TMPDIR differs between shells and tools on one machine, and every session must find one lock.
LOCK = Path(f"/tmp/knight-lab-tests-{os.getuid()}.lock")
# The one live test that removes the lab; conftest.py runs it last.
LAB_DOWN_TEST = "test_real_lab_comes_up_isolated_and_goes_down"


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


def tool_running(engagement_id: str) -> bool:
    """Whether a tool container of this engagement runs on this Docker host now: neither a guard nor a name lookup's container.

    A hostname call starts the lookup's guard and the lookup before the tool's guard and the tool, so two labelled
    containers can be the lookup alone; a halt test that waits for the tool waits for this.
    """
    out = subprocess.run(["docker", "ps", "--filter", f"label=knight.engagement={engagement_id}", "--format", "{{.Names}}"], capture_output=True, text=True, check=False)
    return any(not name.startswith("knight-resolve-") and not name.endswith("-guard") for name in out.stdout.split())


def attached() -> list[str]:
    """Engagements whose Knight tool or guard containers are running on this Docker host right now."""
    out = subprocess.run(["docker", "ps", "--filter", "label=knight.engagement", "--format", '{{.Label "knight.engagement"}}'], capture_output=True, text=True, check=False)
    return sorted({line for line in out.stdout.split() if line})
