"""Every test runs under umask 022, whatever mask the shell that started pytest had (tests/conftest.py UMASK).

Pipeline-rules row 54: on 2026-11-14 four tests (the doctor's internal ranges row, two `knight continue` tests and an
internal mode owner's proof test) failed when rerun one by one from a shell at the default umask 002 and passed in the
locked whole suite, which sets 022. The files those tests write came out group writable, and Knight rightly refused
them. A bare `pytest` call now runs every test under 022, as the suite launcher does. Both tests failed before the
conftest set the mask: the second at once, the first whenever pytest was started at 002.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import childenv
import pytest

ROOT = Path(__file__).resolve().parents[1]
HERE = "tests/test_conftest_umask.py::test_this_test_runs_under_umask_022"


def _mask() -> int:
    mask = os.umask(0)
    os.umask(mask)
    return mask


# Read when this module is collected: after tests/conftest.py is imported and before any fixture runs, so a mask set
# late (in a fixture, or after collection) fails the test below.
MASK_AT_IMPORT = _mask()


def test_this_test_runs_under_umask_022(tmp_path):
    assert MASK_AT_IMPORT == 0o022
    assert _mask() == 0o022
    made = tmp_path / "made"
    made.write_text("")
    assert made.stat().st_mode & 0o777 == 0o644


@pytest.mark.parametrize("workers", [[], ["-n", "2"]], ids=["one process", "xdist workers"])
def test_a_bare_pytest_started_at_umask_002_still_runs_its_tests_at_022(tmp_path, workers):
    # With -n the test runs in an xdist worker, so a mask set only where xdist's main process never reaches fails
    # it; CI's shards run with -n auto.
    def loose() -> None:
        os.umask(0o002)

    done = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-p", "no:randomly", f"--basetemp={tmp_path / 'bt'}", *workers, HERE],
        check=False,
        cwd=ROOT,
        env=childenv.child_env(tmp_path / "home", TMPDIR=str(tmp_path), KNIGHT_TEST_OPA=""),
        preexec_fn=loose,
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert done.returncode == 0, done.stdout[-2000:] + done.stderr[-2000:]
    assert "1 passed" in done.stdout
