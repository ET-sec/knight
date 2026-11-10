"""Rebuild the recorded demo bundle under demo/ from the golden lab flow, then show what changed.

Run it from the repository root on a developer's machine, with KNIGHT_TEST_OPA naming an Open Policy Agent (OPA)
release binary, and review the diff before committing it. It runs no code of Knight's itself: it starts pytest on the
one builder test of tests/test_demo.py with KNIGHT_DEMO_WRITE=1 and PYTHONPATH=src, so the build runs inside the test
suite's private home and fakes (tests/demo_build.py). It refuses while CI is set, as the builder test does, so a run
meant to check the bundle never rewrites it.

The builder test skips outside CI when tests/conftest.py does not take the binary KNIGHT_TEST_OPA names, and pytest
then exits 0 with nothing rebuilt. So the script reads pytest's summary line and refuses unless it says that exactly
one test passed and nothing else happened, before it reports what changed.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEST = "tests/test_demo.py::test_a_fresh_build_has_the_committed_file_list_and_chain_length"
WATCHED = ("demo", "tests/fixtures/demo")
# The words of pytest's summary line that count an outcome; warnings are not outcomes.
OUTCOME = re.compile(r"(\d+) (passed|skipped|failed|errors?|xfailed|xpassed|deselected)\b")


def passed_alone(output: str) -> bool:
    """Whether pytest's last summary line in `output` counts one test passed and no other outcome."""
    lines = [line for line in output.splitlines() if line.strip()]
    if not lines:
        return False
    return OUTCOME.findall(lines[-1]) == [("1", "passed")]


def main() -> int:
    if "CI" in os.environ:
        print("refuse: CI is set; the demo bundle is rebuilt on a developer's machine and its diff reviewed", file=sys.stderr)
        return 2
    if not os.environ.get("KNIGHT_TEST_OPA"):
        print("refuse: set KNIGHT_TEST_OPA to an OPA release binary; the builder test runs the policy gate", file=sys.stderr)
        return 2
    env = {**os.environ, "KNIGHT_DEMO_WRITE": "1", "PYTHONPATH": str(ROOT / "src")}
    built = subprocess.run([sys.executable, "-m", "pytest", "-q", "-rA", "-p", "no:cacheprovider", TEST], cwd=ROOT, env=env,
                           check=False, capture_output=True, text=True)
    print(built.stdout, end="")
    print(built.stderr, end="", file=sys.stderr)
    if built.returncode != 0:
        print(f"the builder test failed with exit {built.returncode}; the bundle may be half written, so check git status", file=sys.stderr)
        return 1
    if not passed_alone(built.stdout):
        print("refuse: the builder test did not pass alone, so nothing was rebuilt; a skip means tests/conftest.py did not "
              "take the binary KNIGHT_TEST_OPA names, so check its path, SHA-256 and version", file=sys.stderr)
        return 1
    changed = subprocess.run(["git", "status", "--short", "--untracked-files=all", "--", *WATCHED], cwd=ROOT, check=True,
                             capture_output=True, text=True).stdout
    print(changed if changed else "nothing changed under demo/ or tests/fixtures/demo/\n", end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
