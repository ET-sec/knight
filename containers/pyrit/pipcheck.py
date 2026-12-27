"""The PyRIT image build's check of the installed tree, run once after pip installs the lock with --no-deps.

--no-deps turns pip's own check of the tree off, since base2048 has no Linux arm64 wheel and the lock installs it on
x86_64 alone (overrides.txt). This step runs pip check and compares its lines with the list the build's
architecture expects: none on x86_64, the one missing base2048 on aarch64. Any other line, or any other machine, fails
the build. The Dockerfile copies this file in for that step alone and removes it after.
"""

from __future__ import annotations

import platform
import subprocess
import sys

EXPECTED = {
    "x86_64": [],
    "aarch64": ["pyrit 1.2.1 requires base2048, which is not installed."],
}
CLEAN = "No broken requirements found."
CHECK = ("-m", "pip", "check", "--disable-pip-version-check")


def unexpected(machine: str, lines: list[str]) -> str | None:
    """Why pip check's `lines` on `machine` fail the build, or None when they are the list that machine expects."""
    got = [] if lines == [CLEAN] else lines
    if machine in EXPECTED and got == EXPECTED[machine]:
        return None
    return f"pip check on {machine} gave lines this build does not expect: {got!r}"


def main() -> int:
    done = subprocess.run([sys.executable, *CHECK], capture_output=True, text=True, check=False)
    why = unexpected(platform.machine(), (done.stdout + done.stderr).splitlines())
    if why is not None:
        sys.stderr.write(why + "\n")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
