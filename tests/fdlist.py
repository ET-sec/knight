"""The descriptors this process holds open, for tests that check a file was closed.

Linux lists them in /proc/self/fd; macOS has no /proc and lists them in /dev/fd (the macOS triage of main 04694f2e,
row 5). Either listing holds its own descriptor while it is read.
"""

from __future__ import annotations

import os

FD_DIR = "/proc/self/fd" if os.path.isdir("/proc/self/fd") else "/dev/fd"


def names() -> list[str]:
    """The names in the folder that lists this process's open descriptors, one a descriptor number."""
    return os.listdir(FD_DIR)


def count() -> int:
    """How many names that folder holds."""
    return len(names())
