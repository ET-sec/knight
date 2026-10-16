"""Owner-only folders and files under the Knight home, and the one rule for an id that names one.

Engagement and run ids become folder and file names, so every module that
reads or writes by id checks it with `safe_id`: letters, digits, dot, dash
or underscore, 1 to 128 characters, and never `.` or `..`. Each caller
raises its own error with its own wording when the check fails.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

SAFE_ID = re.compile(r"[A-Za-z0-9_.-]{1,128}")


def safe_id(value: str) -> bool:
    """True when `value` can name a file or folder. A caller that may hold a non-string checks the type first."""
    return SAFE_ID.fullmatch(value) is not None and value not in (".", "..")


def private_dir(path: Path) -> Path:
    """Create each missing level owner-only; mkdir's mode covers only the last one otherwise."""
    for level in reversed([path, *path.parents]):
        if not level.exists():
            # Another writer may create it between the check and the mkdir.
            level.mkdir(mode=0o700, exist_ok=True)
    return path


def write_private(path: Path, data: bytes) -> None:
    """Write a new owner-only file. An existing file is never overwritten: that raises FileExistsError."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
