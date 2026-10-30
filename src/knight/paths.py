"""The Knight home, owner-only folders and files under it, and the one rule for an id that names one.

`home` is the one place that reads KNIGHT_HOME: every module takes the home
from it, directly or through `passkey.home` and `approval.default_ledger`, and
`scripts/check_repo.py` `check_home_reads` refuses a read in any other module
under src/knight.

Engagement and run ids become folder and file names, so every module that
reads or writes by id checks it with `safe_id`: letters, digits, dot, dash
or underscore, 1 to 128 characters, and never `.` or `..`. Each caller
raises its own error with its own wording when the check fails.
"""

from __future__ import annotations

import fcntl
import os
import re
import sys
import tempfile
from pathlib import Path

SAFE_ID = re.compile(r"[A-Za-z0-9_.-]{1,128}")
# macOS's fcntl command that asks the drive to write out its cache; Python's fcntl module names it only on macOS.
F_FULLFSYNC = 51


def home() -> Path:
    """The Knight home: the folder KNIGHT_HOME names, or `.knight` in the user's home folder when it names none."""
    return Path(os.environ.get("KNIGHT_HOME", Path.home() / ".knight"))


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


def flush(fd: int) -> None:
    """Flush `fd` to the drive itself, not only to the drive's cache, or raise OSError.

    On macOS `fsync` hands the data to the drive, which may keep it in a volatile cache; F_FULLFSYNC asks the drive
    to write its cache out. A volume that refuses F_FULLFSYNC (some network and external volumes) gets `fsync`, the
    most it offers. Elsewhere `fsync` is the full flush.
    """
    if sys.platform == "darwin":
        try:
            fcntl.fcntl(fd, F_FULLFSYNC)
            return
        except OSError:
            pass
    os.fsync(fd)


def fsync_dir(path: Path) -> None:
    """Flush folder `path`, so a file created, renamed or removed in it keeps its name after a power loss."""
    fd = os.open(path, os.O_RDONLY)
    try:
        flush(fd)
    finally:
        os.close(fd)


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view) :]


def write_private(path: Path, data: bytes) -> None:
    """Write a new owner-only file and flush it and its folder. An existing file is never overwritten: that raises FileExistsError."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        _write_all(fd, data)
        flush(fd)
    finally:
        os.close(fd)
    fsync_dir(path.parent)


def replace_private(path: Path, data: bytes) -> None:
    """Replace `path` with `data`, owner-only, through a temp file beside it that is flushed before it takes the name; then flush the folder.

    The temp file is new, with a name nobody can predict (tempfile.mkstemp opens it with O_CREAT and O_EXCL, mode 0600),
    so a link planted beside `path` is never followed. A temp file a failed write leaves is removed.
    """
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    tmp = Path(name)
    try:
        try:
            _write_all(fd, data)
            flush(fd)
        finally:
            os.close(fd)
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    fsync_dir(path.parent)


def shared(folder: Path) -> bool:
    """True when users other than the owner can write `folder`: its group or others hold the write bit."""
    return folder.stat().st_mode & 0o022 != 0
