"""A recorder for the flushes a write asks for, by the inode of the file or folder flushed.

It replaces `os.fsync` and the `F_FULLFSYNC` (51) request of `fcntl.fcntl`, so a test can check which files
and folders were flushed, how, and in what order, on any platform. A full flush request is answered without
reaching the drive, or refused as a volume that does not support it when `refuse` is set.
"""

from __future__ import annotations

import errno
import fcntl
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

F_FULLFSYNC = 51


class Flushes:
    def __init__(self, monkeypatch: Any, *, refuse: bool = False, note: Callable[[], Any] | None = None) -> None:
        # (how, inode, what `note` said at the time): how is "full" for F_FULLFSYNC, "fsync" for os.fsync.
        self.calls: list[tuple[str, int, Any]] = []
        real_fsync, real_fcntl = os.fsync, fcntl.fcntl

        def fsync(fd: int) -> None:
            self.calls.append(("fsync", os.fstat(fd).st_ino, note() if note else None))
            real_fsync(fd)

        def full(fd: int, cmd: int, *args: Any) -> Any:
            if cmd != F_FULLFSYNC:
                return real_fcntl(fd, cmd, *args)
            self.calls.append(("full", os.fstat(fd).st_ino, note() if note else None))
            if refuse:
                raise OSError(errno.ENOTSUP, "Operation not supported")
            return 0

        monkeypatch.setattr(os, "fsync", fsync)
        monkeypatch.setattr(fcntl, "fcntl", full)

    def of(self, path: Path) -> list[tuple[int, str]]:
        """Each flush of `path` as (its place in the order, how)."""
        inode = path.stat().st_ino
        return [(i, how) for i, (how, ino, _) in enumerate(self.calls) if ino == inode]
