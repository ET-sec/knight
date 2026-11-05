"""The event log: one line per event, of the one schema of events.py, in files outside every chain, queue and record.

`emit(kind, ...)` builds an event of a kind of `events.KINDS` (`events.make`), checks it, and appends it as one line
to `$KNIGHT_HOME/events/knightd.jsonl` for an event of knightd's own (no engagement), or to
`$KNIGHT_HOME/events/engagements/<engagement>/events.jsonl` for an engagement's. Each folder is made owner-only and
each file mode 0600. The folders and the file are opened one level at a time from the Knight home, each with
`O_NOFOLLOW`, so a link planted at any part below the home is never followed, and a part that is not a folder or a
regular file of this user, a FIFO included, is refused without waiting on it.

One event is one `os.write` of one line on an `O_APPEND` descriptor, so lines from two writers never interleave. A
file that would grow past `MAX_FILE_BYTES` with the next line is renamed to `<name>.1` first, which replaces the copy
there, so a log keeps at most two files; a lock of this process holds the rotation and the write together. Two
processes that write one file at its cap may each rename it, and then one `.1` copy is lost. Nothing is flushed to
the drive: the log is a record for people and adapters, and nothing decides from it.

An event that does not fit (`events.EventError`, a kind no row names included) and a write that fails never reach the
caller: `emit` returns False, and the first time each of the two causes comes, one `knightd: warning:` line on
standard error says so, naming neither the value nor the path. This module is one of knightd's own
(scripts/check_repo.py `KNIGHTD_MODULES`): it never writes the chain or the queue, and it runs no command and opens no
socket.
"""

from __future__ import annotations

import os
import stat
import sys
import threading
from typing import Any

from knight import events, paths
from knight.output import terminal as t

FOLDER = "events"
DAEMON_FILE = "knightd.jsonl"
ENGAGEMENTS = "engagements"
ENGAGEMENT_FILE = "events.jsonl"
ROTATED = ".1"
# The size past which a log file is renamed to its one `.1` copy.
MAX_FILE_BYTES = 8 * 1024 * 1024
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
FILE_FLAGS = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC

# Held around a file's rotation and its write, never while standard error is written.
_lock = threading.Lock()
# The causes said once already: "refused" and "written".
_warned: set[str] = set()
_warning = threading.Lock()


class _NotOurs(OSError):
    """A folder or file of the log that is not a folder or a regular file of this user."""


def _warn(cause: str, why: str) -> None:
    with _warning:
        if cause in _warned:
            return
        _warned.add(cause)
    print(f"knightd: warning: {t(why)}; this warning is not repeated", file=sys.stderr)


def _own(fd: int, kind: int) -> None:
    found = os.fstat(fd)
    if stat.S_IFMT(found.st_mode) != kind or found.st_uid != os.geteuid():
        raise _NotOurs("a part of the event log is not this user's own")


def _folder(parent: int, name: str) -> int:
    """The folder `name` in `parent`, made owner-only when missing, opened without following a link."""
    try:
        os.mkdir(name, 0o700, dir_fd=parent)
    except FileExistsError:
        pass
    fd = os.open(name, DIR_FLAGS, dir_fd=parent)
    try:
        _own(fd, stat.S_IFDIR)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _append(folder: int, name: str, line: bytes) -> None:
    with _lock:
        try:
            size = os.stat(name, dir_fd=folder, follow_symlinks=False)
        except FileNotFoundError:
            size = None
        if size is not None and stat.S_ISREG(size.st_mode) and size.st_size + len(line) > MAX_FILE_BYTES:
            os.rename(name, name + ROTATED, src_dir_fd=folder, dst_dir_fd=folder)
        fd = os.open(name, FILE_FLAGS, 0o600, dir_fd=folder)
        try:
            _own(fd, stat.S_IFREG)
            if os.write(fd, line) != len(line):
                raise OSError("the event's line was written in part")
        finally:
            os.close(fd)


def _write(engagement: str | None, line: bytes) -> None:
    opened: list[int] = []
    try:
        opened.append(os.open(paths.home(), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC))
        opened.append(_folder(opened[-1], FOLDER))
        name = DAEMON_FILE
        if engagement is not None:
            opened.append(_folder(opened[-1], ENGAGEMENTS))
            opened.append(_folder(opened[-1], engagement))
            name = ENGAGEMENT_FILE
        _append(opened[-1], name, line)
    finally:
        for fd in reversed(opened):
            os.close(fd)


def emit(kind: str, severity: int | None = None, engagement: str | None = None, call_id: str | None = None,
         **data: Any) -> bool:
    """Append one event of `kind` to its log: `severity` or the kind's default, `engagement` and `call_id` or null,
    and `data` as its kind names it. True once written; False, with one warning per cause, when the event does not
    fit or cannot be written. It never raises."""
    try:
        row = events.KINDS.get(kind)
        if row is None:
            raise events.EventError("the event's kind is not one of events.KINDS")
        line = events.encode(events.make(kind, row.category, row.severities[0] if severity is None else severity,
                                         engagement, call_id, data))
    except Exception as exc:  # noqa: BLE001 - an event that does not fit never reaches the caller
        why = str(exc) if isinstance(exc, events.EventError) else type(exc).__name__
        _warn("refused", f"an event was not logged, as it does not fit the event schema ({why})")
        return False
    try:
        _write(engagement, line)
    except Exception as exc:  # noqa: BLE001 - a log that cannot be written never fails what it logs
        reason = exc.strerror if isinstance(exc, OSError) and exc.strerror else type(exc).__name__
        if isinstance(exc, _NotOurs):
            reason = str(exc)
        _warn("written", f"an event could not be written to the event log ({reason}); later events may be lost too")
        return False
    return True
