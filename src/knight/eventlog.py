"""The event log: one line per event, of the one schema of events.py, in files outside every chain, queue and record.

`emit(kind, ...)` builds an event of a kind of `events.KINDS` (`events.make`), checks it, and appends it as one line
to `$KNIGHT_HOME/events/knightd.jsonl` for an event of no engagement, or to
`$KNIGHT_HOME/events/engagements/<engagement>/events.jsonl` for an engagement's. Despite its name, knightd.jsonl has two
writers: knightd logs its own events there, and `knight tools install` logs each `tool_installed` event there from the
command's own process (cli.py `_tools_install`), whether knightd runs or not. Each folder is made owner-only and
each file mode 0600. The folders and the file are opened one level at a time from the Knight home, each with
`O_NOFOLLOW`, so a link planted at any part below the home is never followed, and a part that is not a folder or a
regular file of this user, a FIFO included, is refused without waiting on it.

One event is one `os.write` of one line on an `O_APPEND` descriptor, so lines from two writers never interleave. A
file that would grow past `MAX_FILE_BYTES` with the next line is renamed to `<name>.1` first, which replaces the copy
there, so a log keeps at most two files; a lock of this process holds the rotation and the write together. Two
processes that write one file at its cap may each rename it, and then one `.1` copy is lost; a rename that finds the
file gone counts as done. A file whose last line is torn has it ended with a newline in the event's own write, so the
torn line is one a reader skips, as it does not parse, and the event stays whole. Nothing is flushed to the drive:
the log is a record for people and adapters, and nothing decides from it.

An event that does not fit (`events.EventError`, a kind no row names included) and a write that fails never reach the
caller: `emit` returns False, and the first time each of the two causes comes, one `knightd: warning:` line on
standard error says so, naming neither the value nor the path.

`export_chain(engagement)` mirrors the audit chain into `audit.jsonl` in the engagement's folder of the log, a file of
its own beside `events.jsonl`, capped and rotated as each file is, so an export from the chain's start never rotates the
engagement's error and notice events out. Each whole entry past the cursor (`audit.cursor` in the same folder: the byte
offset read to, and where the last line read starts and its SHA-256) becomes one `chain_entry` event that carries the
entry's seq, hash and kind at the entry's time, and nothing else of it. The chain is opened read-only with `O_NOFOLLOW`,
before any folder of the log is made, and its lock is never taken, so a torn last line waits for the next pass, and the
last whole line waits while its time is within `SETTLE_SECONDS` of the present, as audit.py writes a line before it
flushes it and cuts it back when the flush fails. A pass exports at most `EXPORT_LINES` entries and reads about
`EXPORT_BYTES`, so a long chain is exported over several passes of knightd's loop and never holds it. A line that is not
an entry of the chain's form is skipped and counted. A lost or bad cursor, or one whose last line the chain no longer
holds where it was read, exports the chain again from its start, so the mirror may repeat or lag and is never evidence;
the chain is. A chain that cannot be read warns once, as a write does. `behind()` names the engagements whose cursor
stops short of their chain's end, which knightd exports from its start, so a chain one knightd left behind is taken up
by the next. This module is one of knightd's own (scripts/check_repo.py `KNIGHTD_MODULES`): it never writes the chain or
the queue, and it runs no command and opens no socket. docs/events.md describes the logs for operators; docs/engineering/known-gaps.md,
Known gaps, says what they leave open: a log keeps real engagement ids, and `knight engagement close` purges none.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import stat
import sys
import threading
from datetime import UTC, datetime
from typing import Any, NamedTuple

from knight import audit, events, paths
from knight.output import terminal as t

FOLDER = "events"
DAEMON_FILE = "knightd.jsonl"
ENGAGEMENTS = "engagements"
ENGAGEMENT_FILE = "events.jsonl"
# The mirror of an engagement's audit chain, beside its events.jsonl and capped and rotated as each file is, so an
# export from the chain's start never pushes the engagement's other events out.
AUDIT_FILE = "audit.jsonl"
ROTATED = ".1"
# The size past which a log file is renamed to its one `.1` copy.
MAX_FILE_BYTES = 8 * 1024 * 1024
# The audit export's cursor, in an engagement's folder of the log: the byte offset of its chain the last pass read to,
# and, past the first byte, where the last line it read starts and that line's SHA-256, which the next pass finds
# there before it goes on.
CURSOR_FILE = "audit.cursor"
CURSOR_BYTES = 20 + 1 + 20 + 1 + 64
CURSOR = re.compile(rb"([0-9]{1,20})(?: ([0-9]{1,20}) ([0-9a-f]{64}))?")
READ_BYTES = 1024 * 1024
# What one pass of the audit export takes at most, so a long chain never holds knightd's loop, its heartbeat or its
# dead man's switch: the entries it exports, and the bytes it reads past the cursor once a newline is among them.
EXPORT_LINES = 1000
EXPORT_BYTES = 1024 * 1024
# The chain's last whole line waits while its time is within this many seconds of the present: audit._write_entry
# writes a line before it flushes it, and cuts it back when the flush fails.
SETTLE_SECONDS = 2
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
FILE_FLAGS = os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC
READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC

# Held around a file's rotation and its write, never while standard error is written.
_lock = threading.Lock()
# The causes said once already: "refused", "written" and "exported".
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


def _own(fd: int, kind: int, what: str = "a part of the event log") -> None:
    found = os.fstat(fd)
    if stat.S_IFMT(found.st_mode) != kind or found.st_uid != os.geteuid():
        raise _NotOurs(f"{what} is not this user's own")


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
            # A file gone by the rename was rotated by another process already.
            with contextlib.suppress(FileNotFoundError):
                os.rename(name, name + ROTATED, src_dir_fd=folder, dst_dir_fd=folder)
        fd = os.open(name, FILE_FLAGS, 0o600, dir_fd=folder)
        try:
            _own(fd, stat.S_IFREG)
            end = os.fstat(fd).st_size
            if end and os.pread(fd, 1, end - 1) != b"\n":
                line = b"\n" + line
            if os.write(fd, line) != len(line):
                raise OSError("the event's line was written in part")
        finally:
            os.close(fd)


def _close(opened: list[int]) -> None:
    for fd in reversed(opened):
        os.close(fd)


def _folders(engagement: str | None) -> list[int]:
    """The Knight home, the log's folder and, for an engagement, its folders, opened one level at a time; the last
    is the folder its file lives in. The caller closes them (`_close`)."""
    opened: list[int] = []
    try:
        opened.append(os.open(paths.home(), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC))
        opened.append(_folder(opened[-1], FOLDER))
        if engagement is not None:
            opened.append(_folder(opened[-1], ENGAGEMENTS))
            opened.append(_folder(opened[-1], engagement))
    except BaseException:
        _close(opened)
        raise
    return opened


def _write(engagement: str | None, line: bytes) -> None:
    opened = _folders(engagement)
    try:
        _append(opened[-1], DAEMON_FILE if engagement is None else ENGAGEMENT_FILE, line)
    finally:
        _close(opened)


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


class Export(NamedTuple):
    """What one pass of `export_chain` did: the entries it logged, the lines it skipped, whether the chain may hold
    more whole lines past where it stopped, which a later pass exports, and the whole lines it read to do it, at most
    EXPORT_LINES, those a failed write left unlogged included."""

    exported: int
    skipped: int
    more: bool = False
    read_lines: int = 0


class Cursor(NamedTuple):
    """Where the last pass stopped: the byte offset of the chain it read to, and where the last line it read starts
    and that line's SHA-256 in hex, both None at the first byte."""

    offset: int
    start: int | None = None
    digest: str | None = None


def _cursor(folder: int) -> Cursor:
    """The cursor the last pass wrote, or the first byte when there is none or it holds anything but one: an offset
    alone at the first byte, and past it the offset, the start of its last line and that line's hash."""
    try:
        fd = os.open(CURSOR_FILE, READ_FLAGS, dir_fd=folder)
    except FileNotFoundError:
        return Cursor(0)
    try:
        _own(fd, stat.S_IFREG, "the audit export's cursor")
        text = os.read(fd, CURSOR_BYTES + 1)
    finally:
        os.close(fd)
    found = CURSOR.fullmatch(text)
    if found is None or int(found[1]) == 0 or found[2] is None or int(found[2]) >= int(found[1]):
        return Cursor(0)
    return Cursor(int(found[1]), int(found[2]), found[3].decode("ascii"))


def _holds(chain: int, cursor: Cursor) -> bool:
    """Whether the chain still holds the cursor's last line where it was read: a whole line from its start, after a
    newline or at the first byte, to the offset, with the same SHA-256."""
    if cursor.start is None or cursor.digest is None:
        return cursor.offset == 0
    length = cursor.offset - cursor.start
    line = os.pread(chain, length, cursor.start)
    before = os.pread(chain, 1, cursor.start - 1) if cursor.start else b"\n"
    return (len(line) == length and line.endswith(b"\n") and before == b"\n"
            and hashlib.sha256(line).hexdigest() == cursor.digest)


def behind() -> list[str]:
    """The engagements whose cursor stops short of their chain's size, each a folder of the log, sorted: the chains a
    knightd before this one had not exported to their end, as one that exits leaves them. One stat of each chain,
    and the cursor's few bytes, are all it reads. A folder or cursor that is not this user's, or a chain that cannot
    be found, is passed over, and nothing is made, written or warned: the export of each engagement it names warns."""
    found: list[str] = []
    opened: list[int] = []
    try:
        opened.append(os.open(paths.home(), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC))
        for name in (FOLDER, ENGAGEMENTS):
            opened.append(os.open(name, DIR_FLAGS, dir_fd=opened[-1]))
            _own(opened[-1], stat.S_IFDIR)
        for engagement in sorted(os.listdir(opened[-1])):
            if not paths.safe_id(engagement):
                continue
            try:
                folder = os.open(engagement, DIR_FLAGS, dir_fd=opened[-1])
                try:
                    _own(folder, stat.S_IFDIR)
                    offset = _cursor(folder).offset
                finally:
                    os.close(folder)
                size = os.stat(audit.chain_path(engagement), follow_symlinks=False).st_size
            except Exception:  # noqa: BLE001 - an engagement that cannot be looked at is passed over
                continue
            if offset < size:
                found.append(engagement)
    except Exception:  # noqa: BLE001 - a log that cannot be looked at names no engagement, and never fails a start
        pass
    finally:
        _close(opened)
    return found


def _set_cursor(folder: int, cursor: Cursor) -> None:
    """Replace the cursor with `cursor`, through a file of this process's that is renamed over it."""
    temp = f"{CURSOR_FILE}.{os.getpid()}.tmp"
    text = str(cursor.offset) if cursor.start is None else f"{cursor.offset} {cursor.start} {cursor.digest}"
    line = text.encode("ascii")
    try:
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | READ_FLAGS, 0o600, dir_fd=folder)
        try:
            _own(fd, stat.S_IFREG, "the audit export's cursor")
            if os.write(fd, line) != len(line):
                raise OSError("the cursor was written in part")
        finally:
            os.close(fd)
        os.replace(temp, CURSOR_FILE, src_dir_fd=folder, dst_dir_fd=folder)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(temp, dir_fd=folder)
        raise


def _read_from(fd: int, offset: int) -> tuple[bytes, bool]:
    """The chain's bytes from `offset`, READ_BYTES at a time, until EXPORT_BYTES are read with a newline among them
    or the chain ends, so a line longer than the bound is still read whole; and whether the read reached the chain's
    size, which a read that stops at the bound may do too."""
    chunks: list[bytes] = []
    size, whole = 0, False
    while chunk := os.pread(fd, READ_BYTES, offset + size):
        chunks.append(chunk)
        size += len(chunk)
        whole = whole or b"\n" in chunk
        if size >= EXPORT_BYTES and whole:
            return b"".join(chunks), offset + size >= os.fstat(fd).st_size
    return b"".join(chunks), True


def _settling(event: dict[str, Any] | None, now: datetime) -> bool:
    """Whether a chain line whose event is `event` is too new to export: its time within SETTLE_SECONDS of `now`
    either way, so a clock set back holds it no longer than a clock set forward."""
    if event is None:
        return False
    when = datetime.strptime(event["time"], events.TIME_FORMAT).replace(tzinfo=UTC)
    return abs((now - when).total_seconds()) < SETTLE_SECONDS


def _entry_event(engagement: str, line: str) -> dict[str, Any] | None:
    """The chain_entry event of one whole chain line, or None when the line is no entry with an int seq, a 64 hex
    hash, a lowercase kind and a time in the chain's form. Only those four are read, and nothing is verified."""
    try:
        entry = json.loads(line)
    except (ValueError, RecursionError):
        return None
    if not isinstance(entry, dict):
        return None
    seq, digest, kind, when = (entry.get(key) for key in ("seq", "hash", "kind", "time"))
    if (type(seq) is not int or seq < 0 or type(digest) is not str or events.HASH.fullmatch(digest) is None
            or type(kind) is not str or events.KIND.fullmatch(kind) is None
            or type(when) is not str or events.TIME.fullmatch(when) is None):
        return None
    try:
        now = datetime.strptime(when, events.TIME_FORMAT).replace(tzinfo=UTC)
        return events.make("chain_entry", "audit", events.INFORMATIONAL, engagement, None,
                           {"seq": seq, "hash": digest, "entry_kind": kind}, now=now)
    except (ValueError, events.EventError):
        return None


def export_chain(engagement: str) -> Export:
    """Log each whole line of `engagement`'s chain written since the last pass as one `chain_entry` audit event in
    its mirror file, AUDIT_FILE, with the entry's time and its seq, hash and kind alone, and move the cursor past it;
    a line that is no such entry is skipped and counted. A pass takes at most EXPORT_LINES lines and reads about
    EXPORT_BYTES past the cursor, and says when the chain may hold more, which the next pass goes on with. The chain
    is read as it is, opened to read with no link followed and no wait on a first-in, first-out pipe, and never
    verified, locked or written, so a torn last line waits for a later pass, and the last whole line waits while its
    time is within SETTLE_SECONDS of the present. A cursor past the chain's end, or whose last line the chain no
    longer holds where it was read, as when audit.py cut back a line whose flush failed, restarts at the chain's first
    byte, and a lost one re-exports every entry: the events may repeat, and a reader keeps the last one exported per
    (engagement, seq). An engagement with no chain writes nothing. It never raises: a chain or log that cannot be read
    or written exports what it could and warns once, and a pass that fails once it has read whole lines says the
    chain may have more, so a later pass tries again, and still counts the lines it read (Export.read_lines)."""
    if type(engagement) is not str or not paths.safe_id(engagement):
        return Export(0, 0)
    exported = skipped = taken = 0
    more = took = False
    opened: list[int] = []
    try:
        try:
            opened.append(os.open(audit.chain_path(engagement), READ_FLAGS))
        except FileNotFoundError:
            return Export(0, 0)
        chain = opened[0]
        _own(chain, stat.S_IFREG, "the audit chain")
        opened.extend(_folders(engagement))
        folder = opened[-1]
        cursor = _cursor(folder)
        at = cursor if cursor.offset <= os.fstat(chain).st_size and _holds(chain, cursor) else Cursor(0)
        read, ended = _read_from(chain, at.offset)
        whole, _ = audit.whole_lines(read.decode("utf-8", "surrogateescape"))
        lines = whole.split("\n")[:-1]
        took = bool(lines)
        taken = min(len(lines), EXPORT_LINES)
        more = len(lines) > EXPORT_LINES or not ended
        now = datetime.now(UTC)
        try:
            for n, line in enumerate(lines[:EXPORT_LINES]):
                event = _entry_event(engagement, line)
                if ended and n == len(lines) - 1 and _settling(event, now):
                    more = True
                    break
                if event is None:
                    skipped += 1
                else:
                    _append(folder, AUDIT_FILE, events.encode(event))
                    exported += 1
                raw = line.encode("utf-8", "surrogateescape") + b"\n"
                at = Cursor(at.offset + len(raw), at.offset, hashlib.sha256(raw).hexdigest())
        finally:
            if at != cursor:
                _set_cursor(folder, at)
    except Exception as exc:  # noqa: BLE001 - an export that fails never fails knightd's loop
        reason = exc.strerror if isinstance(exc, OSError) and exc.strerror else type(exc).__name__
        if isinstance(exc, _NotOurs):
            reason = str(exc)
        _warn("exported", f"an audit chain could not be exported to the event log ({reason})")
        # A pass that failed once it had read whole lines left some of them, or the cursor past them, unwritten, so a
        # later pass tries again from the cursor.
        more = more or took
    finally:
        _close(opened)
    return Export(exported, skipped, more, taken)
