"""The command a call has in flight, named in a small file for as long as it runs.

A call is bound to the worker thread that runs it (`bind`) and unbound when its result lands (`unbind`); knightd's
pump is the one place meant to bind. A site that may wait a long time on something outside Knight runs inside
`in_flight(label)`: on a bound thread that writes `$KNIGHT_HOME/run/inflight/<call id>.json` and removes it again
when the command returns, or puts back the enclosing command's file when one was in flight. On a thread with no call
bound, such as `knight run --call` without `--detach`, it does nothing at all. `read` gives the files back, checked,
to a reader such as `knight status`, which can then name the command a call has in flight and how long it has run.

The file holds exactly seven keys: `v` (1), the call id, the engagement id, the label, `since` (wall-clock seconds
from `clock`), and the pid and start time of the process that wrote it, so status can tell a record of the running
knightd from one a dead knightd left. The label comes from the fixed vocabulary `LABELS`, the call id is 32
lowercase hexadecimal characters and the engagement id passes `paths.safe_id`, so the file never holds an argument,
a target, a call document or an error text. A label outside `LABELS` raises ObserveError before anything is
written.

The files are volatile (`paths.replace_volatile`, no drive flush): a crash may lose one, which costs only a line of
status, and nothing decides from them. A write or a remove that fails is reported once as a `knightd: warning:`
line on standard error and never reaches the caller, so observing a call never fails it. This module is one of
knightd's own (scripts/check_repo.py `KNIGHTD_MODULES`): it never writes the chain or the queue, and it runs no
command and opens no socket. LIMITATIONS.md says what the record leaves open: one label so far, no stage, and
files any same-user code can forge, which can only mislead knight status.
"""

from __future__ import annotations

import contextlib
import json
import math
import os
import re
import stat
import sys
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from typing import Any, NamedTuple

from knight import anchor, paths
from knight.output import terminal as t

# The fixed vocabulary of commands a file may name. A label joins only with the site that uses it.
LABELS = ("docker image inspect",)
VERSION = 1
# The largest file `read` takes, in bytes.
MAX_BYTES = 4096
CALL_ID = re.compile(r"[0-9a-f]{32}")
OPEN_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC
KEYS = ("v", "call_id", "engagement", "label", "since", "pid", "started")

# Wall-clock seconds for `since`; a test may replace it.
clock: Callable[[], float] = time.time
# The start time of the process that writes the files, from knightd.process_started; knightd sets it once, and it is
# None in any other process.
STARTED: float | None = None


class ObserveError(ValueError):
    """A label outside LABELS, or an id that is not one. The message never repeats the value it refused."""


class Found(NamedTuple):
    """What `read` found: each record that passed every check, and how many files it skipped."""

    records: list[dict[str, Any]]
    skipped: int


class _Binding(threading.local):
    def __init__(self) -> None:
        self.call: tuple[str, str] | None = None
        # The commands in flight on this thread, outermost first, each with its start time.
        self.stack: list[tuple[str, float]] = []


_bound = _Binding()
_warned = False
_warning = threading.Lock()


def _warn(what: str, exc: OSError | anchor.AnchorError) -> None:
    """Say once per process that an in-flight file could not be written or removed. Only the system's own words for
    the error are printed, never the path or a value of the call."""
    global _warned
    with _warning:
        if _warned:
            return
        _warned = True
    reason = exc.strerror if isinstance(exc, OSError) and exc.strerror else type(exc).__name__
    why = (f"an in-flight file could not be {what} ({reason}); knight status may not name the command a call has in "
           "flight, and this warning is not repeated")
    print(f"knightd: warning: {t(why)}", file=sys.stderr)


def _location() -> Path:
    return paths.home() / "run" / "inflight"


def folder() -> Path:
    """`$KNIGHT_HOME/run/inflight`, made owner-only."""
    return paths.private_dir(_location())


def bind(call_id: str, engagement: str) -> None:
    """Attach call `call_id` of `engagement` to the calling thread, in place of any call bound before.

    ObserveError when `call_id` is not 32 lowercase hexadecimal characters or `engagement` fails `paths.safe_id`.
    """
    if type(call_id) is not str or CALL_ID.fullmatch(call_id) is None:
        raise ObserveError("a call id is 32 lowercase hexadecimal characters")
    if type(engagement) is not str or not paths.safe_id(engagement):
        raise ObserveError("an engagement id is 1 to 128 letters, digits, dots, dashes or underscores")
    _bound.call = (call_id, engagement)
    _bound.stack = []


def unbind() -> None:
    """Detach the calling thread's call, if any. Its file, if one is left, is `clear`'s to remove."""
    _bound.call = None
    _bound.stack = []


@contextlib.contextmanager
def in_flight(label: str) -> Iterator[None]:
    """Name `label` as the bound call's command in flight while the block runs; do nothing on an unbound thread.

    ObserveError, before anything is written, when `label` is not in LABELS.
    """
    if type(label) is not str or label not in LABELS:
        raise ObserveError("the command is not in observe.LABELS, the fixed vocabulary of commands a call may name")
    call = _bound.call
    if call is None:
        yield
        return
    stack = _bound.stack
    since = clock()
    stack.append((label, since))
    _write(call, label, since)
    try:
        yield
    finally:
        stack.pop()
        if stack and _bound.call == call and _bound.stack is stack:
            _write(call, *stack[-1])
        else:
            _remove(call[0])


def _write(call: tuple[str, str], label: str, since: float) -> None:
    record = {"v": VERSION, "call_id": call[0], "engagement": call[1], "label": label, "since": since,
              "pid": os.getpid(), "started": STARTED}
    try:
        paths.replace_volatile(folder() / f"{call[0]}.json", json.dumps(record, sort_keys=True).encode("ascii"))
    except (OSError, anchor.AnchorError) as exc:
        _warn("written", exc)


def _remove(call_id: str) -> None:
    try:
        os.unlink(_location() / f"{call_id}.json")
    except FileNotFoundError:
        pass
    except (OSError, anchor.AnchorError) as exc:
        _warn("removed", exc)


def clear(call_ids: Iterable[str]) -> None:
    """Remove the files of the calls named. A name that is not a call id is passed over, since no file has it."""
    for call_id in call_ids:
        if type(call_id) is str and CALL_ID.fullmatch(call_id) is not None:
            _remove(call_id)


def sweep() -> None:
    """Remove every file in the folder, whatever it holds: a knightd that starts owns none of them yet."""
    try:
        fd = os.open(_location(), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return
    except (OSError, anchor.AnchorError) as exc:
        _warn("removed", exc)
        return
    try:
        for name in os.listdir(fd):
            try:
                if not stat.S_ISDIR(os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode):
                    os.unlink(name, dir_fd=fd)
            except FileNotFoundError:
                pass
            except OSError as exc:
                _warn("removed", exc)
    except OSError as exc:
        _warn("removed", exc)
    finally:
        os.close(fd)


def read() -> Found:
    """Every in-flight record in the folder that passes each check, and a count of the files that do not.

    A file is read only when its name is a call id with `.json`, it opens with O_NOFOLLOW and O_NONBLOCK, it is a
    regular file of this user of at most MAX_BYTES, and it holds a JSON object with exactly KEYS, each of its type,
    `v` 1, a label in LABELS, its own call id and a safe engagement id. Anything else is counted and passed over;
    nothing here raises on a bad file. A temp file a write leaves for an instant (its name starts with a dot) is
    neither read nor counted. A missing folder is nothing in flight, and is not made; a folder that cannot be opened
    counts as one skipped.
    """
    try:
        fd = os.open(_location(), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return Found([], 0)
    except (OSError, anchor.AnchorError):
        return Found([], 1)
    records: list[dict[str, Any]] = []
    skipped = 0
    try:
        try:
            names = sorted(os.listdir(fd))
        except OSError:
            return Found([], 1)
        for name in names:
            if name.startswith("."):
                continue
            try:
                record = _read_one(name, fd)
            except FileNotFoundError:
                continue
            # RecursionError: Python 3.11's JSON scanner stops at the recursion limit, so a file of 2000 nested
            # brackets, under MAX_BYTES, raises it there; 3.12 and later read that file as a list, which fails _valid.
            except (OSError, ValueError, RecursionError):
                record = None
            if record is None:
                skipped += 1
            else:
                records.append(record)
    finally:
        os.close(fd)
    return Found(records, skipped)


def _read_one(name: str, folder_fd: int) -> dict[str, Any] | None:
    stem = name.removesuffix(".json")
    if stem == name or CALL_ID.fullmatch(stem) is None:
        return None
    fd = os.open(name, OPEN_FLAGS, dir_fd=folder_fd)
    try:
        found = os.fstat(fd)
        if not stat.S_ISREG(found.st_mode) or found.st_uid != os.geteuid() or found.st_size > MAX_BYTES:
            return None
        raw = os.read(fd, MAX_BYTES + 1)
    finally:
        os.close(fd)
    if len(raw) > MAX_BYTES:
        return None
    record = json.loads(raw.decode("utf-8"))
    return record if _valid(record, stem) else None


def _number(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _valid(record: object, call_id: str) -> bool:
    if not isinstance(record, dict) or sorted(record) != sorted(KEYS):
        return False
    engagement = record["engagement"]
    started = record["started"]
    return (type(record["v"]) is int and record["v"] == VERSION
            and record["call_id"] == call_id
            and type(engagement) is str and paths.safe_id(engagement)
            and record["label"] in LABELS and type(record["label"]) is str
            and _number(record["since"])
            and type(record["pid"]) is int and record["pid"] > 0
            and (started is None or _number(started)))
