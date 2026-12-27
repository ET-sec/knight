"""The stage a call is in and the command it has in flight, named in a small file for as long as they last.

A call is bound to the worker thread that runs it (`bind`) and unbound when its result lands (`unbind`); knightd's
pump is the one place meant to bind. A site that may wait a long time on something outside Knight runs inside
`in_flight(label)`, and a stretch of the call runs inside `stage(name)`: on a bound thread each writes
`$KNIGHT_HOME/run/inflight/<call id>.json` and, when its block ends, puts back what the call had before, the
enclosing command or stage, or removes the file when there was neither. On a thread with no call bound, such as
`knight run --call` without `--detach`, they do nothing at all. `read` gives the files back, checked, to a reader
such as `knight status`, which can then name the command a call has in flight, or the stage it is in when no command
is, and how long it has been there.

The file holds exactly eight keys: `v` (`INFLIGHT_VERSION`, 2), the call id, the engagement id, the stage, the label,
`since` (wall-clock seconds from `clock`), and the pid and start time of the process that wrote it, so status can
tell a record of the running knightd from one a dead knightd left. The stage is one of the fixed `STAGES` or null,
the label one of the fixed `LABELS` or null, and never both null; `since` is the label's start when one is set and
else the stage's. The call id is 32 lowercase hexadecimal characters and the engagement id passes `paths.safe_id`,
so the file never holds an argument, a target, a call document or an error text. A label outside `LABELS` or a stage
outside `STAGES` raises ObserveError before anything is written. A version 1 file, which a knightd before stages
wrote, is skipped and counted; knightd sweeps the folder as it starts.

The files are volatile (`paths.replace_volatile`, no drive flush): a crash may lose one, which costs only a line of
status, and nothing decides from them. A write or a remove that fails is reported once as a `knightd: warning:`
line on standard error and never reaches the caller, so observing a call never fails it. This module is one of
knightd's own (scripts/check_repo.py `KNIGHTD_MODULES`): it never writes the chain or the queue, and it runs no
command and opens no socket. docs/engineering/known-gaps.md says what the record leaves open: the sites that name a stage or a command
are only those run.py, osint.py, container.py, guard.py, images.py, doh.py and supply.py hold, and any same-user code
can forge a file, which can only mislead knight status.

The pump's record, `$KNIGHT_HOME/run/pump.json` (`PUMP_FILE`), says that knightd's pump thread stopped on an
exception, so knight status does not read a knightd that takes up no more submissions as one that runs them. The pump
writes it once as its loop leaves by an exception (`pump_stopped`), never on a stop, in the same way as the in-flight
files: volatile, owner-only, through a temp file of a name nobody can predict. It holds exactly `PUMP_KEYS`: `v` (1),
a reason from the fixed vocabulary `PUMP_REASONS`, which names the kind of exception and never its text, and the pid
and start time of the knightd that wrote it. knightd removes it once it holds the lock as it starts, and under the
lock as it closes (`clear_pump`). `read_pump` gives it back, checked, to knight status, which names it the running
knightd's only when its pid and start time are the lock holder's, and stale otherwise. Same-user code can forge it as
it can an in-flight file, which can only mislead knight status.

knightd's heartbeat, `$KNIGHT_HOME/run/heartbeat.json` (`HEARTBEAT_FILE`), says when its loop last made a healthy
pass: one whose queue read answered and whose pump thread was alive. The loop alone writes it (`heartbeat`), on its
own thread, so a wedged loop leaves it old. It holds exactly `HEARTBEAT_KEYS`: `v` (1), the pid and start time of the
knightd that wrote it, and the time by `clock`. It is written, removed (`clear_heartbeat`) and read
(`read_heartbeat`) as the pump's record is, by the same checks, and status takes it as the running knightd's on the
same terms. docs/events.md describes it beside the event logs.

A chain's lock sidecar, `$KNIGHT_HOME/run/locks/<engagement>.json`, names the process that holds the engagement's
audit chain under its exclusive lock, so a wait that runs out can say who held it. audit.py's exclusive writers,
`append` and `repair`, write it once they hold the lock (`hold_chain`) and remove it before they let go
(`let_chain`); a shared reader and the halt write none. It holds exactly `LOCK_KEYS`: `v` (1), the holder's pid and
start time and `what`, one word of `LOCK_WHAT`. It is volatile and owner-only as the pump's record is, and a write or
remove that fails is passed over in silence, so a sidecar never fails a chain write. `chain_holder` reads it by the
same checks and gives it back only while its pid is alive; audit.LockTimeout then names that pid and that word and
nothing else of the file. Same-user code can forge one, which can only mislead that message.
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
LABELS = ("docker image inspect", "waiting on the install lock", "docker build", "doh lookup", "docker run", "opa eval",
          "guard start", "guard drop", "chain lock wait")
# The fixed stages a call passes through, in order; a file names the one the bound call is in.
STAGES = ("qualify", "prepare", "commit", "start", "collect")
# The version of the pump's record and the heartbeat, and of an in-flight file, which gained its stage in version 2.
VERSION = 1
INFLIGHT_VERSION = 2
# The largest file `read` takes, in bytes.
MAX_BYTES = 4096
CALL_ID = re.compile(r"[0-9a-f]{32}")
OPEN_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC
KEYS = ("v", "call_id", "engagement", "stage", "label", "since", "pid", "started")
# The record the pump leaves in the run folder when its loop stops on an exception, and why it may say it stopped:
# the kind of exception, by its class, never its text.
PUMP_FILE = "pump.json"
PUMP_REASONS = ("runtime_error", "memory_error", "os_error", "exception")
PUMP_KEYS = ("v", "reason", "pid", "started")
# knightd's heartbeat in the run folder, written by its loop on a healthy pass (knightd.Daemon.beat).
HEARTBEAT_FILE = "heartbeat.json"
HEARTBEAT_KEYS = ("v", "pid", "started", "time")
# A chain's lock sidecar in the run folder's `locks` folder, and the fixed words for what holds the lock: audit.append
# and audit.repair, its exclusive writers.
LOCKS_FOLDER = "locks"
LOCK_WHAT = ("append", "repair")
LOCK_KEYS = ("v", "pid", "started", "what")

# Wall-clock seconds for `since`; a test may replace it.
clock: Callable[[], float] = time.time
# The start time of the process that writes the files, from knightd.process_started; knightd sets it once, and it is
# None in any other process.
STARTED: float | None = None


class ObserveError(ValueError):
    """A label outside LABELS, a stage outside STAGES, or an id that is not one. The message never repeats the value
    it refused."""


class Found(NamedTuple):
    """What `read` found: each record that passed every check, and how many files it skipped."""

    records: list[dict[str, Any]]
    skipped: int


class _Binding(threading.local):
    def __init__(self) -> None:
        self.call: tuple[str, str] | None = None
        # The commands in flight on this thread, outermost first, each with its start time.
        self.stack: list[tuple[str, float]] = []
        # The stage the call is in, with its start time; None before the first.
        self.stage: tuple[str, float] | None = None


_bound = _Binding()
_warned = False
_warning = threading.Lock()
# Whether a heartbeat that could not be written has been said once already; only knightd's loop writes it.
_heartbeat_warned = False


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
    _bound.stage = None


def unbind() -> None:
    """Detach the calling thread's call, if any. Its file, if one is left, is `clear`'s to remove."""
    _bound.call = None
    _bound.stack = []
    _bound.stage = None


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
    stack.append((label, clock()))
    _show(call)
    try:
        yield
    finally:
        stack.pop()
        if _bound.call == call and _bound.stack is stack:
            _show(call)
        else:
            _remove(call[0])


@contextlib.contextmanager
def stage(name: str) -> Iterator[None]:
    """Name `name` as the stage the bound call is in while the block runs, and put back the stage it was in before;
    do nothing on an unbound thread. A command in flight inside the stage is named beside it.

    ObserveError, before anything is written, when `name` is not in STAGES.
    """
    if type(name) is not str or name not in STAGES:
        raise ObserveError("the stage is not in observe.STAGES, the fixed stages a call passes through")
    call = _bound.call
    if call is None:
        yield
        return
    stack = _bound.stack
    outer = _bound.stage
    _bound.stage = (name, clock())
    _show(call)
    try:
        yield
    finally:
        if _bound.call == call and _bound.stack is stack:
            _bound.stage = outer
            _show(call)
        else:
            _remove(call[0])


def _show(call: tuple[str, str]) -> None:
    """Write the bound call's file with its stage and its innermost command, `since` the command's start when one
    is in flight and else the stage's; remove the file when the call has neither."""
    named = _bound.stage
    label: str | None
    if _bound.stack:
        label, since = _bound.stack[-1]
    elif named is not None:
        label, since = None, named[1]
    else:
        _remove(call[0])
        return
    _write(call, None if named is None else named[0], label, since)


def _write(call: tuple[str, str], named: str | None, label: str | None, since: float) -> None:
    record = {"v": INFLIGHT_VERSION, "call_id": call[0], "engagement": call[1], "stage": named, "label": label,
              "since": since, "pid": os.getpid(), "started": STARTED}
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
    `v` INFLIGHT_VERSION, a stage in STAGES or null, a label in LABELS or null and not both null, its own call id and
    a safe engagement id. Anything else is counted and passed over;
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
    """A finite float, or an integer no larger in size than 2**53. json.loads reads an integer of any length up to
    Python's digit limit, and math.isfinite raises OverflowError on one past the largest float, so an integer is
    never handed to it."""
    if type(value) is float:
        return math.isfinite(value)
    return type(value) is int and abs(value) <= 2**53


def _valid(record: object, call_id: str) -> bool:
    if not isinstance(record, dict) or sorted(record) != sorted(KEYS):
        return False
    engagement = record["engagement"]
    started = record["started"]
    return (type(record["v"]) is int and record["v"] == INFLIGHT_VERSION
            and record["call_id"] == call_id
            and type(engagement) is str and paths.safe_id(engagement)
            and (record["stage"] is None or (type(record["stage"]) is str and record["stage"] in STAGES))
            and (record["label"] is None or (type(record["label"]) is str and record["label"] in LABELS))
            and (record["stage"] is not None or record["label"] is not None)
            and _number(record["since"])
            and type(record["pid"]) is int and record["pid"] > 0
            and (started is None or _number(started)))


def _pump_path() -> Path:
    return paths.home() / "run" / PUMP_FILE


def pump_stopped(reason: str) -> None:
    """Write the pump's record that its loop stopped for `reason`, with this process's pid and STARTED, in place of
    any record there. A write that fails is one `knightd: warning:` line and never raises.

    ObserveError, before anything is written, when `reason` is not in PUMP_REASONS.
    """
    if type(reason) is not str or reason not in PUMP_REASONS:
        raise ObserveError("the reason is not in observe.PUMP_REASONS, the fixed vocabulary of why the pump stopped")
    record = {"v": VERSION, "reason": reason, "pid": os.getpid(), "started": STARTED}
    try:
        paths.replace_volatile(paths.private_dir(_pump_path().parent) / PUMP_FILE,
                               json.dumps(record, sort_keys=True).encode("ascii"))
    except (OSError, anchor.AnchorError) as exc:
        cause = exc.strerror if isinstance(exc, OSError) and exc.strerror else type(exc).__name__
        why = f"the record that the pump stopped could not be written ({cause}); knight status cannot name the stopped pump"
        print(f"knightd: warning: {t(why)}", file=sys.stderr)


def clear_pump() -> None:
    """Remove the pump's record, if one is there. knightd calls it under its lock, as it starts and as it closes, so
    it never removes a later knightd's record. A remove that fails is passed over: status names a record another
    process left stale."""
    try:
        os.unlink(_pump_path())
    except (OSError, anchor.AnchorError):
        pass


def _read_record(name: str, keys: tuple[str, ...]) -> dict[str, Any] | None:
    """The record `name` in the run folder, decoded, or None when there is none or it fails the checks every record
    of the run folder takes: a regular file of this user of at most MAX_BYTES, opened with no link followed and no
    wait on a first-in, first-out pipe, holding a JSON object with exactly `keys` and `v` 1. Never raises."""
    try:
        fd = os.open(paths.home() / "run" / name, OPEN_FLAGS)
    except Exception:  # noqa: BLE001 - a record that cannot be had is no record
        return None
    try:
        found = os.fstat(fd)
        if not stat.S_ISREG(found.st_mode) or found.st_uid != os.geteuid() or found.st_size > MAX_BYTES:
            return None
        raw = os.read(fd, MAX_BYTES + 1)
    except OSError:
        return None
    finally:
        os.close(fd)
    try:
        record = json.loads(raw.decode("utf-8")) if len(raw) <= MAX_BYTES else None
    except (ValueError, RecursionError):
        return None
    if not isinstance(record, dict) or sorted(record) != sorted(keys):
        return None
    return record if type(record["v"]) is int and record["v"] == VERSION else None


def _process(record: dict[str, Any]) -> bool:
    """Whether the record's pid is a pid and its start time a finite one or none."""
    pid, started = record["pid"], record["started"]
    return type(pid) is int and pid > 0 and (started is None or _number(started))


def read_pump() -> dict[str, Any] | None:
    """The pump's record (`pump_stopped`), or None when there is none or it fails a check: a regular file of this user
    of at most MAX_BYTES, opened with no link followed and no wait on a first-in, first-out pipe, holding a JSON object
    with exactly PUMP_KEYS, `v` 1, a reason in PUMP_REASONS, a pid and a finite start time or none. Never raises."""
    record = _read_record(PUMP_FILE, PUMP_KEYS)
    if record is None or type(record["reason"]) is not str or record["reason"] not in PUMP_REASONS:
        return None
    return record if _process(record) else None


def heartbeat() -> None:
    """Write knightd's heartbeat, `$KNIGHT_HOME/run/heartbeat.json`: this process's pid and STARTED and the time by
    `clock`, in place of the last, volatile and owner-only as the pump's record is. A write that fails is one
    `knightd: warning:` line the first time and never raises."""
    global _heartbeat_warned
    record = {"v": VERSION, "pid": os.getpid(), "started": STARTED, "time": clock()}
    try:
        paths.replace_volatile(paths.private_dir(paths.home() / "run") / HEARTBEAT_FILE,
                               json.dumps(record, sort_keys=True).encode("ascii"))
    except (OSError, anchor.AnchorError) as exc:
        if _heartbeat_warned:
            return
        _heartbeat_warned = True
        cause = exc.strerror if isinstance(exc, OSError) and exc.strerror else type(exc).__name__
        why = (f"the heartbeat could not be written ({cause}); knight status cannot show that the loop runs, and this "
               "warning is not repeated")
        print(f"knightd: warning: {t(why)}", file=sys.stderr)


def clear_heartbeat() -> None:
    """Remove knightd's heartbeat, if one is there. knightd calls it under its lock, as it starts and as it closes,
    as it does `clear_pump`. A remove that fails is passed over: status names a heartbeat another process left
    stale."""
    try:
        os.unlink(paths.home() / "run" / HEARTBEAT_FILE)
    except (OSError, anchor.AnchorError):
        pass


def read_heartbeat() -> dict[str, Any] | None:
    """knightd's heartbeat (`heartbeat`), or None when there is none or it fails a check: the checks `read_pump`
    makes, with exactly HEARTBEAT_KEYS, a pid, a finite start time or none and a finite time. Never raises."""
    record = _read_record(HEARTBEAT_FILE, HEARTBEAT_KEYS)
    if record is None or not _number(record["time"]):
        return None
    return record if _process(record) else None


def hold_chain(engagement: str, what: str) -> Path | None:
    """Write the lock sidecar of `engagement`'s chain, `$KNIGHT_HOME/run/locks/<engagement>.json`: this process's pid
    and STARTED and `what`, which must be in LOCK_WHAT. The caller holds the chain's exclusive lock. Returns the path
    written, or None when nothing was; never raises, so a sidecar never fails a chain write."""
    try:
        if type(what) is not str or what not in LOCK_WHAT or type(engagement) is not str or not paths.safe_id(engagement):
            return None
        record = {"v": VERSION, "pid": os.getpid(), "started": STARTED, "what": what}
        path = paths.private_dir(paths.home() / "run" / LOCKS_FOLDER) / f"{engagement}.json"
        paths.replace_volatile(path, json.dumps(record, sort_keys=True).encode("ascii"))
        return path
    except Exception:  # noqa: BLE001 - a sidecar is a hint for a message; the chain write goes on without it
        return None


def let_chain(path: Path | None) -> None:
    """Remove the lock sidecar `hold_chain` wrote, before the caller lets the chain's lock go. A remove that fails is
    passed over: `chain_holder` trusts a sidecar left behind only while its pid is alive."""
    if path is None:
        return
    try:
        os.unlink(path)
    except Exception:  # noqa: BLE001 - see the docstring
        pass


def chain_holder(engagement: str) -> dict[str, Any] | None:
    """The lock sidecar of `engagement`'s chain (`hold_chain`), or None when there is none, it fails a check or its
    process is gone: the checks `read_pump` makes, with exactly LOCK_KEYS, `what` in LOCK_WHAT, a pid and a finite start
    time or none, and then a pid that `os.kill(pid, 0)` finds. Never raises and never sends a signal."""
    if type(engagement) is not str or not paths.safe_id(engagement):
        return None
    record = _read_record(f"{LOCKS_FOLDER}/{engagement}.json", LOCK_KEYS)
    if record is None or type(record["what"]) is not str or record["what"] not in LOCK_WHAT or not _process(record):
        return None
    try:
        os.kill(record["pid"], 0)
    except Exception:  # noqa: BLE001 - no such process, or one of another user's: no holder this can name
        return None
    return record
