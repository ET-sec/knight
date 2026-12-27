"""knightd: the one process per Knight home that holds the queue and runs what it admits.

What this module holds:

- The run folder, `$KNIGHT_HOME/run` (`run_dir`). knightd refuses to start when it is not a folder this user owns, or
  when other users can write it, since its lock and later its sockets live there.
- The lock (`lock`): `flock(LOCK_EX | LOCK_NB)` on `run/knightd.pid`, held for the process's whole life, with the
  pid, the process's start time (`started`, and on Linux `ticks`, the start in clock ticks after boot) and the
  file's own device and inode numbers (`dev`, `ino`) written in after the lock is taken. A second knightd on the same
  home exits 2 naming the pid in the file. The kernel drops the lock when the process ends, however it ends. The file
  is emptied under the lock before the lock is let go (`Lock.release`), and also when `lock` fails once it holds the
  lock, since a client on Linux takes a file that names its own inode and a live process with its start time as that
  process's lock (intake.py `Client.holder`).
- The in-flight files (observe.py), `run/inflight`: once the lock is held, every file a knightd before it left there
  is removed (`observe.sweep`), and `observe.STARTED` takes this process's start time, which each record the pump's
  workers write names beside the pid.
- The pump's record, `run/pump.json` (observe.py), which the pump writes when its loop stops on an exception: removed
  once the lock is held, before the pump starts, and again under the lock as knightd closes or a start fails, so
  knight status names a stopped pump of the running knightd and reads any other record as stale.
- Its sockets (intake.py): `run/knightd.sock`, where calls are submitted, and `run/control.sock`, where an
  engagement is paused and continued, and a closed one's queue rows are purged (control.py). Both are bound owner-only on the main thread once the lock is held
  and before any thread starts, and each is served on threads of its own.
- The commit service (commitsvc.py), started once the sockets are bound. It opens the queue, takes a new epoch and is
  the only writer of queue.db and of knightd's own `sched` and `knightd_start` entries. It writes nothing to a chain
  that holds `engagement_closed`, and after each write that drops call documents it cuts the queue's write-ahead log
  to nothing. The reconcile the restart runs writes its own entries outside it, as `knight reconcile` does.
- The restart (`recover`), once the epoch is taken and before any token is written, so before any client is
  answered and before the pump takes a call. Each engagement with unfinished rows is settled from its own chain:
  - A closed engagement (its marker, or `engagement_closed` in its chain) is held and paused as `halted`, and
    nothing is written to its chain. When its chain verifies and holds `engagement_closed`, every row of it is purged
    first (`CommitService.purge_closed`): its queued and finished rows, and its leased and started rows, which only
    a knightd that is gone can hold at the restart; with its marker alone, every row stays as it was.
  - Its chain is read, verified (`audit.entries`). One that does not verify keeps the engagement paused
    (`chain_broken`) with its rows untouched, and knightd names `knight audit repair`.
  - When a row is leased or started under an older epoch, or a row's call reached its commit, the dead knightd
    died holding calls: that is a crash. The chain gets one `sched` crash entry counting those rows
    (`CommitService.crashed`), before anything settles them, and a continue past it takes a statement the operator
    signed (control.py). A restart that finds only queued rows writes none. Then `reconcile.reconcile` runs, so
    each open start whose call died with the old knightd gets its outcome. A reconcile that raises keeps the
    engagement paused (`reconcile_failed`) with its rows untouched, and so does one that could not look at an open
    start, since its lease could not be taken (its report's `unreached`), once its passes have run to their end.
  - A call reached its commit when the chain holds a `call_started` entry whose `call_id` is the row's: the entry
    run.py and osint.py write before anything runs (commit.py). Such a row is never queued again. It takes the
    final state of its outcome, the last `call` or `osint_query` entry naming that start (`reconcile._outcome`), or
    `abandoned` when reconcile left it none. A leased row whose call has no start goes back to queued, keeping its
    lease count and its call document, and the engagement's chain gets one `sched` requeue entry counting them. A
    row started in the queue with no start in the chain is `abandoned`, since whether its call ran cannot be told.
  - A submission whose admit entry was never recorded on it (`admit_seq`) takes the admit entry the chain holds for
    it, or one written now and marked recovered.
  - The engagement is paused: a flag with reason `knightd_restart`, unless a flag is there already, which is kept.
    No call of it starts before the operator's knight continue.
  Every step reads the queue and the chain again, so a knightd that dies during the restart leaves what the next
  one settles in the same way. An engagement the restart could not settle is settled by knight continue, which runs
  it again first (control.py). Whether a call started is read from the chain alone, never from a clock.
- The calls an older knightd queued in plaintext (`withdraw_unsealed`), once the restart is done and before any token
  is written: each engagement that is not closed takes one `sched` withdraw entry for its queued rows whose document is
  not sealed, and each of them moves to `refused`, waiting `payload_unsealed`, with its document dropped, so none of
  them runs. knightd warns with the count and says to submit them again. A closed engagement's are left as they are,
  held as halted, until its purge takes them; one whose chain does not verify keeps them until the knight continue
  that settles it, which withdraws them the same way (`withdraw_unsealed_of`) before its pause lifts.
- The lanes a decoy stopped (`rebuild_lanes`, control.LaneHolds), once the restart is done: held again from each lane
  flag and each chain's `lane_stopped` entries, each held until an operator continue names its lane
  (control.chain_lanes), so neither a restart nor a crash reopens a lane.
- The epoch's tokens (tokens.py): the operator's is written to `run/operator.token` once the epoch is known.
- The purge knight close asks for (`purge_closed_engagement`): while a knightd holds the lock it is asked on
  control.sock with the operator's token; while none does, the lock is taken for the purge alone and the rows go
  through `commitsvc.purge_offline`, so no knightd can start beside it; there every row of the engagement goes, the
  leased and started ones a dead knightd left as well. A knightd that took the lock in between is asked once, and
  keeps only the rows its own epoch leased. A knightd that does not answer, or any other failure, is named, with the step to finish it.
- The pauses (control.py): before either socket is served, every pause flag in `$KNIGHT_HOME/pause` holds its
  engagement and is recorded once; `Daemon.serve` reads the folder again every `POLL_SECONDS`, so a flag written
  beside a running knightd holds within that. Then the control socket and the intake start, and the intake takes
  submissions, which admission.py admits or refuses whole.
- The scheduler (sched.py), built before any thread with `[scheduler] slots` from knight.toml; a value it refuses
  stops the start, naming the file.
- The pump (pump.py), started last: one thread that takes up admitted submissions, the engagements in turn, each
  while fewer than `slots` batches of its class hold a slot or may take one, fewer than four times that many are
  under way across all engagements and fewer than three times that many of its engagement, and runs each beside the
  others through `dispatch.execute_many`, under the one scheduler, leasing and finishing its rows through the commit
  service.
- The dead man's switch (deadman.py), set up from `$KNIGHT_HOME/alerts.toml` and the pinned certificate bundle
  before any socket or thread; once the pump runs knightd prints its state, never the address, and records it in
  `run/deadman.json` for knight status, and logs it as a `deadman_state` event, a code only (eventlog.py).
  `Daemon.serve` ticks it after each poll, so it pings only from a loop whose queue read answered and whose pump
  thread is alive, and `Daemon.close` stops it before it closes anything.
- The heartbeat (`Daemon.beat`): on the same healthy passes, the loop writes `run/heartbeat.json` (observe.py) every
  `HEARTBEAT_SECONDS` and logs the `heartbeat` and `capacity` events to `events/knightd.jsonl` every
  `HEARTBEAT_EVENT_SECONDS`, so a wedged loop leaves the file old. The start and the close remove the file under the
  lock. docs/events.md describes the heartbeat and the logs for operators.
- The audit export (`Daemon.export`): every `EXPORT_SECONDS` at the least, each poll exports the new entries of the
  audit chains of the engagements it read with unfinished rows to their mirror files, as `chain_entry` events
  (eventlog.export_chain), a bounded part of each chain per pass, so a long one is exported over several passes and
  never holds the loop. A pass takes up no further engagement once it has read `eventlog.EXPORT_LINES` lines, each
  engagement counted for one at the least and for the lines a failed write left too, so with many chains behind it
  still reads fewer than twice that, and the next pass starts at the first engagement it did not reach. A start
  takes up each chain a knightd before it left behind (eventlog.behind). It reads each chain without its lock and
  never writes one.
- The environment a knightd is started with (`clean_env`): built from nothing in the caller's environment, so a
  variable an agent planted there never reaches it (decision B10). Its PATH is the fixed `SAFE_PATH` and the folder
  of this Python, so a docker installed elsewhere is not found. The knight command starts it as
  `python -P -s -m knight.knightd`, so neither the folder it starts in nor the user's site folder is on its module
  path. knightd's own code reads only KNIGHT_HOME, through `paths.home`, and the calls it runs see this environment.
- Its life (`Daemon.serve`): a SIGTERM, SIGHUP or SIGINT asks it to stop, and it exits 0 with its queue as it was;
  a second signal exits at once. With no unfinished call and no open connection for `IDLE_SECONDS` it exits 0; a
  connection accepted between two polls counts as open, and the queued calls of a held, halted or closed engagement
  are unfinished, so while a pass's queue read finds any queued it does not exit idle; nor while its queue read
  fails, which never counts as idle. Reads that fail are said in run/knightd.log at most once every
  `QUEUE_WARN_SECONDS`, as they start failing and while they go on, and the queue answering again at once after a
  stretch of failures that was said, so reads that fail and answer in turn write at most two lines a minute and
  count the starts and answers held back on them (`Daemon.log_read`). One window is left: a submission whose connection is accepted after the idle
  pass reads the accepted count and before that pass sets the stop event is either admitted, its calls left queued
  for the next knightd's restart, or refused `stopping`; it is never taken and lost. When it is admitted, knightd
  still exits idle and its idle line says no call is unfinished. Once it is stopping the intake refuses a submission
  (`stopping`). The lock goes with it either way, and so do its sockets and its token file. Before that exit the pump takes no more
  calls and lets each running one finish and be recorded; every call it never took stays queued.
- The stack dump (`_take_dump`): while `main` runs, SIGUSR1 has faulthandler write every thread's stack to standard
  error, which is run/knightd.log, and knightd is meant to keep running; on Python 3.14 the dump can end it, and with
  standard error closed nothing is registered and the signal's default ends it (docs/events.md). Each frame names its
  file, line and function, and no
  value, so no argument or target is written. `main` gives the signal back as it found it when it returns.

`main` checks the edition first, as `knight` does, then the home (strictly, against the anchor), then the run
folder, the lock and the sockets, and only then opens the queue. Every refusal prints one `refuse:` line and exits 2.
knightd never forks; the runners that are planned will be spawned as new programs.
"""

from __future__ import annotations

import argparse
import ctypes
import faulthandler
import fcntl
import json
import os
import pwd
import signal
import socket
import stat
import struct
import sys
import threading
import time
from pathlib import Path
from types import FrameType
from typing import Any

import knight
from knight import (anchor, audit, commitsvc, control, deadman, eventlog, events, intake, observe, passkey, paths, pump,
                    queuestore, reconcile, sched, tokens)
from knight.output import terminal as t

IDLE_SECONDS: float = 60
POLL_SECONDS: float = 0.25
# How often a healthy pass of the loop writes the heartbeat file, and how often it logs the heartbeat and capacity
# events, in seconds.
HEARTBEAT_SECONDS: float = 5
HEARTBEAT_EVENT_SECONDS: float = 60
# How often, in seconds at the least, the loop says in run/knightd.log that its queue reads fail, as they start
# failing or while they go on, whatever answered between (`Daemon.log_read`).
QUEUE_WARN_SECONDS: float = 60
# How often, in seconds at the least, the loop exports the new entries of the audit chains of the engagements it read
# to their event logs (eventlog.export_chain).
EXPORT_SECONDS: float = 5
PID_FILE = "knightd.pid"
# A fixed list, taken from nothing the caller set: Docker Desktop's and Homebrew's folders, then the system's.
SAFE_PATH = "/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin"
SIGNALS = (signal.SIGTERM, signal.SIGHUP, signal.SIGINT)
# The signal that has knightd write every thread's stack to its standard error, run/knightd.log; see docs/events.md for
# when that can end knightd instead.
DUMP_SIGNAL = signal.SIGUSR1
# The exit status of a knightd a second signal ended before it could stop in order.
EXIT_AT_ONCE = 1
# Ends the process without unwinding; a test stands a list's append in for it.
_exit_now = os._exit
# Why the restart pauses an engagement (`recover`).
RESTART = commitsvc.RESTART
CHAIN_BROKEN = "chain_broken"
RECONCILE_FAILED = "reconcile_failed"
# Why a queued call an older knightd stored in plaintext is withdrawn at start (`withdraw_unsealed`).
PAYLOAD_UNSEALED = "payload_unsealed"
# An engagement closed (its marker on disk, or engagement_closed in its chain) is held as halted and settled by nobody.
HALTED = pump.HALTED
# The states a dead knightd may have left a row in with its call possibly taken.
TAKEN = ("leased", "started")
# How long knight close waits for a running knightd's answer to a purge (`purge_closed_engagement`).
PURGE_SECONDS: float = 10
# What finishes a purge that failed, and one that left leased or started rows.
CLOSE_AGAIN = "run knight engagement close again"
# macOS's confstr name for the user's own temporary folder (_CS_DARWIN_USER_TEMP_DIR), which Python does not name.
DARWIN_USER_TEMP_DIR = 65537
# sysctl's name for one process's kinfo_proc on macOS: CTL_KERN, KERN_PROC, KERN_PROC_PID.
KERN_PROC_PID = (1, 14, 1)


class KnightdError(Exception):
    pass


class Locked(KnightdError):
    """Another knightd holds this home's lock."""

    def __init__(self, pid: int | None) -> None:
        self.pid = pid
        named = f"pid {pid}" if pid is not None else "its pid file does not name it yet"
        super().__init__(f"knightd already runs on this Knight home ({named})")


def run_dir() -> Path:
    """`$KNIGHT_HOME/run`, created owner-only; raise KnightdError when it is not a folder this user alone can write."""
    folder = paths.private_dir(paths.home() / "run")
    found = os.lstat(folder)
    if not stat.S_ISDIR(found.st_mode):
        raise KnightdError(f"{folder} is not a folder; knightd keeps its lock in a folder of its own")
    if found.st_uid != os.geteuid():
        raise KnightdError(f"{folder} is owned by user id {found.st_uid}, and knightd runs as {os.geteuid()}")
    if paths.shared(folder):
        raise KnightdError(f"other users can write {folder}; knightd starts only from an owner-only run folder "
                           f"(chmod 700 {folder})")
    return folder


class Lock:
    """The daemon lock, held while the descriptor is open."""

    def __init__(self, fd: int, path: Path) -> None:
        self.fd: int | None = fd
        self.path = path

    def release(self) -> None:
        if self.fd is None:
            return
        fd, self.fd = self.fd, None
        try:
            # Still under the lock, so no later holder's pid is cut.
            os.ftruncate(fd, 0)
        finally:
            os.close(fd)


def holder(fd: int) -> int | None:
    """The pid the lock file names, or None when it names none yet."""
    try:
        found = json.loads(os.pread(fd, 4096, 0) or b"null")
    except (OSError, ValueError):
        return None
    pid = found.get("pid") if isinstance(found, dict) else None
    return pid if type(pid) is int else None


def lock(folder: Path) -> Lock:
    """Take the daemon lock in `folder` and write this process's pid and start time, and the device and inode numbers
    of the file locked, which a client on Linux compares with the file it opened (intake.py `Client.holder`); raise
    Locked when it is held."""
    path = folder / PID_FILE
    try:
        # Never truncated before the lock is held: the file is the holder's until then.
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    except OSError as exc:
        raise KnightdError(f"cannot open the lock file {path}: {exc}") from exc
    taken = False
    try:
        found = os.fstat(fd)
        if not stat.S_ISREG(found.st_mode) or found.st_uid != os.geteuid():
            raise KnightdError(f"{path} is not a file this user owns")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Locked(holder(fd)) from None
        taken = True
        os.fchmod(fd, 0o600)
        os.ftruncate(fd, 0)
        me = os.getpid()
        written = json.dumps({"pid": me, "started": process_started(me), "ticks": _start_ticks(me),
                              "dev": found.st_dev, "ino": found.st_ino}).encode()
        os.pwrite(fd, written, 0)
        os.fsync(fd)
    except BaseException:
        if taken:
            # Still under the lock, so the file never names this process once the lock is gone.
            try:
                os.ftruncate(fd, 0)
            except OSError:
                pass
        os.close(fd)
        raise
    return Lock(fd, path)


def process_started(pid: int) -> float | None:
    """When process `pid` started, in seconds since the epoch, to the microsecond; None when there is no such process.

    With the pid it tells this knightd from a later process that was given the same pid.
    """
    if type(pid) is not int or pid <= 0:
        return None
    if sys.platform == "darwin":
        return _darwin_started(pid)
    return _linux_started(pid)


def _darwin_started(pid: int) -> float | None:
    libc = ctypes.CDLL(None, use_errno=True)
    libc.sysctl.argtypes = [ctypes.POINTER(ctypes.c_int), ctypes.c_uint, ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t),
                            ctypes.c_void_p, ctypes.c_size_t]
    name = (ctypes.c_int * 4)(*KERN_PROC_PID, pid)
    size = ctypes.c_size_t(0)
    if libc.sysctl(name, 4, None, ctypes.byref(size), None, 0) != 0 or size.value == 0:
        return None
    buf = ctypes.create_string_buffer(size.value)
    if libc.sysctl(name, 4, buf, ctypes.byref(size), None, 0) != 0 or size.value < 16:
        return None
    # kinfo_proc starts with extern_proc, whose first member is the start time, a timeval: seconds, then microseconds.
    seconds, micros = struct.unpack_from("=qi", buf.raw, 0)
    return round(int(seconds) + int(micros) / 1_000_000, 6)


def _start_ticks(pid: int) -> int | None:
    """When process `pid` started, in clock ticks after boot, on Linux; None elsewhere or when it cannot be read. One
    reader for knightd and its clients (intake.py `linux_process`), so the ticks knightd writes are the ones a client
    reads."""
    if not sys.platform.startswith("linux"):
        return None
    try:
        found = intake.linux_process(pid)
    except (OSError, ValueError, IndexError):
        return None
    return found[1] if found is not None else None


def _linux_started(pid: int) -> float | None:
    # The boot time /proc/stat gives is wall-clock seconds, which a step of the clock moves; the ticks are not.
    ticks = _start_ticks(pid)
    if ticks is None:
        return None
    try:
        boot = next(int(line.split()[1]) for line in Path("/proc/stat").read_text().splitlines() if line.startswith("btime "))
    except (OSError, StopIteration, ValueError, IndexError):
        return None
    return round(boot + ticks / os.sysconf("SC_CLK_TCK"), 6)


def _tmpdir(home: Path) -> str:
    """The user's own temporary folder on macOS; elsewhere, or when that cannot be had, an owner-only one in the home."""
    if sys.platform == "darwin":
        try:
            named = os.confstr(DARWIN_USER_TEMP_DIR)
        except (OSError, ValueError):
            named = None
        if named:
            try:
                found = os.lstat(named)
            except OSError:
                found = None
            if found is not None and stat.S_ISDIR(found.st_mode) and found.st_uid == os.geteuid() and not found.st_mode & 0o022:
                return named
    return str(paths.private_dir(Path(home).absolute() / "tmp"))


def clean_env(home: Path, package: Path | None = None) -> dict[str, str]:
    """The whole environment of a knightd started for `home`; nothing in it comes from the caller's environment.

    HOME is the user's home folder from the password database, PATH the fixed `SAFE_PATH` (where Docker Desktop and
    Homebrew put docker, then the system folders) and the folder of this Python, TMPDIR the user's own temporary folder, LANG C.UTF-8 and KNIGHT_HOME the home as an absolute path.
    PYTHONPATH is set only when the knight package (`package`, by default the one running) sits in a folder named
    src, a source tree, and then to that folder; an installed package needs none.
    """
    where = Path(knight.__file__).resolve().parent if package is None else Path(package).resolve()
    env = {
        "HOME": pwd.getpwuid(os.geteuid()).pw_dir,
        "PATH": f"{SAFE_PATH}:{Path(sys.executable).parent}",
        "TMPDIR": _tmpdir(home),
        "LANG": "C.UTF-8",
        **paths.home_env(home),
    }
    if where.parent.name == "src":
        env["PYTHONPATH"] = str(where.parent)
    return env


class Stop:
    """What a signal leaves: the first asks knightd to stop, the second ends it at once.

    A handler runs in the main thread, between two of its steps, so it takes no lock: serve() holds the event's own lock at
    each turn of its wait, and a signal that set the event there waited for that lock for ever, with knightd's lock and
    sockets still held. The count is a plain attribute: serve() sees it at its next turn, at most POLL_SECONDS
    after the pass under way, and sets the event itself; until then the intake still admits a submission, which stays queued."""

    def __init__(self) -> None:
        self.event = threading.Event()
        self.count = 0

    def signalled(self, signum: int, frame: FrameType | None) -> None:
        self.count += 1
        if self.count > 1:
            _exit_now(EXIT_AT_ONCE)


class Daemon:
    """A started knightd: its lock, its sockets, its commit service, its tokens and what stops it."""

    def __init__(self, held: Lock, commit: commitsvc.CommitService, stop: Stop, held_tokens: tokens.Tokens,
                 server: intake.Intake, steer: control.Control, runner: pump.Pump,
                 watch: deadman.DeadMan | None = None) -> None:
        self.held = held
        self.commit = commit
        self.stop = stop
        self.tokens = held_tokens
        self.intake = server
        self.control = steer
        self.pump = runner
        # The dead man's switch (deadman.py), off when none is given.
        self.watch = watch if watch is not None else deadman.DeadMan()
        # The engagements with unfinished rows the last poll read; empty when its read failed.
        self.unfinished: list[str] = []
        # When by time.monotonic the loop last wrote the heartbeat and last logged its health events; None before.
        self.beat_at: float | None = None
        self.logged_at: float | None = None
        # While the queue reads fail, when by time.monotonic they began failing, None while they answer; whether a line
        # has said this stretch of failures; and how long the last stretch lasted. When by time.monotonic a line last
        # said the reads fail, None before, kept when they answer so it paces the next start too; and how many starts
        # and answers were held back since the last line about the reads (`log_read`).
        self.unread_since: float | None = None
        self.unread_said = False
        self.unread_for: float = 0
        self.unread_said_at: float | None = None
        self.unread_held = 0
        # When by time.monotonic the loop last exported the chains, None before; and the engagements read since.
        self.exported_at: float | None = None
        self.to_export: set[str] = set()
        # Where the next export pass starts in the sorted engagements, when the last one stopped short of them all.
        self.export_from: str | None = None

    @property
    def holds(self) -> control.Holds:
        """The engagements this knightd holds, each with its reason."""
        return self.control.holds

    @property
    def connections(self) -> int:
        """Open client connections, on either socket; knightd is idle only at 0."""
        return self.intake.active + self.control.active

    def poll(self) -> bool:
        """Hold each engagement a pause flag names and record each flag's pause once (control.py), then hold as
        `halted` each engagement with unfinished rows whose halt or close is on disk and that has no hold yet, so a
        halt lifted before the pump looks at its engagement still needs knight continue. Then tell the scheduler
        which engagements are held (`Scheduler.set_held`), a continue's release included, and export the chains of
        the engagements read (`export`). Return whether the queue read answered, and keep what it read in
        `unfinished`; a failed read is taken as no engagement. A failed read is logged as `log_read` paces it, so
        reads that keep failing write a line a minute and not a line a pass."""
        self.control.poll()
        answered = True
        try:
            engagements = self.commit.unfinished_engagements()
        except (commitsvc.CommitError, queuestore.QueueError) as exc:
            self.log_read(f"{exc}", time.monotonic())
            engagements = []
            answered = False
        else:
            self.log_read(None, time.monotonic())
        self.unfinished = list(engagements)
        for engagement in engagements:
            self.pump.held(engagement)
        self.pump.sync_held()
        self.export(time.monotonic())
        return answered

    def log_read(self, failure: str | None, now: float) -> None:
        """`now` by time.monotonic, and `failure` what the pass's queue read raised, or None when it answered. Write a
        line to knightd's standard error, run/knightd.log, that says the reads fail, whether they start failing or go
        on failing, only when QUEUE_WARN_SECONDS have passed since the last such line, whatever answered between; and
        a line that says the queue answers again at once when its stretch of failures was said, and otherwise when
        QUEUE_WARN_SECONDS have passed since the last line that said the reads fail. So the reads write at most two
        lines a minute, however often they fail and answer in turn. Each start and answer held back is counted on the
        next line; on any other pass write nothing."""
        due = self.unread_said_at is None or now - self.unread_said_at >= QUEUE_WARN_SECONDS
        if failure is None:
            if self.unread_since is not None:
                self.unread_for = now - self.unread_since
                self.unread_since = None
                if self.unread_said:
                    self.unread_said = False
                    print(f"knightd: the queue answers again, after {self.unread_for:.0f} seconds in which it could "
                          "not be read", file=sys.stderr)
                    return
                self.unread_held += 1
            if self.unread_held and due:
                self.unread_said_at = now
                print(f"knightd: the queue answers again, after {self.unread_for:.0f} seconds in which it could not "
                      f"be read{_held_back(self.unread_held - 1)}", file=sys.stderr)
                self.unread_held = 0
            return
        if self.unread_since is None:
            self.unread_since = now
            self.unread_held += 1
        if not due:
            return
        self.unread_said_at = now
        if not self.unread_said:
            self.unread_said = True
            _warn(f"the queue could not be read to look for halted engagements: {failure}"
                  f"{_held_back(self.unread_held - 1)}")
            self.unread_held = 0
        else:
            _warn(f"the queue still cannot be read, {now - self.unread_since:.0f} seconds after its reads began "
                  f"failing: {failure}")

    def export(self, now: float) -> None:
        """`now` by time.monotonic: when EXPORT_SECONDS have passed since the last export, export the new entries
        of the audit chain of each engagement read with unfinished rows since then (eventlog.export_chain), so an
        engagement whose last call has just ended is exported once more, and of each whose last pass said its chain
        has more or that the start found behind. The export reads each chain and never writes it or takes its lock, and it never raises into the
        loop."""
        self.to_export.update(self.unfinished)
        if self.exported_at is not None and now - self.exported_at < EXPORT_SECONDS:
            return
        self.exported_at = now
        # A pass exports a bounded part of each chain, so an engagement whose chain has more is exported again next
        # time, whether or not it still has unfinished rows. It takes no further engagement once it has spent
        # EXPORT_LINES: each engagement costs the whole lines its export read, logged, skipped or left by a write that
        # failed, and one at the least, so however many are behind, or however their writes fail, it reads fewer than
        # twice that many lines and takes at most that many engagements; the next pass starts at the first one it did
        # not reach, so each is taken up in turn.
        names = sorted(self.to_export)
        if self.export_from is not None:
            names = [name for name in names if name >= self.export_from] + [name for name in names if name < self.export_from]
        self.export_from = None
        behind: set[str] = set()
        spent = 0
        for index, engagement in enumerate(names):
            if spent >= eventlog.EXPORT_LINES:
                self.export_from = engagement
                behind.update(names[index:])
                break
            found = eventlog.export_chain(engagement)
            spent += max(1, found.read_lines)
            if found.more:
                behind.add(engagement)
        self.to_export = set(self.unfinished) | behind

    def beat(self, healthy: bool, now: float) -> None:
        """On a healthy pass of the loop, `now` by time.monotonic: write the heartbeat file (observe.heartbeat) when
        HEARTBEAT_SECONDS have passed since the last write, and log the heartbeat and capacity events to knightd's
        own log when HEARTBEAT_EVENT_SECONDS have passed since they were last logged. An unhealthy pass does
        nothing, so a loop that cannot read its queue or has lost its pump leaves the heartbeat old. Neither the
        file nor the log ever raises into the loop."""
        if not healthy:
            return
        if self.beat_at is None or now - self.beat_at >= HEARTBEAT_SECONDS:
            self.beat_at = now
            observe.heartbeat()
        if self.logged_at is None or now - self.logged_at >= HEARTBEAT_EVENT_SECONDS:
            self.logged_at = now
            eventlog.emit("heartbeat")
            eventlog.emit("capacity", slots=self.pump.slots, engagements=len(self.unfinished))

    @property
    def epoch(self) -> int:
        return self.commit.epoch

    @property
    def stopping(self) -> threading.Event:
        return self.stop.event

    def signalled(self, signum: int, frame: FrameType | None) -> None:
        self.stop.signalled(signum, frame)

    @property
    def accepted(self) -> int:
        """Connections accepted so far, on either socket."""
        return self.intake.accepted + self.control.accepted

    def serve(self) -> int:
        """Wait until a signal asks knightd to stop or it has been idle `IDLE_SECONDS`; return the exit status, 0. A
        connection accepted since the last poll counts as one open then, so a client served whole between two polls
        starts the idle time again. Once idle, the stop event is set, so no submission is taken while it closes. The
        idle pass does not look at the accepted count or the queue again before it sets the event, so a submission
        accepted in between is either admitted, its calls left queued for the next knightd's restart, or refused
        `stopping`; it is never taken and lost, and when it is admitted knightd still exits idle with the idle line
        saying no call is unfinished. A pass
        reads the queue once, in its poll, and the idle check uses what that read kept (`unfinished`); a pass whose read
        did not answer starts the idle time again too, so a queue that cannot be read never counts as idle, and the
        loop runs on.

        After each poll it ticks the dead man's switch (deadman.py): active while an engagement has an unfinished
        row, and healthy only when that poll's queue read answered and the pump thread is alive, so a pass of a
        loop that cannot read its queue or has lost its pump sends nothing. On the same terms, and on this thread
        alone, it writes the heartbeat and logs knightd's health events (`beat`)."""
        idle_since = time.monotonic()
        seen = self.accepted
        # The count is asked after the wait, so a signal that came during it is not followed by one more pass.
        while not (self.stopping.wait(POLL_SECONDS) or self.stop.count):
            answered = self.poll()
            healthy = answered is True and self.pump.alive
            self.watch.tick(active=bool(self.unfinished), healthy=healthy)
            self.beat(healthy, time.monotonic())
            accepted = self.accepted
            came, seen = accepted != seen, accepted
            if answered is not True or self.unfinished or self.connections or came:
                idle_since = time.monotonic()
            elif time.monotonic() - idle_since >= IDLE_SECONDS:
                self.stopping.set()
                print(f"knightd: idle for {IDLE_SECONDS:g} seconds, with no unfinished call and no connection; "
                      "it exits", file=sys.stderr)
                return 0
        self.stopping.set()  # from here the intake refuses a submission
        print("knightd: a signal asked it to stop; every unfinished call stays in the queue", file=sys.stderr)
        return 0

    def close(self) -> None:
        """Stop the pump, which lets each running call finish and be recorded, stop taking connections on either
        socket, let each open one end and close the sockets, stop the commit service, take the token file, the pump's
        record of a stop (observe.clear_pump), the heartbeat (observe.clear_heartbeat) and the switch's record
        (deadman.clear_state) away, then let the lock go. The stop event is set first, so no submission is taken from here on. The dead man's switch stops before all of it and sends nothing more, so a
        stop with calls still queued sends no end ping, and its record says `deadman.STOPPING` from then on, so
        status never shows it on while the pump finishes. A send already in flight is waited for only after the lock
        is let go, at most TIMEOUT_SECONDS, so a receiver that hangs never holds the shutdown."""
        self.stopping.set()
        self.watch.stop()
        try:
            try:
                # Still under the lock: from here status shows the switch off while the pump lets its calls finish.
                deadman.record_state(self.held.path.parent, deadman.STOPPING, observe.STARTED)
            finally:
                self._close()
        finally:
            self.watch.wait()

    def _close(self) -> None:
        try:
            try:
                try:
                    try:
                        self.pump.stop()
                    finally:
                        self.intake.stop()
                finally:
                    self.control.stop()
            finally:
                try:
                    self.commit.stop()
                finally:
                    try:
                        self.tokens.forget()
                    finally:
                        # Under the lock still, so no later knightd's record is removed.
                        observe.clear_pump()
                        observe.clear_heartbeat()
                        deadman.clear_state(self.held.path.parent)
        finally:
            self.held.release()


def _warn(why: str) -> None:
    print(f"knightd: warning: {t(why)}", file=sys.stderr)


def _held_back(count: int) -> str:
    """The end of a line about the queue reads that counts the starts and answers held back before it, or nothing
    when none was (`Daemon.log_read`)."""
    if not count:
        return ""
    return f"; its reads began failing or answered again {count} more times since the last line about them"


def _switch_code(state: str) -> str:
    """The dead man's switch's state as the deadman_state event's code: never its address or a fault's words."""
    if state == deadman.ON:
        return "on"
    if state == deadman.NO_RECEIVER:
        return "off_no_receiver"
    if state == deadman.STOPPING:
        return "stopping"
    return "off_fault"


def _pause(engagement: str, reason: str, holds: control.Holds) -> None:
    """Hold the engagement and write its pause flag with `reason`, unless a flag is there already, which is kept and
    recorded as the operator left it. A flag that cannot be written leaves the hold in memory, which only continue
    releases."""
    holds.hold(engagement, reason)
    try:
        if control.read_pause(engagement) is not None:
            return
    except control.ControlError:
        # A flag is there and cannot be read: it holds the engagement already, and continue clears it.
        return
    except OSError as exc:
        _warn(f"the pause flag of {engagement} cannot be read ({exc}); it is held until knight continue")
        return
    try:
        control.write_pause(engagement, reason, commitsvc.KNIGHTD, os.getpid())
    except (control.ControlError, OSError) as exc:
        _warn(f"the pause flag of {engagement} could not be written ({exc}); it is held until knight continue")


def _chain(engagement: str) -> list[dict[str, Any]] | None:
    """The engagement's chain, verified; None, with a warning naming knight audit repair, when it does not verify."""
    try:
        return audit.entries(engagement)
    except (audit.AuditError, UnicodeDecodeError, ValueError) as exc:
        _warn(f"the audit chain of {engagement} does not verify ({exc}), so knightd cannot tell which of its calls "
              f"started; its calls stay as they were and it stays paused. Mend the chain with knight audit repair "
              f"{engagement}, then knight continue {engagement}")
        return None


def _starts(entries: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Each commit in the chain by its call id: the `call_started` entry run.py or osint.py wrote (commit.py)."""
    found: dict[str, dict[str, Any]] = {}
    for e in entries:
        data = e.get("data")
        if e.get("kind") == audit.CALL_STARTED and type(e.get("seq")) is int and isinstance(data, dict):
            call_id = data.get("call_id")
            if isinstance(call_id, str):
                found.setdefault(call_id, e)
    return found


def _admits(entries: list[dict[str, Any]]) -> dict[str, int]:
    """The sequence of each submission's sched admit entry in the chain, by its sub_id."""
    found: dict[str, int] = {}
    for e in entries:
        data = e.get("data")
        if (e.get("kind") == commitsvc.SCHED and isinstance(data, dict) and data.get("op") == "admit"
                and isinstance(data.get("sub_id"), str) and type(e.get("seq")) is int):
            found.setdefault(data["sub_id"], e["seq"])
    return found


def _purge_closed(commit: commitsvc.CommitService, engagement: str) -> None:
    """At the restart, purge a closed engagement's rows once its verified chain holds `engagement_closed`: the
    leased and started ones as well, since a knightd that is gone took them. One whose chain does not verify, or
    holds only the marker, keeps every row, as before."""
    try:
        entries = audit.entries(engagement)
    except (audit.AuditError, UnicodeDecodeError, ValueError):
        return
    if audit.closed_entry(entries) is None:
        return
    try:
        purged, kept = commit.purge_closed(engagement)
    except (commitsvc.CommitError, audit.AuditError, queuestore.QueueError, OSError) as exc:
        _warn(f"the queue rows of {engagement}, which is closed, could not be purged ({exc}); they stay as they were "
              f"and it stays held; {CLOSE_AGAIN} {engagement}")
        return
    count = f"{purged} queue row{'' if purged == 1 else 's'}"
    left = f"; {len(kept)} leased or started stay as they were: {', '.join(kept)}" if kept else ""
    print(f"knightd: {t(engagement)} is closed, so {count} of it were purged{t(left)}", file=sys.stderr)


def recover_engagement(commit: commitsvc.CommitService, engagement: str, holds: control.Holds,
                       pause: bool = True) -> str | None:
    """Settle what a dead knightd left of one engagement (module docstring, the restart), then pause it. Return None
    once it is settled, or the reason it could not be (`chain_broken`, `reconcile_failed`), with the engagement
    paused for that reason. With `pause` False, as knight continue runs it again (control.py), it neither pauses nor
    holds: the engagement is held already, and continue lets it go only on None."""

    def failed(reason: str) -> str:
        if pause:
            _pause(engagement, reason, holds)
        return reason

    if audit.marker_there(engagement):
        _purge_closed(commit, engagement)
        return failed(HALTED)
    entries = _chain(engagement)
    if entries is None:
        return failed(CHAIN_BROKEN)
    if audit.closed_entry(entries) is not None:
        _purge_closed(commit, engagement)
        return failed(HALTED)
    rows = commit.rows(engagement, queuestore.UNFINISHED)
    starts = _starts(entries)
    taken = sum(1 for r in rows if (r.state in TAKEN and (r.epoch is None or r.epoch < commit.epoch))
                or r.call_id in starts)
    if taken:
        # The dead knightd died holding calls: the crash is recorded before anything settles them, so a continue past
        # it takes a signed statement (control.py). Asked again on a continue, it writes nothing more.
        commit.crashed(engagement, taken)
        try:
            report = reconcile.reconcile(engagement)
        except Exception as exc:  # noqa: BLE001 - whatever stops reconcile leaves every row as it was
            _warn(f"knight reconcile {engagement} failed ({exc}), so knightd cannot settle the calls the last knightd "
                  "left; they stay as they were and the engagement stays paused")
            return failed(RECONCILE_FAILED)
        for why in report.get("left", []):
            _warn(f"reconcile of {engagement}: {why}")
        if report.get("unreached"):
            # An open start reconcile could not look at, since its lease could not be taken, or could not close, since the
            # chain took no entry: its containers may still run, or its row would read as settled. Reconcile raised there
            # before its passes learned to go on, and that stop is kept: both passes have run and every
            # entry the chain takes is written, and the rows stay as they were.
            _warn(f"knight reconcile {engagement} could not settle {len(report['unreached'])} of its open starts, so knightd cannot "
                  "settle the calls the last knightd left; they stay as they were and the engagement stays paused")
            return failed(RECONCILE_FAILED)
        if report.get("unswept"):
            # A call the orphan pass could not sweep, or a daemon it could not list, may hold the containers of a call
            # that never reached its commit. Requeued, that call would run under the same call id, attempt and run id
            # and meet those containers by name, so nothing is requeued until a reconcile has swept them.
            _warn(f"knight reconcile {engagement} could not sweep {', '.join(report['unswept'])} for the containers a dead "
                  "process left, so knightd requeues no call; the rows stay as they were and the engagement stays paused")
            return failed(RECONCILE_FAILED)
        entries = _chain(engagement)
        if entries is None:
            return failed(CHAIN_BROKEN)
        rows = commit.rows(engagement, queuestore.UNFINISHED)
        starts = _starts(entries)
    requeue: list[str] = []
    for row in rows:
        started = starts.get(row.call_id)
        if started is not None:
            found = reconcile._outcome(entries, started["seq"])
            status = found["data"].get("status") if found is not None else reconcile.ABANDONED
            state = status if status in queuestore.FINAL else "failed"
            commit.settle(row.call_id, state, found["seq"] if found is not None else None)
        elif row.epoch is None or row.epoch < commit.epoch:
            if row.state == "started":
                # Started in the queue with no start in the chain: whether the call ran cannot be told, so it is
                # never queued again.
                _warn(f"call {row.call_id} of {engagement} was started with no start in the chain; it is abandoned")
                commit.settle(row.call_id, reconcile.ABANDONED, None)
            elif row.state == "leased":
                requeue.append(row.call_id)
    if requeue:
        _, moved = commit.requeue(engagement, requeue)
        for call_id in sorted(set(requeue) - set(moved)):
            _warn(f"call {call_id} of {engagement} never reached its commit and could not be put back to queued; it "
                  "stays as it was")
    admits = _admits(entries)
    for sub_id in dict.fromkeys(r.sub_id for r in rows):
        sub = commit.submission(sub_id)
        if sub is not None and sub.admit_seq is None:
            commit.recover_admit(sub_id, admits.get(sub_id))
    if pause:
        _pause(engagement, RESTART, holds)
    return None


def recover(commit: commitsvc.CommitService, holds: control.Holds) -> set[str]:
    """The restart: settle and pause each engagement with unfinished rows, before any call can start. Return the
    engagements that could not be settled, which knight continue settles before it lets them go."""
    return {e for e in commit.unfinished_engagements() if recover_engagement(commit, e, holds) is not None}


def withdraw_unsealed(commit: commitsvc.CommitService) -> None:
    """Once the restart is done, withdraw `payload_unsealed` the queued calls an older knightd stored with their call
    documents in plaintext: one sched withdraw entry per engagement, and each row refused with its document dropped,
    so none of them runs (`withdraw_unsealed_of`). The rows of an engagement whose chain does not verify are left as
    they are and it takes no entry: it stays paused `chain_broken`, and the knight continue that settles it once the
    chain is mended withdraws them before its pause lifts. A closed engagement's rows are left as they are, held as
    halted: its purge takes them once its chain holds `engagement_closed`, and with its marker alone they stay. The
    pump opens no such document (`payload_unreadable`), so none of these runs either."""
    for engagement, call_ids in commit.unsealed().items():
        withdraw_unsealed_of(commit, engagement, call_ids)


def withdraw_unsealed_of(commit: commitsvc.CommitService, engagement: str, call_ids: list[str] | None = None) -> None:
    """Withdraw `payload_unsealed` the engagement's queued calls whose documents are in plaintext, `call_ids`, or
    every such call the queue holds when None, unless it is closed or its chain does not verify. Run by
    `withdraw_unsealed` at start, and after the restart a knight continue runs again settles the engagement."""
    if call_ids is None:
        call_ids = commit.unsealed().get(engagement, [])
    if not call_ids or audit.marker_there(engagement):
        return
    try:
        entries = audit.entries(engagement)
    except (audit.AuditError, UnicodeDecodeError, ValueError):
        # recover named knight audit repair for it already; the continue that settles it withdraws them.
        return
    if audit.closed_entry(entries) is not None:
        return
    moved = commit.withdraw(engagement, call_ids, PAYLOAD_UNSEALED)
    if moved:
        count = f"{len(moved)} call{'' if len(moved) == 1 else 's'}"
        _warn(f"{count} of {engagement} that an older knightd queued with their documents in plaintext were "
              f"withdrawn ({PAYLOAD_UNSEALED}) and never ran; submit them again with knight run --detach")


def _left(engagement: str, kept: list[str]) -> str | None:
    """None when a purge took every row of the engagement, else the step by hand that finishes it."""
    if not kept:
        return None
    return (f"{len(kept)} call{'' if len(kept) == 1 else 's'} of {engagement} were leased or started, so their queue "
            f"rows stay: {', '.join(kept)}; {CLOSE_AGAIN} once knightd has settled them")


def _purge_asked(client: intake.Client, engagement: str, pid: int | None) -> str | None:
    """Ask the knightd that holds the lock to purge the engagement on its control socket, as the operator."""
    named = f"knightd (pid {pid})" if pid is not None else "knightd (its pid file does not name it yet)"
    again = f"stop it, then {CLOSE_AGAIN} {engagement}"
    try:
        answer = client.ask(intake.CONTROL_SOCKET, {"verb": "purge", "engagement": engagement}, operator=True,
                            seconds=PURGE_SECONDS)
    except intake.ClientError as exc:
        raise KnightdError(f"{named} did not purge the queue rows of {engagement} ({exc}); {again}") from exc
    refused = answer.get("refused")
    kept = answer.get("kept")
    if isinstance(refused, list) and refused:
        why = "; ".join(f"{r.get('reason_code')}: {r.get('reason')}" if isinstance(r, dict) else str(r)
                        for r in refused)
        raise KnightdError(f"{named} refused the purge of {engagement} ({why}); {again}")
    if (refused != [] or answer.get("verb") != "purge" or type(answer.get("purged")) is not int
            or not isinstance(kept, list) or not all(isinstance(i, str) for i in kept)):
        raise KnightdError(f"{named} answered the purge of {engagement} with something other than a purge's answer; "
                           f"{again}")
    return _left(engagement, kept)


def purge_closed_engagement(engagement: str) -> str | None:
    """Purge a closed engagement's rows, for knight close. While a knightd holds the lock it is asked on control.sock
    and keeps the rows its own epoch leased or started; while none does, the lock is taken for the purge alone
    (`commitsvc.purge_offline`) and every row goes, and a knightd that took it in between is asked once. Return None
    when every row went, else the step by hand naming the leased and started calls that stay. Raise KnightdError
    naming why when the rows were not purged."""
    folder = run_dir()
    client = intake.Client(folder)
    try:
        pid = client.holder()
    except intake.ClientError as exc:
        raise KnightdError(f"whether knightd runs on this Knight home cannot be told ({exc}), so the queue rows of "
                           f"{engagement} were not purged; {CLOSE_AGAIN} {engagement}") from exc
    if pid is not None:
        return _purge_asked(client, engagement, pid)
    try:
        held = lock(folder)
    except Locked as exc:
        return _purge_asked(client, engagement, exc.pid)
    try:
        purged = commitsvc.purge_offline(engagement)
    except (commitsvc.CommitError, audit.AuditError, queuestore.QueueError, OSError) as exc:
        code = f"{exc.code}: " if isinstance(exc, commitsvc.NotClosed) else ""
        raise KnightdError(f"the queue rows of {engagement} were not purged ({code}{exc}); {CLOSE_AGAIN} "
                           f"{engagement}") from exc
    finally:
        held.release()
    return _left(engagement, purged[1])


def rebuild_lanes(commit: commitsvc.CommitService, lanes: control.LaneHolds) -> None:
    """Hold again each lane a decoy stopped and no continue reopened, from the lane flags and the chains, for every
    engagement with unfinished rows or a lane flag. One that cannot be read is read again, and holds its engagement,
    when the pump takes up a submission of it."""
    folder = paths.home() / control.LANE_FOLDER
    try:
        flagged = {n[: -len(control.SUFFIX)] for n in os.listdir(folder)
                   if n.endswith(control.SUFFIX) and not n.startswith(".")} if folder.is_dir() else set()
    except OSError as exc:
        _warn(f"the lane folder {folder} cannot be read ({exc}); each engagement's lanes are read when it runs")
        flagged = set()
    for engagement in sorted({*commit.unfinished_engagements(), *(e for e in flagged if paths.safe_id(e))}):
        try:
            lanes.ensure(engagement)
        except (control.ControlError, audit.AuditError, ValueError, OSError) as exc:
            _warn(f"the lanes a decoy stopped in {engagement} cannot be read ({exc}); no call of it starts until "
                  "they can")


def start(stop: Stop | None = None) -> Daemon:
    """Check the run folder, take the lock, read the dead man's switch's receiver and the scheduler's slots, bind the
    sockets, start the commit service, which takes a new epoch, settle and pause what a dead knightd left (`recover`),
    withdraw the calls an older knightd queued in plaintext (`withdraw_unsealed`), write the epoch's operator token, hold every engagement a pause flag names, serve the control socket, start
    taking submissions, then start the pump under one scheduler."""
    stop = stop or Stop()
    folder = run_dir()
    held = lock(folder)
    bound: list[tuple[socket.socket, Path]] = []
    commit: commitsvc.CommitService | None = None
    held_tokens: tokens.Tokens | None = None
    steer: control.Control | None = None
    server: intake.Intake | None = None
    runner: pump.Pump | None = None
    try:
        # Once the lock is held, so a knightd refused it leaves the running one's files: the in-flight files a dead
        # knightd left are its own no longer, and each record this one writes names its start time.
        observe.sweep()
        # The record of a stopped pump and the heartbeat a knightd before this one left; this one's pump and loop have
        # not started yet.
        observe.clear_pump()
        observe.clear_heartbeat()
        observe.STARTED = process_started(os.getpid())
        # The receiver comes from alerts.toml alone, read with the pinned bundle before any socket or thread, so a
        # file that cannot be read turns the switch off and never holds a started service.
        watch = deadman.from_home()
        scheduler = sched.Scheduler(sched.configured_slots())
        # The sockets come before any thread: bind_sockets sets the umask, which every thread shares.
        places = [folder / intake.INTAKE_SOCKET, folder / intake.CONTROL_SOCKET]
        bound = list(zip(intake.bind_sockets(places), places, strict=True))
        commit = commitsvc.CommitService()
        commit.start()
        holds = control.Holds()
        unrecovered = recover(commit, holds)
        withdraw_unsealed(commit)
        lanes = control.LaneHolds()
        rebuild_lanes(commit, lanes)
        held_tokens = tokens.Tokens(commit.epoch, folder)
        settle = commit

        def again(engagement: str) -> str | None:
            reason = recover_engagement(settle, engagement, holds, pause=False)
            if reason is None:
                # The start skipped its plaintext rows while the engagement was unsettled; they go now.
                withdraw_unsealed_of(settle, engagement)
            return reason

        steer = control.Control(bound[1][0], bound[1][1], held_tokens, commit, holds, recover=again,
                                unrecovered=unrecovered, lanes=lanes)
        steer.poll()
        steer.start()
        server = intake.Intake(bound[0][0], bound[0][1], held_tokens, commit, stop.event)
        server.start()
        runner = pump.Pump(commit, steer.holds, scheduler, lanes=steer.lanes)
        runner.start()
        # The switch's state, never its address, goes to run/knightd.log, once a refusal can no longer come before it.
        print(f"knightd: dead man's switch: {t(watch.state)}", file=sys.stderr)
        # knight status shows this record, never alerts.toml, while this knightd runs: the file is read only here.
        deadman.record_state(folder, watch.state, observe.STARTED)
        code = _switch_code(watch.state)
        eventlog.emit("deadman_state", events.WARNING if code == "off_fault" else events.INFORMATIONAL, state=code)
    except BaseException:
        try:
            if runner is not None:
                runner.stop()
            for started in (server, steer):
                if started is not None:
                    started.stop()
            intake.close_sockets(bound)
            if commit is not None:
                commit.stop()
            if held_tokens is not None:
                held_tokens.forget()
        finally:
            try:
                observe.clear_pump()
            finally:
                held.release()
        raise
    daemon = Daemon(held, commit, stop, held_tokens, server, steer, runner, watch=watch)
    # A chain a knightd before this one left behind is exported from the first pass on, whatever its rows.
    daemon.to_export.update(eventlog.behind())
    return daemon


def _take_signals(stop: Stop) -> dict[int, Any]:
    """Point SIGTERM, SIGHUP and SIGINT at `stop`; return the handlers they had. Only the main thread can, and a
    signal the caller set to be ignored stays ignored."""
    if threading.current_thread() is not threading.main_thread():
        return {}
    return {sig: signal.signal(sig, stop.signalled) for sig in SIGNALS if signal.getsignal(sig) != signal.SIG_IGN}


def _take_dump() -> bool:
    """Have `DUMP_SIGNAL` write every thread's stack to standard error; return whether it does. faulthandler writes
    each frame's file, line and function, and no value. Only the main thread takes it, as `_take_signals`; a standard
    error with no file under it (a test's captured stream) takes none."""
    if threading.current_thread() is not threading.main_thread():
        return False
    try:
        faulthandler.register(DUMP_SIGNAL, file=sys.stderr, all_threads=True)
    except (AttributeError, ValueError, OSError, RuntimeError):
        return False
    return True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="knightd", description="The Knight daemon: one per Knight home, holding its queue.")
    parser.parse_args(sys.argv[1:] if argv is None else list(argv))
    stop = Stop()
    previous = _take_signals(stop)
    dumping = _take_dump()
    daemon: Daemon | None = None
    try:
        passkey.edition()
        paths.home()
        daemon = start(stop)
        for why in daemon.commit.not_excluded:
            print(f"warning: {t(why)}", file=sys.stderr)
        return daemon.serve()
    except (KnightdError, anchor.AnchorError, passkey.PasskeyError, commitsvc.CommitError, queuestore.QueueError,
            audit.AuditError, intake.IntakeError, tokens.TokenError, control.ControlError, sched.SchedError,
            OSError) as exc:
        print(f"refuse: {t(exc)}", file=sys.stderr)
        return 2
    except Exception as exc:
        if daemon is not None:
            raise
        # Whatever else stops the start is one refuse line in run/knightd.log too, never a traceback.
        print(f"refuse: knightd could not start: {type(exc).__name__}: {t(exc)}", file=sys.stderr)
        return 2
    finally:
        if daemon is not None:
            daemon.close()
        # The handlers knightd found come back once it is done; one not set from Python cannot be put back.
        for sig, handler in previous.items():
            if handler is not None:
                signal.signal(sig, handler)
        # faulthandler puts back the handler SIGUSR1 had before.
        if dumping:
            faulthandler.unregister(DUMP_SIGNAL)


if __name__ == "__main__":
    sys.exit(main())
