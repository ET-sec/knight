"""knightd: the one process per Knight home that holds the queue and, from later commits, runs what it admits.

What this module holds so far:

- The run folder, `$KNIGHT_HOME/run` (`run_dir`). knightd refuses to start when it is not a folder this user owns, or
  when other users can write it, since its lock and later its sockets live there.
- The lock (`lock`): `flock(LOCK_EX | LOCK_NB)` on `run/knightd.pid`, held for the process's whole life, with the
  pid and the process's start time written in after the lock is taken. A second knightd on the same home exits 2
  naming the pid in the file. The kernel drops the lock when the process ends, however it ends.
- Its sockets (intake.py): `run/knightd.sock`, where calls are submitted, and `run/control.sock`, where an
  engagement is paused and continued (control.py). Both are bound owner-only on the main thread once the lock is held
  and before any thread starts, and each is served on threads of its own.
- The commit service (commitsvc.py), started once the sockets are bound. It opens the queue, takes a new epoch and is
  the only writer of queue.db and of the chain entries knightd writes.
- The epoch's tokens (tokens.py): the operator's is written to `run/operator.token` once the epoch is known.
- The pauses (control.py): before either socket is served, every pause flag in `$KNIGHT_HOME/pause` holds its
  engagement and is recorded once; `Daemon.serve` reads the folder again every `POLL_SECONDS`, so a flag written
  beside a running knightd holds within that. Then the control socket and the intake start, and the intake takes
  submissions, which admission.py admits or refuses whole.
- The pump (pump.py), started last: one thread that runs each admitted submission in turn through
  `dispatch.execute_many`, leasing and finishing its rows through the commit service.
- The environment a knightd is started with (`clean_env`): built from nothing in the caller's environment, so a
  variable an agent planted there never reaches it (decision B10). knightd itself reads only KNIGHT_HOME, through
  `paths.home`.
- Its life (`Daemon.serve`): a SIGTERM, SIGHUP or SIGINT asks it to stop, and it exits 0 with its queue as it was;
  a second signal exits at once. With no unfinished call and no open connection for `IDLE_SECONDS` it exits 0. The
  lock goes with it either way, and so do its sockets and its token file. Before that exit the pump takes no more
  calls and lets each running one finish and be recorded; every call it never took stays queued.

`main` checks the edition first, as `knight` does, then the home (strictly, against the anchor), then the run
folder, the lock and the sockets, and only then opens the queue. Every refusal prints one `refuse:` line and exits 2.
knightd never forks; the runners of pull request 2 are spawned as new programs.
"""

from __future__ import annotations

import argparse
import ctypes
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
from knight import anchor, audit, commitsvc, control, intake, passkey, paths, pump, queuestore, tokens
from knight.output import terminal as t

IDLE_SECONDS: float = 60
POLL_SECONDS: float = 0.25
PID_FILE = "knightd.pid"
SAFE_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"
SIGNALS = (signal.SIGTERM, signal.SIGHUP, signal.SIGINT)
# The exit status of a knightd a second signal ended before it could stop in order.
EXIT_AT_ONCE = 1
# Ends the process without unwinding; a test stands a list's append in for it.
_exit_now = os._exit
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
    """Take the daemon lock in `folder` and write this process's pid and start time; raise Locked when it is held."""
    path = folder / PID_FILE
    try:
        # Never truncated before the lock is held: the file is the holder's until then.
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    except OSError as exc:
        raise KnightdError(f"cannot open the lock file {path}: {exc}") from exc
    try:
        found = os.fstat(fd)
        if not stat.S_ISREG(found.st_mode) or found.st_uid != os.geteuid():
            raise KnightdError(f"{path} is not a file this user owns")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Locked(holder(fd)) from None
        os.fchmod(fd, 0o600)
        os.ftruncate(fd, 0)
        written = json.dumps({"pid": os.getpid(), "started": process_started(os.getpid())}).encode()
        os.pwrite(fd, written, 0)
        os.fsync(fd)
    except BaseException:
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


def _linux_started(pid: int) -> float | None:
    try:
        text = Path(f"/proc/{pid}/stat").read_text()
        boot = next(int(line.split()[1]) for line in Path("/proc/stat").read_text().splitlines() if line.startswith("btime "))
    except (OSError, StopIteration, ValueError, IndexError):
        return None
    # Field 22, the start time in clock ticks after boot, counted after the command name, which may hold spaces.
    ticks = int(text[text.rindex(")") + 2:].split()[19])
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

    HOME is the user's home folder from the password database, PATH the system folders and the folder of this
    Python, TMPDIR the user's own temporary folder, LANG C.UTF-8 and KNIGHT_HOME the home as an absolute path.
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
    """What a signal sets: the first asks knightd to stop, the second ends it at once."""

    def __init__(self) -> None:
        self.event = threading.Event()
        self.count = 0

    def signalled(self, signum: int, frame: FrameType | None) -> None:
        self.count += 1
        if self.count > 1:
            _exit_now(EXIT_AT_ONCE)
            return
        self.event.set()


class Daemon:
    """A started knightd: its lock, its sockets, its commit service, its tokens and what stops it."""

    def __init__(self, held: Lock, commit: commitsvc.CommitService, stop: Stop, held_tokens: tokens.Tokens,
                 server: intake.Intake, steer: control.Control, runner: pump.Pump) -> None:
        self.held = held
        self.commit = commit
        self.stop = stop
        self.tokens = held_tokens
        self.intake = server
        self.control = steer
        self.pump = runner

    @property
    def holds(self) -> control.Holds:
        """The engagements this knightd holds, each with its reason."""
        return self.control.holds

    @property
    def connections(self) -> int:
        """Open client connections, on either socket; knightd is idle only at 0."""
        return self.intake.active + self.control.active

    def poll(self) -> None:
        """Hold each engagement a pause flag names and record each flag's pause once (control.py)."""
        self.control.poll()

    @property
    def epoch(self) -> int:
        return self.commit.epoch

    @property
    def stopping(self) -> threading.Event:
        return self.stop.event

    def signalled(self, signum: int, frame: FrameType | None) -> None:
        self.stop.signalled(signum, frame)

    def serve(self) -> int:
        """Wait until a signal asks knightd to stop or it has been idle `IDLE_SECONDS`; return the exit status, 0."""
        idle_since = time.monotonic()
        while not self.stopping.wait(POLL_SECONDS):
            self.poll()
            if self.connections or self.commit.unfinished_engagements():
                idle_since = time.monotonic()
            elif time.monotonic() - idle_since >= IDLE_SECONDS:
                print(f"knightd: idle for {IDLE_SECONDS:g} seconds, with no unfinished call and no connection; "
                      "it exits", file=sys.stderr)
                return 0
        print("knightd: a signal asked it to stop; every unfinished call stays in the queue", file=sys.stderr)
        return 0

    def close(self) -> None:
        """Stop the pump, which lets each running call finish and be recorded, stop taking connections on either
        socket, let each open one end and close the sockets, stop the commit service, take the token file away, then
        let the lock go."""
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
                    self.tokens.forget()
        finally:
            self.held.release()


def start(stop: Stop | None = None) -> Daemon:
    """Check the run folder, take the lock, bind the sockets, start the commit service, which takes a new epoch, write
    the epoch's operator token, hold every engagement a pause flag names, serve the control socket, start taking
    submissions, then start the pump."""
    folder = run_dir()
    held = lock(folder)
    bound: list[tuple[socket.socket, Path]] = []
    commit: commitsvc.CommitService | None = None
    held_tokens: tokens.Tokens | None = None
    steer: control.Control | None = None
    server: intake.Intake | None = None
    runner: pump.Pump | None = None
    try:
        # The sockets come before any thread: bind_sockets sets the umask, which every thread shares.
        places = [folder / intake.INTAKE_SOCKET, folder / intake.CONTROL_SOCKET]
        bound = list(zip(intake.bind_sockets(places), places, strict=True))
        commit = commitsvc.CommitService()
        commit.start()
        held_tokens = tokens.Tokens(commit.epoch, folder)
        steer = control.Control(bound[1][0], bound[1][1], held_tokens, commit, control.Holds())
        steer.poll()
        steer.start()
        server = intake.Intake(bound[0][0], bound[0][1], held_tokens, commit)
        server.start()
        runner = pump.Pump(commit, steer.holds)
        runner.start()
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
            held.release()
        raise
    return Daemon(held, commit, stop or Stop(), held_tokens, server, steer, runner)


def _take_signals(stop: Stop) -> dict[int, Any]:
    """Point SIGTERM, SIGHUP and SIGINT at `stop`; return the handlers they had. Only the main thread can, and a
    signal the caller set to be ignored stays ignored."""
    if threading.current_thread() is not threading.main_thread():
        return {}
    return {sig: signal.signal(sig, stop.signalled) for sig in SIGNALS if signal.getsignal(sig) != signal.SIG_IGN}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="knightd", description="The Knight daemon: one per Knight home, holding its queue.")
    parser.parse_args(sys.argv[1:] if argv is None else list(argv))
    stop = Stop()
    previous = _take_signals(stop)
    daemon: Daemon | None = None
    try:
        passkey.edition()
        paths.home()
        daemon = start(stop)
        for why in daemon.commit.not_excluded:
            print(f"warning: {t(why)}", file=sys.stderr)
        return daemon.serve()
    except (KnightdError, anchor.AnchorError, passkey.PasskeyError, commitsvc.CommitError, queuestore.QueueError,
            audit.AuditError, intake.IntakeError, tokens.TokenError, control.ControlError, OSError) as exc:
        print(f"refuse: {t(exc)}", file=sys.stderr)
        return 2
    finally:
        if daemon is not None:
            daemon.close()
        # The handlers knightd found come back once it is done; one not set from Python cannot be put back.
        for sig, handler in previous.items():
            if handler is not None:
                signal.signal(sig, handler)


if __name__ == "__main__":
    sys.exit(main())
