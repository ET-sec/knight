"""knightd's dead man's switch: a fixed ping to a receiver the owner runs, every `PING_SECONDS` while a call is unfinished.

The receiver is a service outside Knight that expects a ping every `PING_SECONDS` (the fact `deadman_ping_seconds`)
and alerts the owner when none has come for its grace. After one lost ping the receiver can hear nothing for up to
`PING_SECONDS + RETRY_SECONDS + TIMEOUT_SECONDS`, 75 seconds: the period, the wait before the retry, and the retry's
own send. So the grace must be at least that for one lost ping to pass without an alert, and 90 seconds is
recommended, which leaves room for knightd's poll. A killed knightd, and one whose loop is stuck, whose queue read
fails or whose pump thread has died, sends nothing, so the receiver alerts. Those are the only faults the switch sees: a knightd whose loop, queue read and pump thread still work keeps
pinging while anything else in it is stuck, a batch thread or a call that never ends included.

The receiver file, `$KNIGHT_HOME/alerts.toml` (`path`), is the one place its address lives. It is never taken from an
environment variable, a flag or knight.toml: knightd's environment is built from nothing (knightd.clean_env), and the
address is the owner's. `load` uses the file only when it is a regular file this user owns with no group or other
bits, as the queue file is checked (queuestore._owner_only), opened with no link followed and at most `MAX_BYTES`
long. It holds one table, `[deadman]`, with `url` (required) and `end_url` (optional), each an `https` address with a
host; a key or a table beyond those, an `http` address, or any other fault turns the switch off with the reason. The
state is `on`, `off: no receiver set`, or `off: <why the file cannot be used>`. knightd reads the file only at start,
prints the state and writes it to `run/deadman.json` (`record_state`). Its close, once it has stopped the switch,
writes `STOPPING` there, so a knightd waiting on its calls never reads as on, and removes the record last, under the
lock (`clear_state`). While that knightd runs, `knight status` shows its record, and only when the record's pid and
start time are the lock holder's; with knightd down it shows what the file gives now, saying so; otherwise it says the
state is not known (cli._switch_state). Neither the state, a warning nor a `Receiver`'s repr ever holds the address.

`DeadMan.tick(active, healthy, now)` is called by knightd's own loop (`knightd.Daemon.serve`) after each poll.
`active` is whether any engagement has an unfinished row, held, halted or closed ones included; `healthy` is whether
that pass's queue read answered and the pump thread is alive. On a pass with both, a ping goes out when none has gone
out yet or `PING_SECONDS` have passed since the start of the last one the receiver took, so the first goes at once.
A ping that failed is tried again `RETRY_SECONDS` after it began, and so on until one is taken, so one lost ping never
leaves the receiver silent past a grace of at least the floor above. The body is the fixed bytes `ALIVE`; it names no engagement, call, target
or count. When `active` turns false on a healthy pass after a ping went out and `end_url` is set, one ping with the
fixed body `END` goes there, tried once more `RETRY_SECONDS` after it began when it fails, and the switch starts over;
with no `end_url` nothing is sent and the receiver alerts after the run. An unhealthy pass sends nothing at all.

The decision is the loop's alone. Each send runs on a one-shot daemon thread (`THREAD`), at most one at a time and
never under a lock, so the loop never waits on a receiver; a pass that finds one in flight sends nothing and the next
pass tries again. `https_sender` posts the body over Transport Layer Security (TLS) checked against the bundle Knight
pins (trust.context), with no proxy and no redirect followed, and takes only a 2xx reply as sent. `TIMEOUT_SECONDS`
bounds the connect and each read; the name lookup before the connect has no timeout of its own, and since the send
runs on its thread, a slow lookup only holds the next ping back. A send's outcome is logged only when it changes: a
failure whose class differs from the last outcome is one `knightd: warning:` line naming the exception's class, never
its text or the address, so failures of one kind in a row give one warning, and the first send taken after a failure
logs one line saying the switch pings again. `stop`, which knightd's close calls before it closes anything, ends the
switch: it sends nothing more, the end ping included. close waits for a send in flight (`wait`), at most
`TIMEOUT_SECONDS`, only after it has let the lock go.

The switch tells the receiver only that pings stopped, with no reason code; docs/engineering/known-gaps.md, Known gaps, says what
else it leaves open, a sleeping machine and a stop with calls still queued among them.
"""

from __future__ import annotations

import dataclasses
import errno
import functools
import http.client
import json
import math
import os
import stat
import sys
import threading
import time
import tomllib
import urllib.parse
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import IO, Any

from knight import paths, tlsfacts, trust

# The ping's period and each send's network timeout, in seconds.
PING_SECONDS: float = 60
TIMEOUT_SECONDS: float = 5
# How long after a failed send's start the next one is tried, in seconds: over TIMEOUT_SECONDS, so the failed send has
# ended. One lost ping then leaves the receiver silent for at most PING_SECONDS + RETRY_SECONDS + TIMEOUT_SECONDS, 75
# seconds, the least grace a receiver must allow for one lost ping to pass without an alert; 90 is recommended.
RETRY_SECONDS: float = 10
FILE = "alerts.toml"
MAX_BYTES = 4096
TABLE = "deadman"
KEYS = ("url", "end_url")
ALIVE = b'{"event":"alive"}'
END = b'{"event":"end"}'
ON = "on"
NO_RECEIVER = "off: no receiver set"
# The state knightd records once its close has stopped the switch.
STOPPING = "off: knightd is stopping"
THREAD = "knightd-deadman"
# knightd's own record of its switch's state, in its run folder; knight status shows it.
STATE_FILE = "deadman.json"
STATE_KEYS = ("v", "state", "pid", "started")
STATE_MAX = 512
OPEN_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC

# A sender posts a body to an address and returns what its TLS link agreed, in tlsfacts' words (a dict), or None when
# it cannot say (a test's sender). It raises when the receiver did not take the body.
Send = Callable[[str, bytes], object]


class DeadManError(Exception):
    pass


@dataclasses.dataclass(frozen=True)
class Receiver:
    """Where the pings go. Its repr leaves both addresses out."""

    url: str = dataclasses.field(repr=False)
    end_url: str | None = dataclasses.field(default=None, repr=False)


def path() -> Path:
    return paths.home() / FILE


def _off(why: str) -> tuple[None, str]:
    return None, f"off: {FILE} {why}"


def _https(value: object) -> bool:
    if not isinstance(value, str) or not value.isprintable() or any(c.isspace() for c in value):
        return False
    try:
        parts = urllib.parse.urlsplit(value)
        host = parts.hostname
    except ValueError:
        return False
    return parts.scheme == "https" and bool(host)


def load() -> tuple[Receiver | None, str]:
    """The receiver `alerts.toml` names and the switch's state; (None, why it is off) when the file cannot be used."""
    try:
        where = path()
        fd = os.open(where, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return None, NO_RECEIVER
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return _off("is a link; it must be a regular file")
        return _off(f"cannot be opened ({exc.strerror})")
    except Exception as exc:  # noqa: BLE001 - a home that cannot be had turns the switch off
        return None, f"off: the Knight home cannot be read ({type(exc).__name__})"
    try:
        found = os.fstat(fd)
        if not stat.S_ISREG(found.st_mode):
            return _off("is not a regular file")
        if found.st_uid != os.geteuid():
            return _off(f"is owned by another user (user id {found.st_uid})")
        if found.st_mode & 0o077:
            return _off(f"can be read or written by group or other users (mode {stat.filemode(found.st_mode)}); "
                        "make it owner-only with chmod 600")
        if found.st_size > MAX_BYTES:
            return _off(f"is over {MAX_BYTES} bytes")
        data = os.read(fd, MAX_BYTES + 1)
    except OSError as exc:
        return _off(f"cannot be read ({exc.strerror})")
    finally:
        os.close(fd)
    if len(data) > MAX_BYTES:
        return _off(f"is over {MAX_BYTES} bytes")
    try:
        table = tomllib.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError, RecursionError):
        # tomllib recurses once per nesting level, so a file nested past the recursion limit raises RecursionError.
        return _off("is not valid TOML in UTF-8")
    if set(table) != {TABLE} or not isinstance(table[TABLE], dict):
        return _off(f"must hold one table, [{TABLE}], and nothing else")
    section = table[TABLE]
    if not set(section) <= set(KEYS):
        return _off(f"[{TABLE}] holds a key other than {' and '.join(KEYS)}")
    if "url" not in section:
        return _off(f"[{TABLE}] has no url")
    for key in KEYS:
        if key in section and not _https(section[key]):
            return _off(f"[{TABLE}] {key} is not an https address with a host")
    return Receiver(section["url"], section.get("end_url")), ON


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: urllib.request.Request, fp: IO[bytes], code: int, msg: str,
                         headers: http.client.HTTPMessage, newurl: str) -> urllib.request.Request | None:
        return None


class _Agreed(http.client.HTTPSConnection):
    """An HTTPS connection that keeps what its handshake agreed (tlsfacts.facts) on the handler that made it."""

    def __init__(self, *args: Any, handler: _TrackedHTTPS, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._handler = handler

    def connect(self) -> None:
        super().connect()
        self._handler.agreed = tlsfacts.facts(self.sock)


class _TrackedHTTPS(urllib.request.HTTPSHandler):
    """urllib's HTTPS handler, keeping what the last connection's handshake agreed in `agreed`."""

    def __init__(self, context: Any) -> None:
        super().__init__(context=context)
        self._tls_context = context
        self.agreed: dict[str, str] | None = None

    def https_open(self, req: Any) -> Any:
        return self.do_open(functools.partial(_Agreed, handler=self), req, context=self._tls_context)


def https_sender(cafile: Path | None = None) -> Send:
    """A sender that posts a body to an https address over TLS checked against the pinned bundle (trust.context), or
    `cafile` when a test names its own authority. It follows no redirect and uses no proxy, and raises unless the
    reply is 2xx. It returns what the link agreed (tlsfacts' record: the version, the group's class, the receiver's
    key class); the receiver is the owner's choice, so whatever it speaks is recorded and never refused."""
    tracked = _TrackedHTTPS(trust.context(cafile))
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect(), tracked)

    def send(url: str, body: bytes) -> dict[str, str] | None:
        if not _https(url):
            raise DeadManError("the dead man's switch sends only to an https address")
        request = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"}, method="POST")
        tracked.agreed = None
        with opener.open(request, timeout=TIMEOUT_SECONDS) as reply:
            if not 200 <= reply.status < 300:
                raise DeadManError(f"the receiver answered {reply.status}")
        return tracked.agreed

    return send


class DeadMan:
    """The switch knightd's loop ticks. Off, with no sender thread ever, when it has no sender or no receiver."""

    def __init__(self, send: Send | None = None, clock: Callable[[], float] = time.monotonic,
                 receiver: Receiver | None = None, state: str | None = None) -> None:
        self.send = send
        self.clock = clock
        self.receiver = receiver if send is not None else None
        self.state = state if state is not None else (ON if self.receiver is not None else NO_RECEIVER)
        # When the last ping the receiver took was started; a failed one leaves it as it was.
        self._last: float | None = None
        # When the last ping was started, if it failed: the next is tried RETRY_SECONDS after it.
        self._failed_at: float | None = None
        # Whether a ping went out since the last call ended; each run of unfinished calls counts its own, so a send
        # of an earlier run that lands late changes nothing.
        self._began = False
        self._run = 0
        self._end_due = False
        # When the end ping was started, if it failed: it is tried once more RETRY_SECONDS after it.
        self._end_failed_at: float | None = None
        self._stopped = False
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        # The last send's outcome: None before any, "" once sent, else the failure's class name.
        self._outcome: str | None = None
        # Held while a taken ping's agreement is added to knightd's record (_record_agreed), and by stop, never by
        # tick, so knightd's loop never waits on the record's file; and the agreement last tried, so an unchanged one
        # (or one whose write failed) is not written, nor warned about, again on every ping.
        self._record_lock = threading.Lock()
        self._tried: object = None

    @property
    def on(self) -> bool:
        return self.receiver is not None

    def tick(self, active: bool, healthy: bool, now: float | None = None) -> None:
        """One pass of knightd's loop: ping while `active` and `healthy` (module docstring)."""
        receiver = self.receiver
        if receiver is None or self._stopped or not healthy:
            return
        at = self.clock() if now is None else now
        if not active:
            if self._began:
                with self._lock:
                    self._began = False
                    self._run += 1
                    self._last = self._failed_at = self._end_failed_at = None
                self._end_due = receiver.end_url is not None
            if receiver.end_url is None:
                return
            if self._end_due:
                if self._launch(receiver.end_url, END, at, retry=True):
                    self._end_due = False
                return
            with self._lock:
                failed = self._end_failed_at
            if failed is not None and at - failed >= RETRY_SECONDS and self._launch(receiver.end_url, END, at):
                with self._lock:
                    self._end_failed_at = None
            return
        self._end_due = False
        with self._lock:
            self._end_failed_at = None
            last, failed = self._last, self._failed_at
        if failed is not None:
            if at - failed < RETRY_SECONDS:
                return
        elif last is not None and at - last < PING_SECONDS:
            return
        if self._launch(receiver.url, ALIVE, at):
            self._began = True

    def _launch(self, url: str, body: bytes, at: float, retry: bool = False) -> bool:
        """Start one send, begun at `at`, on its own thread; False, sending nothing, when one is still in flight.
        `retry` is for the first end ping, which is tried once more when it fails. A thread that cannot start
        (RuntimeError, as when the process has run out of threads) counts as a failed send, and gives False too."""
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return False
            run = self._run
            thread = threading.Thread(target=self._send, args=(url, body, at, run, retry), name=THREAD, daemon=True)
            try:
                thread.start()
            except RuntimeError as exc:
                failed = type(exc).__name__
            else:
                self._thread = thread
                return True
        self._settle(body, at, run, retry, failed)
        return False

    def _send(self, url: str, body: bytes, at: float, run: int, retry: bool) -> None:
        assert self.send is not None
        agreed: object = None
        try:
            agreed = self.send(url, body)
        except Exception as exc:  # noqa: BLE001 - a failed ping is a warning, never a stop
            outcome = type(exc).__name__
        else:
            outcome = ""
        self._settle(body, at, run, retry, outcome)
        if not outcome and tlsfacts.valid(agreed):
            self._record_agreed(agreed)

    def _record_agreed(self, agreed: object) -> None:
        """Add what a taken ping's link agreed to knightd's record of this process (record_state), keeping its state
        and start time as knightd wrote them. Nothing is written when the switch is stopped (knightd's close stops it
        before it writes STOPPING, and stop waits for a write in progress), when the agreement is the one last tried,
        when there is no record, or when it is another process's. The file is read and written under _record_lock
        alone; the loop's lock is taken only to read whether the switch is stopped."""
        with self._record_lock:
            with self._lock:
                if self._stopped:
                    return
            if agreed == self._tried:
                return
            self._tried = agreed
            record = read_state()
            if record is None or record["pid"] != os.getpid() or record.get("tls") == agreed:
                return
            state, started = record["state"], record["started"]
            if isinstance(state, str) and (started is None or isinstance(started, (int, float))):
                record_state(paths.home() / "run", state, started, tls=agreed)

    def _settle(self, body: bytes, at: float, run: int, retry: bool, outcome: str) -> None:
        """Record how the send begun at `at` ended, `outcome` the exception class's name or empty when it was taken,
        and warn when the outcome changed."""
        with self._lock:
            if run == self._run and body == ALIVE:
                if outcome:
                    self._failed_at = at
                else:
                    self._last, self._failed_at = at, None
            elif body == END and outcome and retry:
                self._end_failed_at = at
            elif body == END and not outcome:
                # Taken, so no try is left behind it, one a thread that could not start set included.
                self._end_failed_at = None
            before, self._outcome = self._outcome, outcome
        if outcome == before:
            return
        if outcome:
            print(f"knightd: warning: the dead man's switch could not ping its receiver ({outcome}); the receiver "
                  "alerts if this goes on", file=sys.stderr)
        elif before:
            print("knightd: the dead man's switch pings its receiver again", file=sys.stderr)

    def wait(self, seconds: float | None = None) -> bool:
        """Wait for a send in flight, at most `seconds` (default `TIMEOUT_SECONDS`); True once none is in flight."""
        with self._lock:
            thread = self._thread
        if thread is None:
            return True
        thread.join(TIMEOUT_SECONDS if seconds is None else seconds)
        return not thread.is_alive()

    def stop(self) -> None:
        """Send nothing more, the end ping included, and add nothing more to knightd's record. A send in flight goes
        on; `wait` waits for it. A record write in progress ends before this returns (_record_lock), so knightd's
        STOPPING write, which comes after, is never overwritten."""
        with self._lock:
            self._stopped = True
        with self._record_lock:
            pass


def record_state(folder: Path, state: str, started: float | None, tls: object = None) -> None:
    """Write knightd's switch state to `folder`/STATE_FILE, owner-only and volatile (paths.replace_volatile), with
    this process's pid and its start time `started`, so knight status can tell the running knightd's record from one
    a knightd before it left, and `tls`, what the last ping's link agreed in tlsfacts' words, when it is given. The
    state never holds the address. A failed write is a warning and never stops knightd."""
    record: dict[str, object] = {"v": 1, "state": state, "pid": os.getpid(), "started": started}
    if tls is not None:
        record["tls"] = tls
    try:
        paths.replace_volatile(folder / STATE_FILE, json.dumps(record, sort_keys=True).encode("ascii"))
    except OSError as exc:
        print(f"knightd: warning: the dead man's switch's state could not be written to {STATE_FILE} "
              f"({exc.strerror or type(exc).__name__}); knight status cannot show it", file=sys.stderr)


def clear_state(folder: Path) -> None:
    """Remove knightd's record (`record_state`) from `folder` as knightd stops, while it still holds the lock, so a
    knightd that stops cleanly leaves none. A remove that fails is passed over: knight status takes a record only
    when its pid and start time are the lock holder's, so one left behind, as a crash leaves it, is never shown."""
    try:
        (folder / STATE_FILE).unlink(missing_ok=True)
    except OSError:
        pass


def _number(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def read_state() -> dict[str, object] | None:
    """knightd's record of its switch (`record_state`), or None when it is missing or fails a check: a regular file
    of this user of at most STATE_MAX bytes, opened with no link followed and no wait on a FIFO, holding exactly
    STATE_KEYS with `v` 1, a printable state that is on or off, a pid and a finite start time or none, and, once a ping
    was taken, `tls`, what its link agreed, in tlsfacts' words (tlsfacts.valid) or the record is not taken."""
    try:
        fd = os.open(paths.home() / "run" / STATE_FILE, OPEN_FLAGS)
    except Exception:  # noqa: BLE001 - a record that cannot be had is not known
        return None
    try:
        found = os.fstat(fd)
        if not stat.S_ISREG(found.st_mode) or found.st_uid != os.geteuid() or found.st_size > STATE_MAX:
            return None
        raw = os.read(fd, STATE_MAX + 1)
    except OSError:
        return None
    finally:
        os.close(fd)
    try:
        record = json.loads(raw.decode("utf-8")) if len(raw) <= STATE_MAX else None
    except (ValueError, RecursionError):
        return None
    if not isinstance(record, dict) or sorted(set(record) - {"tls"}) != sorted(STATE_KEYS):
        return None
    if "tls" in record and not tlsfacts.valid(record["tls"]):
        return None
    state, pid, started = record["state"], record["pid"], record["started"]
    if (type(record["v"]) is not int or record["v"] != 1 or type(state) is not str or not state.isprintable()
            or not (state == ON or state.startswith("off: ")) or type(pid) is not int or pid <= 0
            or not (started is None or _number(started))):
        return None
    return record


def from_home() -> DeadMan:
    """The switch `alerts.toml` sets up, with the default sender; off, with the reason, when it cannot be used."""
    receiver, state = load()
    if receiver is None:
        return DeadMan(state=state)
    try:
        send = https_sender()
    except (trust.TrustError, OSError) as exc:
        return DeadMan(state=f"off: the pinned certificate bundle cannot be loaded ({type(exc).__name__})")
    return DeadMan(send, receiver=receiver)
