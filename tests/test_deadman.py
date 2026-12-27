"""knightd's dead man's switch: a fixed ping every 60 seconds while any call is unfinished.

The receiver address lives in the owner-only file `$KNIGHT_HOME/alerts.toml` and nowhere else. knightd's own loop
(`Daemon.serve`) ticks the switch after each poll, and it sends only on a pass whose queue read answered and whose
pump thread is alive, so a killed or wedged knightd goes silent and the receiver alerts.

No test here sends a request anywhere but to a server this test binds on the loopback address. The autouse fixture
`no_real_sender` makes `deadman.https_sender` fail the test, so a knightd started with an `alerts.toml` sends through
the sender its test injected or not at all; the one test of the real sender takes it back and points it at its own
loopback server with a throwaway certificate. Every clock is the test's or the interval is shortened, and no test
waits over a second for one ping. The address in every file here is a documentation name.
"""

from __future__ import annotations

import ast
import contextlib
import http.server
import ipaddress
import json
import os
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

import knightd_fixtures as kf
import queue_rows
from knight import anchor, cli, commitsvc, deadman, intake, knightd, paths, queuestore, trust
from knightd_fixtures import short_home  # noqa: F401 - a fixture

pytestmark = pytest.mark.usefixtures("threads_end_with_their_test", "short_home")

ROOT = Path(__file__).resolve().parents[1]
URL = "https://receiver.example.com/ping/canary-token-7f3a"
END_URL = "https://receiver.example.com/end/canary-token-7f3a"
SECRETS = ("receiver.example.com", "canary-token-7f3a")
REAL_SENDER = deadman.https_sender


@pytest.fixture(autouse=True)
def no_real_sender(monkeypatch):
    def refused(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("a test reached the real dead man's switch sender without injecting its own")

    monkeypatch.setattr(deadman, "https_sender", refused)


class Sent:
    """A sender that records what it was asked to send and when, and may block or fail."""

    def __init__(self, fail: BaseException | None = None) -> None:
        self.sent: list[tuple[float, str, bytes]] = []
        self.fail = fail
        self.gate: threading.Event | None = None
        self.inside = 0
        self.most = 0
        self._lock = threading.Lock()

    def __call__(self, url: str, body: bytes) -> None:
        with self._lock:
            self.inside += 1
            self.most = max(self.most, self.inside)
            self.sent.append((time.monotonic(), url, body))
        try:
            if self.gate is not None:
                assert self.gate.wait(10), "the test never let the slow send go"
            if self.fail is not None:
                raise self.fail
        finally:
            with self._lock:
                self.inside -= 1

    def factory(self) -> Callable[..., Callable[[str, bytes], None]]:
        def make(cafile: Path | None = None) -> Callable[[str, bytes], None]:
            return self

        return make

    def bodies(self) -> list[tuple[str, bytes]]:
        return [(url, body) for _, url, body in self.sent]


def watch(send: Sent, end_url: str | None = None) -> deadman.DeadMan:
    return deadman.DeadMan(send, clock=lambda: 0.0, receiver=deadman.Receiver(URL, end_url))


def ticked(dm: deadman.DeadMan, active: bool, healthy: bool, now: float) -> None:
    dm.tick(active, healthy, now)
    assert dm.wait(5), "the sender thread did not end"


def alerts(text: str, mode: int = 0o600) -> Path:
    home = paths.private_dir(paths.home())
    path = home / deadman.FILE
    path.write_text(text, encoding="utf-8")
    os.chmod(path, mode)
    return path


RECEIVER = f'[deadman]\nurl = "{URL}"\n'


def unfinished_row(engagement: str = "eng-a", call_id: str = "a" * 32) -> None:
    """One queued row with no admit entry in its chain, so the pump never takes it and knightd is never idle."""
    store = queuestore.SqliteQueue(queuestore.queue_path(), writer=True)
    try:
        sub = queuestore.Submission(sub_id="s1", engagement=engagement, run_ids=("r1",), scope_path="/s.yaml",
                                    pub_path="/s.pub", batch_path=None, workers=1, per_target=1, client_kind="operator",
                                    payload_sha256="0" * 64, admitted_at="2026-11-03T00:00:00+00:00")
        row = queuestore.Row(call_id=call_id, sub_id="s1", idx=0, engagement=engagement, run_id="r1", lane="recon",
                             tool="nmap", rank=1, payload=queue_rows.document(engagement, call_id, {}))
        assert store.enqueue(sub, [row], cap=10) == 1
    finally:
        store.close()


@contextlib.contextmanager
def serving(daemon: knightd.Daemon, on_exit: threading.Event | None = None) -> Iterator[list[int]]:
    """Run `daemon.serve` on a thread of the test's until the block ends; the list gets serve's exit status. When
    `on_exit` is given it is set as the serve thread ends, whether serve returned or raised, so a test can wait on
    the loop with no wall clock: set the same event from the loop's own progress too, wait on it, then read which
    happened. The loop ending is the only way a wait on a failed-read signal can finish without that signal."""
    status: list[int] = []
    failed: list[BaseException] = []

    def run() -> None:
        try:
            status.append(daemon.serve())
        except BaseException as exc:  # noqa: BLE001 - handed to the test
            failed.append(exc)
        finally:
            if on_exit is not None:
                on_exit.set()

    thread = threading.Thread(target=run, name="test-serve")
    thread.start()
    try:
        yield status
    finally:
        daemon.stopping.set()
        thread.join(30)
    assert not failed, failed


def wait_for(done: Callable[[], bool], seconds: float = 60) -> None:
    deadline = time.monotonic() + seconds
    while not done():
        assert time.monotonic() < deadline, "waited too long"
        time.sleep(0.01)


# How long a test waits on the loop's own signals or on a send in flight before it calls the wait a hang: only a guard
# for a deadlock elsewhere in knightd, since there is no pytest-timeout to end a hung test, never the fact under test.
HANG_GUARD = 600


def sends_done(daemon: knightd.Daemon) -> bool:
    """Wait until the dead man's switch has no send in flight, and return True. The send runs on a thread the OS
    schedules, so under heavy load a fixed 5 second join could end before it did with nothing wrong (flakes.md row 17:
    a fixed `daemon.watch.wait(5)` failed in a whole suite at a 5 minute load of 25); HANG_GUARD only catches a send
    that never ends."""
    assert daemon.watch.wait(HANG_GUARD), f"hang guard: a dead man's switch send was still in flight after {HANG_GUARD} s"
    return True


@pytest.fixture
def fast(monkeypatch):
    monkeypatch.setattr(knightd, "POLL_SECONDS", 0.02)
    monkeypatch.setattr(knightd, "IDLE_SECONDS", 600)
    monkeypatch.setattr(deadman, "PING_SECONDS", 0.2)
    monkeypatch.setattr(deadman, "RETRY_SECONDS", 0.2)


# --- the switch, with its clock and its sender injected ----------------------------------------


def sent_on(dm: deadman.DeadMan, send: Sent, passes: list[tuple[bool, bool, float]]) -> list[float]:
    """Tick each pass in order and return the times of the passes that sent."""
    found = []
    for active, healthy, now in passes:
        before = len(send.sent)
        ticked(dm, active, healthy, now)
        if len(send.sent) > before:
            found.append(now)
    return found


def test_a_ping_goes_out_at_once_and_then_every_60_seconds_while_a_call_is_unfinished():
    assert deadman.PING_SECONDS == 60
    send = Sent()
    dm = watch(send)
    passes = [(True, True, now) for now in (1000.0, 1030.0, 1059.9, 1060.0, 1061.0, 1119.9, 1120.0)]
    assert sent_on(dm, send, passes) == [1000.0, 1060.0, 1120.0]
    assert send.bodies() == [(URL, deadman.ALIVE)] * 3


def test_the_interval_is_measured_from_the_last_ping_sent():
    send = Sent()
    dm = watch(send)
    assert sent_on(dm, send, [(True, True, i * 7.0) for i in range(40)]) == [0.0, 63.0, 126.0, 189.0, 252.0]


def test_nothing_unfinished_sends_nothing():
    send = Sent()
    dm = watch(send)
    before = set(threading.enumerate())
    for now in range(0, 600, 30):
        ticked(dm, False, True, float(now))
    assert send.sent == []
    assert not [t for t in set(threading.enumerate()) - before if t.name == deadman.THREAD]


def test_an_unhealthy_pass_sends_nothing_and_the_next_healthy_pass_sends():
    send = Sent()
    dm = watch(send)
    ticked(dm, True, False, 0.0)
    ticked(dm, True, False, 100.0)
    assert send.sent == []
    ticked(dm, True, True, 101.0)
    assert len(send.sent) == 1
    ticked(dm, True, False, 200.0)
    ticked(dm, True, False, 300.0)
    assert len(send.sent) == 1
    ticked(dm, True, True, 301.0)
    assert send.bodies() == [(URL, deadman.ALIVE)] * 2


def test_an_unhealthy_pass_never_sends_the_end_ping():
    """A failed queue read reads as no engagement; the switch takes no word of an unhealthy pass, the end included."""
    send = Sent()
    dm = watch(send, END_URL)
    ticked(dm, True, True, 0.0)
    ticked(dm, False, False, 1.0)
    ticked(dm, False, False, 2.0)
    assert send.bodies() == [(URL, deadman.ALIVE)]


def test_a_slow_receiver_never_stalls_the_loop_and_at_most_one_send_is_in_flight():
    send = Sent()
    send.gate = threading.Event()
    dm = watch(send)
    try:
        for now in (0.0, 60.0, 120.0, 180.0):
            began = time.monotonic()
            dm.tick(True, True, now)
            assert time.monotonic() - began < 4  # a tick that waited for the held send would take 10, and one through wait() just 5
        wait_for(lambda: send.inside == 1)
        assert len(send.sent) == 1 and send.most == 1
    finally:
        send.gate.set()
    assert dm.wait(5)
    # The passes that found one in flight sent nothing, so the next healthy pass sends at once.
    ticked(dm, True, True, 181.0)
    assert len(send.sent) == 2 and send.most == 1


def test_the_end_ping_goes_to_end_url_once_when_the_last_call_ends():
    send = Sent()
    dm = watch(send, END_URL)
    ticked(dm, True, True, 0.0)
    for now in (1.0, 2.0, 90.0):
        ticked(dm, False, True, now)
    assert send.bodies() == [(URL, deadman.ALIVE), (END_URL, deadman.END)]
    assert deadman.END == b'{"event":"end"}'
    # The state resets: the next call's first ping goes at once, and its end gets one end ping of its own.
    ticked(dm, True, True, 91.0)
    ticked(dm, False, True, 92.0)
    assert send.bodies()[2:] == [(URL, deadman.ALIVE), (END_URL, deadman.END)]


def test_an_end_with_no_ping_before_it_sends_nothing():
    send = Sent()
    dm = watch(send, END_URL)
    ticked(dm, True, False, 0.0)
    ticked(dm, False, True, 1.0)
    assert send.sent == []


def test_no_end_url_means_no_end_ping():
    send = Sent()
    dm = watch(send)
    ticked(dm, True, True, 0.0)
    for now in (1.0, 2.0, 200.0):
        ticked(dm, False, True, now)
    assert send.bodies() == [(URL, deadman.ALIVE)]


def test_a_failed_ping_warns_once_naming_the_exception_class_and_never_the_address(capsys):
    send = Sent(fail=urllib.error.URLError(f"cannot reach {URL}"))
    dm = watch(send)
    for now in (0.0, 60.0, 120.0):
        ticked(dm, True, True, now)
    err = capsys.readouterr().err
    warned = [line for line in err.splitlines() if line.startswith("knightd: warning: ")]
    assert len(warned) == 1 and "URLError" in warned[0]
    assert not any(s in err for s in SECRETS)
    send.fail = None
    ticked(dm, True, True, 180.0)
    again = capsys.readouterr().err
    assert "knightd: warning" not in again and again.count("\n") == 1
    send.fail = TimeoutError(URL)
    ticked(dm, True, True, 240.0)
    err = capsys.readouterr().err
    assert err.startswith("knightd: warning: ") and "TimeoutError" in err and not any(s in err for s in SECRETS)


class Flaky(Sent):
    """A sender whose sends fail at the times in `failing`, by the time each pass gives it through `now`."""

    def __init__(self, failing: set[float]) -> None:
        super().__init__()
        self.failing = failing
        self.now = 0.0
        self.delivered: list[float] = []

    def __call__(self, url: str, body: bytes) -> None:
        self.fail = TimeoutError("the drill's receiver did not answer") if self.now in self.failing else None
        super().__call__(url, body)
        self.delivered.append(self.now)


def test_a_failed_ping_is_retried_after_a_short_backoff_and_the_receivers_silence_stays_under_its_grace(capsys):
    """One failed send at T is tried again `RETRY_SECONDS` later, well before T+60,
    and the interval runs from the last ping the receiver got, so a receiver that alerts after 90 seconds of silence
    (the contract: a grace of at least PING_SECONDS + RETRY_SECONDS + TIMEOUT_SECONDS, 75 seconds) stays quiet
    through one lost ping."""
    grace = 90.0
    send = Flaky({60.0})
    dm = watch(send)
    tried = []
    for second in range(0, 301):
        send.now = float(second)
        before = len(send.sent)
        ticked(dm, True, True, float(second))
        if len(send.sent) > before:
            tried.append(float(second))
    retry = tried[2]
    assert tried[:2] == [0.0, 60.0] and 60.0 < retry < 120.0, tried
    assert retry == 60.0 + deadman.RETRY_SECONDS and 5 <= deadman.RETRY_SECONDS <= 10
    assert deadman.PING_SECONDS + deadman.RETRY_SECONDS + deadman.TIMEOUT_SECONDS <= grace
    gaps = [b - a for a, b in zip(send.delivered, send.delivered[1:], strict=False)]
    assert max(gaps) < grace, gaps
    # Once the retry lands, the interval runs from it.
    assert tried[3:] == [retry + 60.0 * n for n in range(1, len(tried) - 2)]
    assert capsys.readouterr().err.count("knightd: warning: ") == 1


def test_a_failed_end_ping_is_tried_once_more_and_only_once():
    send = Sent()
    dm = watch(send, END_URL)
    ticked(dm, True, True, 0.0)
    send.fail = TimeoutError("the drill's receiver did not answer")
    # The retry waits RETRY_SECONDS from the first end ping's start, as an alive ping's does.
    assert sent_on(dm, send, [(False, True, float(second)) for second in range(1, 200)]) == [
        1.0, 1.0 + deadman.RETRY_SECONDS]
    assert send.bodies() == [(URL, deadman.ALIVE), (END_URL, deadman.END), (END_URL, deadman.END)]
    # A retry that lands ends it too: one more end ping at most, whatever the first one's outcome.
    send.fail = None
    send.sent.clear()
    ticked(dm, True, True, 300.0)
    send.fail = OSError("the drill's receiver did not answer")
    ticked(dm, False, True, 301.0)
    send.fail = None
    for second in range(302, 400):
        ticked(dm, False, True, float(second))
    assert send.bodies() == [(URL, deadman.ALIVE), (END_URL, deadman.END), (END_URL, deadman.END)]


def test_a_ping_of_an_earlier_run_that_lands_late_leaves_the_next_runs_first_ping_at_once():
    send = Sent()
    send.gate = threading.Event()
    dm = watch(send)
    dm.tick(True, True, 0.0)
    wait_for(lambda: send.inside == 1)
    try:
        # The run ends while its ping is still in flight; the ping lands after.
        dm.tick(False, True, 1.0)
    finally:
        send.gate.set()
    assert dm.wait(5)
    ticked(dm, True, True, 2.0)
    assert send.bodies() == [(URL, deadman.ALIVE)] * 2


class NoThread(threading.Thread):
    """A thread the system cannot start, as when the process has run out of threads."""

    def start(self) -> None:
        raise RuntimeError("can't start new thread")


def test_a_send_whose_thread_cannot_start_warns_once_and_is_tried_again(capsys):
    """A RuntimeError from Thread.start never reaches knightd's loop. It counts as a failed send:
    one warning, the ping tried again RETRY_SECONDS later, and an end ping tried again on the next pass."""
    send = Sent()
    dm = watch(send, END_URL)
    with pytest.MonkeyPatch.context() as m:
        m.setattr(deadman.threading, "Thread", NoThread)
        dm.tick(True, True, 0.0)
        dm.tick(True, True, 1.0)
    assert send.sent == []
    err = capsys.readouterr().err
    assert err.count("knightd: warning: the dead man's switch could not ping its receiver (RuntimeError)") == 1
    ticked(dm, True, True, deadman.RETRY_SECONDS - 0.1)
    assert send.sent == []
    ticked(dm, True, True, deadman.RETRY_SECONDS)
    assert send.bodies() == [(URL, deadman.ALIVE)]
    assert "the dead man's switch pings its receiver again" in capsys.readouterr().err
    with pytest.MonkeyPatch.context() as m:
        m.setattr(deadman.threading, "Thread", NoThread)
        dm.tick(False, True, 20.0)
    # An end ping whose thread cannot start warns as an alive ping's does, once, and the one taken after it says so.
    assert capsys.readouterr().err.splitlines() == [
        "knightd: warning: the dead man's switch could not ping its receiver (RuntimeError); the receiver alerts if "
        "this goes on"]
    ticked(dm, False, True, 20.1)
    assert send.bodies() == [(URL, deadman.ALIVE), (END_URL, deadman.END)], "the end ping waits for no backoff"
    assert capsys.readouterr().err.splitlines() == ["knightd: the dead man's switch pings its receiver again"]
    ticked(dm, False, True, 20.2)
    # The end ping was taken, so the failed start leaves no second one behind it.
    ticked(dm, False, True, 20.0 + deadman.RETRY_SECONDS)
    ticked(dm, False, True, 40.0)
    assert send.bodies() == [(URL, deadman.ALIVE), (END_URL, deadman.END)]


def test_an_end_ping_due_while_a_ping_is_in_flight_goes_once_that_ping_ends():
    """The first pass with nothing unfinished finds the last ping still in flight, so
    the end ping cannot start then; it stays due and goes on the next pass after that ping ends, once."""
    send = Sent()
    send.gate = threading.Event()
    dm = watch(send, END_URL)
    try:
        dm.tick(True, True, 0.0)
        wait_for(lambda: send.inside == 1)
        dm.tick(False, True, 1.0)
        assert send.bodies() == [(URL, deadman.ALIVE)]
    finally:
        send.gate.set()
    assert dm.wait(5)
    ticked(dm, False, True, 2.0)
    ticked(dm, False, True, 3.0)
    assert send.bodies() == [(URL, deadman.ALIVE), (END_URL, deadman.END)]


def test_an_end_ping_still_due_when_the_calls_come_back_is_dropped_and_the_next_run_ends_once():
    """A run whose end ping could not start ends there; calls that come back start a new
    run, which owes an end ping only once one of its own pings went out. Here the first run's end ping and the second
    run's alive ping both find no thread, so the idle pass after them sends nothing. The third run pings, ends with one
    end ping, and the idle passes after it send no second one."""
    send = Sent()
    dm = watch(send, END_URL)
    ticked(dm, True, True, 0.0)
    with pytest.MonkeyPatch.context() as m:
        m.setattr(deadman.threading, "Thread", NoThread)
        dm.tick(False, True, 1.0)
        dm.tick(True, True, 2.0)
    ticked(dm, False, True, 3.0)
    assert send.bodies() == [(URL, deadman.ALIVE)]
    assert sent_on(dm, send, [(True, True, 20.0), (False, True, 21.0), (False, True, 22.0),
                              (False, True, 21.0 + deadman.RETRY_SECONDS), (False, True, 200.0)]) == [20.0, 21.0]
    assert send.bodies()[1:] == [(URL, deadman.ALIVE), (END_URL, deadman.END)]


def test_a_run_that_starts_within_the_period_of_the_last_runs_ping_pings_at_once():
    """The end of a run forgets when its last ping went, so the next run's first ping goes
    on its first pass, however soon after the last ping that is."""
    send = Sent()
    dm = watch(send)
    passes = [(True, True, 0.0), (False, True, 1.0), (False, True, 2.0), (True, True, 3.0)]
    assert sent_on(dm, send, passes) == [0.0, 3.0]


def test_a_run_that_starts_within_the_backoff_of_the_last_runs_failed_ping_pings_at_once():
    """The end of a run forgets its failed ping too, so the next run's first ping waits
    for no backoff."""
    send = Sent(fail=TimeoutError("the drill's receiver did not answer"))
    dm = watch(send)
    ticked(dm, True, True, 0.0)
    send.fail = None
    assert sent_on(dm, send, [(False, True, 1.0), (True, True, 2.0)]) == [2.0]
    assert send.bodies() == [(URL, deadman.ALIVE)] * 2


def test_a_stopped_switch_sends_nothing_and_its_sender_ends_within_the_timeout(monkeypatch):
    monkeypatch.setattr(deadman, "TIMEOUT_SECONDS", 0.3)
    send = Sent()
    send.gate = threading.Event()
    dm = watch(send, END_URL)
    dm.tick(True, True, 0.0)
    wait_for(lambda: send.inside == 1)
    began = time.monotonic()
    try:
        dm.stop()
        # stop waits for nothing (knightd's close waits after it lets the lock go); the send still blocks, so wait
        # gives up on it after the timeout, which the test shortened.
        assert time.monotonic() - began < deadman.TIMEOUT_SECONDS
        assert not dm.wait()
    finally:
        send.gate.set()
    assert time.monotonic() - began <= deadman.TIMEOUT_SECONDS + 1
    assert dm.wait(5)
    ticked(dm, False, True, 1.0)
    ticked(dm, True, True, 100.0)
    assert send.bodies() == [(URL, deadman.ALIVE)]


# --- the receiver file -------------------------------------------------------------------------


def test_no_file_means_the_switch_is_off_and_no_sender_thread_starts(fast, capsys):
    assert deadman.load() == (None, deadman.NO_RECEIVER)
    assert deadman.NO_RECEIVER == "off: no receiver set"
    unfinished_row()
    seen: set[str] = set()
    with kf.running() as daemon:
        assert not daemon.watch.on and daemon.watch.state == deadman.NO_RECEIVER
        with serving(daemon):
            for _ in range(20):
                seen |= {t.name for t in threading.enumerate()}
                time.sleep(0.02)
    assert deadman.THREAD not in seen
    assert "knightd: dead man's switch: off: no receiver set" in capsys.readouterr().err


def test_a_receiver_file_turns_the_switch_on():
    alerts(RECEIVER)
    receiver, state = deadman.load()
    assert state == deadman.ON == "on"
    assert receiver == deadman.Receiver(URL, None)
    alerts(f'{RECEIVER}end_url = "{END_URL}"\n')
    assert deadman.load() == (deadman.Receiver(URL, END_URL), "on")
    # Its repr never holds the address, so no log line built from it can.
    assert not any(s in repr(deadman.load()) for s in SECRETS)


@pytest.mark.parametrize("mode", [0o640, 0o604, 0o660, 0o606, 0o610, 0o601])
def test_alerts_toml_with_group_or_other_bits_turns_the_switch_off_and_says_why(mode):
    alerts(RECEIVER, mode)
    receiver, state = deadman.load()
    assert receiver is None
    assert state.startswith("off: ") and "group or other" in state and "chmod 600" in state
    assert not any(s in state for s in SECRETS)


def test_an_alerts_toml_that_is_a_link_another_users_or_not_a_file_turns_the_switch_off(tmp_path, monkeypatch):
    real = tmp_path / "real.toml"
    real.write_text(RECEIVER)
    real.chmod(0o600)
    link = paths.private_dir(paths.home()) / deadman.FILE
    link.symlink_to(real)
    # The exact text: an open that fails for another reason says "cannot be opened" with the system's words, which
    # for a link also name links.
    assert deadman.load() == (None, "off: alerts.toml is a link; it must be a regular file")
    link.unlink()
    link.mkdir()
    receiver, state = deadman.load()
    assert receiver is None and state.startswith("off: ") and "regular file" in state
    link.rmdir()
    alerts(RECEIVER)
    monkeypatch.setattr(os, "geteuid", lambda: os.getuid() + 1)
    receiver, state = deadman.load()
    assert receiver is None and state.startswith("off: ") and "another user" in state


@pytest.mark.parametrize("text", [
    '[deadman]\nurl = "http://receiver.example.com/ping/canary-token-7f3a"\n',
    f'{RECEIVER}end_url = "http://receiver.example.com/end/canary-token-7f3a"\n',
    f'{RECEIVER}canary-token-7f3a = "x"\n',
    f'{RECEIVER}\n[other]\nurl = "{URL}"\n',
    f'url = "{URL}"\n',
    '[deadman]\nend_url = "https://receiver.example.com/end/canary-token-7f3a"\n',
    "[deadman]\nurl = 7\n",
    '[deadman]\nurl = "https://"\n',
    '[deadman]\nurl = "https://receiver.example.com/ping/canary-token-7f3a\\n"\n',
    '[deadman]\nurl = "ftp://receiver.example.com/canary-token-7f3a"\n',
    '[deadman]\nurl = "https://receiver.example.com/ping canary-token-7f3a"\n',
    "[deadman\nurl = receiver.example.com canary-token-7f3a\n",
    "deadman = 1\n",
    f"# {'x' * 5000}\n{RECEIVER}",
    "\xff\xfe",
], ids=["http", "http-end", "unknown-key", "unknown-table", "no-table", "no-url", "not-text", "no-host", "control",
        "ftp", "space", "not-toml", "not-a-table", "over-4-kib", "not-utf8"])
def test_an_http_address_or_an_unknown_key_turns_the_switch_off(text):
    path = alerts("")
    path.write_bytes(text.encode("latin-1") if text == "\xff\xfe" else text.encode("utf-8"))
    receiver, state = deadman.load()
    assert receiver is None
    assert state.startswith("off: ") and state != deadman.NO_RECEIVER
    assert not any(s in state for s in SECRETS)



def test_a_fifo_at_alerts_toml_turns_the_switch_off_at_once_with_no_wait_for_a_writer():
    """Load opens the file with O_NONBLOCK, so a FIFO no writer holds is refused as
    not a regular file, at once."""
    fifo = paths.private_dir(paths.home()) / deadman.FILE
    os.mkfifo(fifo, 0o600)
    got: list[tuple[deadman.Receiver | None, str]] = []
    reader = threading.Thread(target=lambda: got.append(deadman.load()), daemon=True)
    reader.start()
    reader.join(5)
    waited = reader.is_alive()
    if waited:
        os.close(os.open(fifo, os.O_WRONLY | os.O_NONBLOCK))
        reader.join(5)
    assert not waited, "load waited on a FIFO at alerts.toml for a writer"
    assert got == [(None, "off: alerts.toml is not a regular file")]


def test_a_knight_home_that_cannot_be_had_turns_the_switch_off_and_names_only_the_error_class(monkeypatch):
    """The anchor refusing the home, or any other fault getting it, turns the switch
    off with the exception's class alone."""
    def refused(strict: bool = True) -> Path:
        raise anchor.AnchorError("the Knight home /elsewhere is not the state folder the anchor pins")

    monkeypatch.setattr(paths, "home", refused)
    assert deadman.load() == (None, "off: the Knight home cannot be read (AnchorError)")


@pytest.mark.parametrize("nested", ["a = " + "[" * 4000, "a = " + "{b = " * 800], ids=["arrays", "inline-tables"])
def test_an_alerts_toml_nested_past_the_recursion_limit_turns_the_switch_off(nested):
    """tomllib raises RecursionError on a file nested this deep, read as a file that is not TOML."""
    path = alerts("")
    path.write_text(f"[deadman]\n{nested}\n", encoding="utf-8")
    assert path.stat().st_size <= deadman.MAX_BYTES
    assert deadman.load() == (None, f"off: {deadman.FILE} is not valid TOML in UTF-8")

# --- knightd's loop -----------------------------------------------------------------------------


def started_with(send: Sent, monkeypatch, text: str = RECEIVER) -> contextlib.AbstractContextManager[knightd.Daemon]:
    alerts(text)
    monkeypatch.setattr(deadman, "https_sender", send.factory())
    return kf.running()


def test_knightd_pings_from_its_loop_while_a_call_is_unfinished(fast, monkeypatch):
    unfinished_row()
    send = Sent()
    with started_with(send, monkeypatch) as daemon:
        assert daemon.watch.on and daemon.watch.state == "on"
        with serving(daemon):
            wait_for(lambda: len(send.sent) >= 3)
        assert sends_done(daemon)
    times = [at for at, _, _ in send.sent]
    gaps = [b - a for a, b in zip(times, times[1:], strict=False)]
    assert all(g >= 0.2 - 0.02 for g in gaps), gaps
    assert {body for _, body in send.bodies()} == {deadman.ALIVE}


def test_an_idle_knightd_sends_nothing(fast, monkeypatch):
    send = Sent()
    with started_with(send, monkeypatch) as daemon:
        with serving(daemon):
            time.sleep(0.5)
    assert send.sent == []


def test_the_ping_body_is_fixed_and_holds_no_name_id_or_count(fast, monkeypatch):
    canary_engagement, canary_call = "canary-eng-5c1d", "c0ffee" + "0" * 26
    unfinished_row(canary_engagement, canary_call)
    send = Sent()
    with started_with(send, monkeypatch, f'{RECEIVER}end_url = "{END_URL}"\n') as daemon:
        with serving(daemon):
            wait_for(lambda: len(send.sent) >= 2)
        assert sends_done(daemon)
    assert deadman.ALIVE == b'{"event":"alive"}'
    for url, body in send.bodies():
        assert (url, body) == (URL, deadman.ALIVE)
        for canary in (canary_engagement, canary_call, canary_call[:8], "1", "s1", "r1", "nmap", "recon"):
            assert canary.encode() not in body and canary not in url.replace(URL, "")


def test_a_failed_queue_read_stops_the_pings(fast, monkeypatch, capsys):
    unfinished_row()
    send = Sent()
    with started_with(send, monkeypatch) as daemon:
        # The fact under test: a failed queue read stops the pings and never stops the serve loop. The loop runs in
        # a thread the OS schedules, so under heavy parallel load it can be starved for seconds; a wall-clock budget
        # of passes made this flaky (flakes.md). Instead wait on the loop's own progress with no such budget. ran_on
        # is set from inside the loop's own queue read, once the loop has gone on reading after its reads began
        # failing. loop_woke is set by that same progress or, through serving's on_exit, when the serve thread ends.
        # The two outcomes the test decides on are the loop running on (ran_on set) and the loop stopping (thread
        # ended, ran_on still unset); a raised read reaches one or the other and cannot hang the loop. The 600 s on
        # loop_woke is only a hang guard for a deadlock elsewhere in knightd (there is no pytest-timeout to end a hung
        # test), not the fact under test: it is 20 times the old budget, so load cannot trip it, but a true hang
        # still fails by name.
        ran_on = threading.Event()
        loop_woke = threading.Event()
        with serving(daemon, on_exit=loop_woke):
            wait_for(lambda: len(send.sent) >= 1)
            assert sends_done(daemon)

            # Every queue read fails. A pass reads the queue once, in its poll, so the third failed read means the
            # loop has run two whole passes on reads that failed.
            real = daemon.commit.unfinished_engagements
            reads = {"failed": 0}

            def failing_read() -> list[str]:
                reads["failed"] += 1
                if reads["failed"] >= 3:  # the loop kept reading after its reads failed: it ran on
                    ran_on.set()
                    loop_woke.set()
                raise commitsvc.CommitError("the drill's queue cannot be read")

            monkeypatch.setattr(daemon.commit, "unfinished_engagements", failing_read)
            assert loop_woke.wait(600), "hang guard: the serve loop neither ran on nor ended in 600 s"
            assert ran_on.is_set(), "a failed queue read stopped the serve loop"
            assert sends_done(daemon)
            count = len(send.sent)
            time.sleep(0.6)
            assert len(send.sent) == count
            monkeypatch.setattr(daemon.commit, "unfinished_engagements", real)
            wait_for(lambda: len(send.sent) > count)
        assert sends_done(daemon)
    assert "the drill's queue cannot be read" in capsys.readouterr().err


# The idle check uses the pass's one queue read, and a read that did not answer is never idle.
# Failed before the change: the idle check read the queue a second time, outside poll's guard, so a read that failed
# there ended serve with the error. A pass now reads the queue once, in poll, and the idle check uses what that read
# kept and whether it answered.

FAIL, BUSY, REAL = "fail", "busy", "real"


class Loop(threading.Event):
    """The serve loop as a test sees it, with no wall-clock budget: it stands in for the commit service's queue read,
    which fails (FAIL), answers one engagement with unfinished rows (BUSY) or reads the real queue (REAL), and it is
    the event `serving` sets as the serve thread ends. Each read, each ping of `Rung` and the thread's end notify one
    condition, so a test waits on the loop's own signals; HANG_GUARD only catches a deadlock elsewhere in knightd,
    since there is no pytest-timeout to end a hung test."""

    def __init__(self, daemon: knightd.Daemon, mode: str, cond: threading.Condition | None = None) -> None:
        super().__init__()
        self.cond = cond if cond is not None else threading.Condition()
        self.real = daemon.commit.unfinished_engagements
        self.real_poll = daemon.poll
        self.mode = mode
        # When by time.monotonic each read was made, and the index of the first read of the current mode.
        self.reads: list[float] = []
        self.since = 0
        self.ended_at: float | None = None
        # Once `poll` stands in for the daemon's: the polls begun and returned, and for each read the two counts
        # when it was made.
        self.begun = 0
        self.returned = 0
        self.passes: list[tuple[int, int]] = []

    def poll(self) -> bool:
        with self.cond:
            self.begun += 1
        try:
            return self.real_poll()
        finally:
            with self.cond:
                self.returned += 1
                self.cond.notify_all()

    def read(self) -> list[str]:
        with self.cond:
            self.reads.append(time.monotonic())
            self.passes.append((self.begun, self.returned))
            mode = self.mode
            self.cond.notify_all()
        if mode == FAIL:
            raise commitsvc.CommitError("the drill's queue cannot be read")
        return ["eng-a"] if mode == BUSY else self.real()

    def set(self) -> None:
        with self.cond:
            self.ended_at = time.monotonic()
            super().set()
            self.cond.notify_all()

    def switch(self, mode: str) -> float | None:
        """Read in `mode` from now on; return when the last read before it was made, or None."""
        with self.cond:
            last = self.reads[-1] if self.reads else None
            self.mode, self.since = mode, len(self.reads)
            return last

    def made(self) -> list[float]:
        """The times of the reads made in the current mode; call it holding the condition."""
        return self.reads[self.since:]

    def went_on_for(self, seconds: float) -> bool:
        """Whether a read of this mode came after one made `seconds` or more past the first: the pass of that earlier
        read finished its idle check without returning. Call it holding the condition."""
        made = self.made()
        return len(made) >= 3 and made[-2] - made[0] >= seconds

    def until(self, done: Callable[[], bool], what: str) -> None:
        with self.cond:
            woke = self.cond.wait_for(lambda: done() or self.is_set(), HANG_GUARD)
            assert woke, f"hang guard: the serve loop neither {what} nor ended in {HANG_GUARD} s"
            assert done(), f"the serve loop ended before it {what}"


class Rung(Sent):
    """A sender that notifies the loop's condition after each ping it records."""

    def __init__(self) -> None:
        super().__init__()
        self.cond = threading.Condition()

    def __call__(self, url: str, body: bytes) -> None:
        try:
            super().__call__(url, body)
        finally:
            with self.cond:
                self.cond.notify_all()


def test_every_queue_read_failing_for_several_passes_neither_ends_nor_breaks_serve(fast, monkeypatch, capsys):
    with kf.running() as daemon:
        loop = Loop(daemon, FAIL)
        monkeypatch.setattr(daemon.commit, "unfinished_engagements", loop.read)
        monkeypatch.setattr(daemon, "poll", loop.poll)
        with serving(daemon, on_exit=loop) as status:
            loop.until(lambda: len(loop.made()) >= 6, "ran on through six failed reads")
            assert daemon.connections == 0 and status == []
            # A pass reads the queue once, in its poll: read n is made inside poll n, after n - 1 polls returned.
            with loop.cond:
                passes = list(loop.passes)
            assert passes == [(n, n - 1) for n in range(1, len(passes) + 1)], passes
        assert status == [0]
    err = capsys.readouterr().err
    assert "the drill's queue cannot be read" in err and "a signal asked it to stop" in err


def test_queue_reads_failing_past_the_idle_time_never_count_as_idle(fast, monkeypatch, capsys):
    """A failed read is kept as no engagement, so were it idle, a knightd whose reads fail would exit saying it has no
    unfinished call while this one is queued."""
    unfinished_row()
    monkeypatch.setattr(knightd, "IDLE_SECONDS", 0.1)
    with kf.running() as daemon:
        loop = Loop(daemon, FAIL)
        monkeypatch.setattr(daemon.commit, "unfinished_engagements", loop.read)
        with serving(daemon, on_exit=loop) as status:
            loop.until(lambda: loop.went_on_for(2 * knightd.IDLE_SECONDS), "ran on past twice the idle time")
            assert status == []
        assert status == [0]
    err = capsys.readouterr().err
    assert "idle for" not in err and "a signal asked it to stop" in err


def test_queue_reads_that_answer_an_unfinished_engagement_past_the_idle_time_never_count_as_idle(
        fast, monkeypatch, capsys):
    """Every read answers, and each names an engagement with unfinished rows, so the idle check must see them and
    never exit idle; only the stop at the end of the block ends serve. A mutant, `answered is not True
    and self.unfinished`: an answered read's unfinished rows were dropped from the
    idle check, and the one test that failed on it raced a signal against knightd's close."""
    monkeypatch.setattr(knightd, "IDLE_SECONDS", 0.1)
    with kf.running() as daemon:
        loop = Loop(daemon, BUSY)
        monkeypatch.setattr(daemon.commit, "unfinished_engagements", loop.read)
        with serving(daemon, on_exit=loop) as status:
            loop.until(lambda: loop.went_on_for(2 * knightd.IDLE_SECONDS), "ran on past twice the idle time")
            assert status == [] and daemon.unfinished == ["eng-a"]
        assert status == [0]
    err = capsys.readouterr().err
    assert "idle for" not in err and "a signal asked it to stop" in err


def test_once_queue_reads_answer_again_the_pings_resume_and_a_truly_idle_knightd_exits_after_the_idle_time(
        fast, monkeypatch, capsys):
    monkeypatch.setattr(knightd, "IDLE_SECONDS", 0.3)
    send = Rung()
    with started_with(send, monkeypatch) as daemon:
        assert daemon.watch.on
        loop = Loop(daemon, BUSY, send.cond)
        monkeypatch.setattr(daemon.commit, "unfinished_engagements", loop.read)
        with serving(daemon, on_exit=loop) as status:
            loop.until(lambda: len(send.sent) >= 1, "pinged")
            loop.switch(FAIL)
            loop.until(lambda: len(loop.made()) >= 1, "read its queue")
            assert sends_done(daemon)
            count = len(send.sent)
            loop.until(lambda: loop.went_on_for(2 * deadman.PING_SECONDS), "ran on through two ping periods")
            assert sends_done(daemon)
            assert len(send.sent) == count, "a pass whose queue read failed sent a ping"
            loop.switch(BUSY)
            loop.until(lambda: len(send.sent) > count, "pinged again once its reads answered")
            last_busy = loop.switch(REAL)
            loop.until(loop.is_set, "exited idle")
            assert status == [0]
        assert sends_done(daemon)
    assert last_busy is not None and loop.ended_at is not None
    assert loop.ended_at - last_busy >= knightd.IDLE_SECONDS
    err = capsys.readouterr().err
    assert "idle for 0.3 seconds" in err and "a signal asked it to stop" not in err


def test_poll_returns_false_when_the_queue_cannot_be_read(monkeypatch, capsys):
    unfinished_row()
    with kf.running() as daemon:
        assert daemon.poll() is True
        assert daemon.unfinished == ["eng-a"]

        def unreadable() -> list[str]:
            raise queuestore.QueueError("the drill's queue cannot be read")

        monkeypatch.setattr(daemon.commit, "unfinished_engagements", unreadable)
        assert daemon.poll() is False
        assert daemon.unfinished == []
    assert "the drill's queue cannot be read" in capsys.readouterr().err


class Clock:
    """knightd's `time` as a test drives it: `monotonic` answers `now`, which only the test moves, and every other
    name is the real module's. It stands in for knightd's own name alone, so no other module's clock moves."""

    def __init__(self, now: float) -> None:
        self.now = now

    def monotonic(self) -> float:
        return self.now

    def __getattr__(self, name: str) -> Any:
        return getattr(time, name)


def test_a_queue_that_cannot_be_read_is_logged_as_it_fails_once_a_minute_while_it_fails_and_as_it_answers(
        monkeypatch, capsys):
    """Failed before its change: every pass whose queue read failed wrote a warning to knightd's standard error,
    run/knightd.log, four lines a second with no end now that knightd stays up through the outage. Now it writes one
    line when the reads start failing, at most one a minute while they go on failing, and one when they answer
    again. The passes are driven by hand on an injected clock, a pass every POLL_SECONDS, with no sleep."""

    def unreadable() -> list[str]:
        raise queuestore.QueueError("the drill's queue cannot be read")

    def lines() -> list[str]:
        return [line for line in capsys.readouterr().err.splitlines() if "queue" in line]

    clock = Clock(1000.0)
    with kf.running() as daemon, monkeypatch.context() as patch:
        patch.setattr(knightd, "time", clock)
        real = daemon.commit.unfinished_engagements
        capsys.readouterr()
        assert daemon.poll() is True and lines() == []
        patch.setattr(daemon.commit, "unfinished_engagements", unreadable)
        logged: list[tuple[float, str]] = []
        passes = 0
        # 150 seconds of failed reads.
        while clock.now < 1150.0:
            assert daemon.poll() is False
            passes += 1
            logged += [(clock.now, line) for line in lines()]
            clock.now += knightd.POLL_SECONDS
        assert passes == 600
        assert [now for now, _ in logged] == [1000.0, 1060.0, 1120.0], len(logged)
        assert all("the drill's queue cannot be read" in line for _, line in logged)
        assert logged[0][1] == ("knightd: warning: the queue could not be read to look for halted engagements: "
                                "the drill's queue cannot be read")
        assert "60 seconds" in logged[1][1] and "120 seconds" in logged[2][1]
        # The reads answer again: one line, then none.
        patch.setattr(daemon.commit, "unfinished_engagements", real)
        assert daemon.poll() is True
        assert lines() == ["knightd: the queue answers again, after 150 seconds in which it could not be read"]
        clock.now += knightd.POLL_SECONDS
        assert daemon.poll() is True and lines() == []
        # A new outage, 80 seconds after the last line that said the reads fail, is said at once as a start, then
        # not again inside the minute.
        patch.setattr(daemon.commit, "unfinished_engagements", unreadable)
        clock.now = 1200.0
        assert daemon.poll() is False and lines() == [logged[0][1]]
        clock.now = 1259.75
        assert daemon.poll() is False and lines() == []
        clock.now = 1260.0
        assert daemon.poll() is False and lines() == [
            "knightd: warning: the queue still cannot be read, 60 seconds after its reads began failing: "
            "the drill's queue cannot be read"]
    assert knightd.QUEUE_WARN_SECONDS == knightd.HEARTBEAT_EVENT_SECONDS == 60


def test_a_queue_whose_reads_fail_on_alternate_passes_writes_two_lines_a_minute_and_counts_the_rest(
        monkeypatch, capsys):
    """Failed before its change: a pass that answered ended the outage and the next failed pass began a new one, said
    at once, so a queue whose reads failed on alternate passes wrote a line on every pass, four a second into
    run/knightd.log. Now a start is said only when QUEUE_WARN_SECONDS have passed since the last line that said the
    reads fail, the answer that ends a said start is said at once, and every start and answer held back is counted on
    the next line. Driven by hand on an injected clock, a pass every POLL_SECONDS, with no sleep."""

    def lines() -> list[str]:
        return [line for line in capsys.readouterr().err.splitlines() if "queue" in line]

    clock = Clock(1000.0)
    with kf.running() as daemon, monkeypatch.context() as patch:
        patch.setattr(knightd, "time", clock)
        real = daemon.commit.unfinished_engagements
        reads = 0

        def flaky() -> list[str]:
            nonlocal reads
            reads += 1
            if reads % 2:
                raise queuestore.QueueError("the drill's queue cannot be read")
            return real()

        capsys.readouterr()
        patch.setattr(daemon.commit, "unfinished_engagements", flaky)
        logged: list[tuple[float, str]] = []
        # 300 seconds, 1200 passes, the reads failing and answering in turn.
        while clock.now < 1300.0:
            assert daemon.poll() is (reads % 2 == 0)
            logged += [(clock.now, line) for line in lines()]
            clock.now += knightd.POLL_SECONDS
        assert reads == 1200
        assert [now for now, _ in logged] == [1000.0, 1000.25, 1060.0, 1060.25, 1120.0, 1120.25, 1180.0, 1180.25,
                                              1240.0, 1240.25], len(logged)
        start = ("knightd: warning: the queue could not be read to look for halted engagements: "
                 "the drill's queue cannot be read")
        answer = "knightd: the queue answers again, after 0 seconds in which it could not be read"
        held = "; its reads began failing or answered again 238 more times since the last line about them"
        assert [line for _, line in logged] == [start, answer] + [start + held, answer] * 4
        # The reads answer from now on: the starts and answers held back since 1240.25 are said once, when a minute
        # has passed since the last start was said, and then nothing more is.
        patch.setattr(daemon.commit, "unfinished_engagements", real)
        logged = []
        while clock.now < 1400.0:
            assert daemon.poll() is True
            logged += [(clock.now, line) for line in lines()]
            clock.now += knightd.POLL_SECONDS
        assert logged == [(1300.0, answer + held.replace("238", "237"))]


def test_the_line_after_a_line_that_counts_held_back_answers_waits_the_full_minute(monkeypatch, capsys):
    """A line that says the queue answers again and counts the starts and answers held back is a line about the
    reads, so the next one, a start included, waits QUEUE_WARN_SECONDS from it and not from the start said before it.
    A mutant without one line: the held answers line left the minute counted from the
    earlier start, so a start one second after it was said at once. Driven by hand on an injected clock."""

    def lines() -> list[str]:
        return [line for line in capsys.readouterr().err.splitlines() if "queue" in line]

    def unreadable() -> list[str]:
        raise queuestore.QueueError("the drill's queue cannot be read")

    clock = Clock(1000.0)
    with kf.running() as daemon, monkeypatch.context() as patch:
        patch.setattr(knightd, "time", clock)
        real = daemon.commit.unfinished_engagements
        capsys.readouterr()

        def at(now: float, read: Callable[[], list[str]]) -> list[str]:
            clock.now = now
            patch.setattr(daemon.commit, "unfinished_engagements", read)
            assert daemon.poll() is (read is real)
            return lines()

        start = ("knightd: warning: the queue could not be read to look for halted engagements: "
                 "the drill's queue cannot be read")
        # A start said at 1000 and its answer said at once; a second start and its answer inside the minute, both held.
        assert at(1000.0, unreadable) == [start]
        assert at(1000.25, real) == ["knightd: the queue answers again, after 0 seconds in which it could not be read"]
        assert at(1000.5, unreadable) == []
        assert at(1000.75, real) == []
        # A minute after the start was said, the held answers are said and counted.
        assert at(1059.75, real) == []
        held = "; its reads began failing or answered again 1 more times since the last line about them"
        assert at(1060.0, real) == [
            "knightd: the queue answers again, after 0 seconds in which it could not be read" + held]
        # A start a second later is held, though 61 seconds have passed since the start said at 1000; it is said,
        # with nothing held before it to count, only once a minute has passed since the line at 1060.
        assert at(1061.0, unreadable) == []
        assert at(1119.75, unreadable) == []
        assert at(1120.0, unreadable) == [start]


def test_the_pump_thread_dying_stops_the_pings(fast, monkeypatch):
    unfinished_row()
    send = Sent()
    with started_with(send, monkeypatch) as daemon:
        with serving(daemon):
            wait_for(lambda: len(send.sent) >= 2)
            assert daemon.pump.alive
            daemon.pump.stop()
            assert not daemon.pump.alive
            assert sends_done(daemon)
            count = len(send.sent)
            time.sleep(0.8)
            assert len(send.sent) <= count + 1
            settled = len(send.sent)
            time.sleep(0.8)
            assert len(send.sent) == settled
        assert sends_done(daemon)


def test_a_stop_with_calls_still_queued_sends_no_end_ping(fast, monkeypatch):
    unfinished_row()
    send = Sent()
    with started_with(send, monkeypatch, f'{RECEIVER}end_url = "{END_URL}"\n') as daemon:
        with serving(daemon):
            wait_for(lambda: len(send.sent) >= 1)
    assert send.bodies() and all(body == deadman.ALIVE for _, body in send.bodies())
    assert deadman.THREAD not in {t.name for t in threading.enumerate()}
    # knightd's close stopped the switch: a pass after it, the last call's end included, sends nothing.
    count = len(send.sent)
    daemon.watch.tick(False, True, 10_000.0)
    daemon.watch.tick(True, True, 20_000.0)
    assert sends_done(daemon) and len(send.sent) == count


# --- knightd's own state, as knight status shows it (docs M1) ---------


def switch_line(capsys) -> str:
    assert cli.main(["status"]) == 0
    [line] = [x for x in capsys.readouterr().out.splitlines() if x.startswith("dead man's switch: ")]
    return line


DOWN = "dead man's switch: knightd is down; from alerts.toml now: {} (knightd reads alerts.toml only when it starts)"


def lock_let_go(run: Path) -> bool:
    """Whether knightd has let its lock in `run` go. Release empties the lock file and then closes it, so a read
    between the two finds the lock held with no pid in it, ClientError, which means not yet."""
    try:
        return intake.Client(run).holder() is None
    except intake.ClientError:
        return False


def test_a_receiver_that_hangs_never_delays_knightds_shutdown(fast, monkeypatch):
    """Close stops the switch, then closes every service and lets the lock go while a send still
    hangs, and only then waits for that send, at most TIMEOUT_SECONDS. close returns once the send has ended."""
    monkeypatch.setattr(deadman, "TIMEOUT_SECONDS", 5)
    unfinished_row()
    send = Sent()
    send.gate = threading.Event()
    alerts(RECEIVER)
    monkeypatch.setattr(deadman, "https_sender", send.factory())
    run = paths.home() / "run"
    daemon = knightd.start()
    closer = threading.Thread(target=daemon.close, name="test-close")
    try:
        with serving(daemon):
            wait_for(lambda: send.inside == 1)
        closer.start()
        began = time.monotonic()
        wait_for(lambda: lock_let_go(run), seconds=10)
        let_go = time.monotonic() - began
        hanging = closer.is_alive() and send.inside == 1
    finally:
        send.gate.set()
        if not closer.is_alive() and closer.ident is None:
            daemon.close()
        closer.join(10)
    assert let_go < 2, f"the lock was let go {let_go:.1f} seconds into close, behind the hanging send"
    assert hanging, "close returned before the hanging send ended"
    assert not closer.is_alive() and send.inside == 0


def test_status_says_the_switch_is_off_while_knightd_closes_after_stopping_it(monkeypatch, capsys):
    """Close stops the switch first, and the pump can take minutes to let its calls
    finish, so knightd's record says off from that moment, still under the lock: status shows "off: knightd is
    stopping" while close waits on the pump, never "on"."""
    send = Sent()
    monkeypatch.setattr(deadman, "https_sender", send.factory())
    alerts(RECEIVER)
    daemon = knightd.start()
    reached, gate = threading.Event(), threading.Event()
    real_stop = daemon.pump.stop

    def slow_stop(*args: Any, **kwargs: Any) -> Any:
        reached.set()
        assert gate.wait(10), "the test never let the pump stop"
        return real_stop(*args, **kwargs)

    monkeypatch.setattr(daemon.pump, "stop", slow_stop)
    closer = threading.Thread(target=daemon.close, name="test-close")
    try:
        assert switch_line(capsys) == "dead man's switch: on"
        closer.start()
        assert reached.wait(10), "close never reached the pump"
        line = switch_line(capsys)
    finally:
        gate.set()
        if closer.ident is None:
            daemon.close()
        closer.join(10)
    assert not closer.is_alive()
    assert line == "dead man's switch: off: knightd is stopping"
    assert switch_line(capsys) == DOWN.format("on")


def test_an_alerts_toml_added_after_knightd_started_shows_knightds_state_off(monkeypatch, capsys):
    """knightd reads alerts.toml once, at start. A file the owner adds while it runs pings nothing, so status shows
    knightd's own state, off, and never the file's; once knightd is down it shows the file's, saying so."""
    send = Sent()
    monkeypatch.setattr(deadman, "https_sender", send.factory())
    with kf.running():
        capsys.readouterr()
        alerts(RECEIVER)
        assert switch_line(capsys) == "dead man's switch: off: no receiver set"
    assert switch_line(capsys) == DOWN.format("on")
    assert send.sent == []


def test_a_pinned_bundle_that_fails_at_start_shows_off_with_the_reason_in_status(monkeypatch, capsys):
    def broken(cafile: Path | None = None) -> Any:
        raise trust.TrustError("the drill's bundle differs from its pin")

    alerts(RECEIVER)
    monkeypatch.setattr(deadman, "https_sender", broken)
    with kf.running() as daemon:
        assert not daemon.watch.on
        capsys.readouterr()
        line = switch_line(capsys)
    assert line == "dead man's switch: off: the pinned certificate bundle cannot be loaded (TrustError)"
    assert switch_line(capsys) == DOWN.format("on")


def test_a_fifo_at_the_pinned_bundle_turns_the_switch_off_before_any_socket_or_thread_and_knightd_serves(
        tmp_path, monkeypatch, capsys):
    """knightd reads the receiver and the pinned bundle before it binds a socket or starts a
    thread, and the bundle with the admission checks (trust.verified), so a FIFO in its place turns the switch off
    with the reason at once, with no wait for a writer, and knightd starts and serves."""
    pinned = tmp_path / "pinned"
    pinned.mkdir()
    fifo = pinned / trust.CA_BUNDLE
    os.mkfifo(fifo, 0o600)
    monkeypatch.setattr(trust, "folder", lambda: pinned)
    monkeypatch.setattr(deadman, "https_sender", REAL_SENDER)
    alerts(RECEIVER)
    before = set(threading.enumerate())
    run = paths.home() / "run"
    seen: list[tuple[list[str], list[str]]] = []
    real_from_home = deadman.from_home

    def from_home() -> deadman.DeadMan:
        seen.append(([name for name in (intake.INTAKE_SOCKET, intake.CONTROL_SOCKET) if (run / name).exists()],
                     [t.name for t in threading.enumerate() if t not in before and t is not threading.current_thread()]))
        return real_from_home()

    monkeypatch.setattr(deadman, "from_home", from_home)
    started: list[knightd.Daemon] = []
    failed: list[BaseException] = []

    def start() -> None:
        try:
            started.append(knightd.start())
        except BaseException as exc:  # noqa: BLE001 - the test reads what it raised
            failed.append(exc)

    starter = threading.Thread(target=start, daemon=True)
    starter.start()
    starter.join(10)
    waited = starter.is_alive()
    if waited:
        with contextlib.suppress(OSError):
            os.close(os.open(fifo, os.O_WRONLY | os.O_NONBLOCK))
        starter.join(10)
    try:
        assert not waited, "knightd waited on a FIFO at the pinned bundle"
        assert failed == [] and len(started) == 1
        assert seen == [([], [])]
        daemon = started[0]
        assert not daemon.watch.on
        assert daemon.watch.state == "off: the pinned certificate bundle cannot be loaded (TrustError)"
        capsys.readouterr()
        assert switch_line(capsys) == f"dead man's switch: {daemon.watch.state}"
        asked = {"verb": "pause", "token": kf.operator_token(), "engagement": kf.ENGAGEMENT}
        assert kf.ask(asked, kf.control_path())["refused"] == []
    finally:
        for daemon in started:
            daemon.close()


def test_knightds_switch_state_file_is_owner_only_names_its_process_and_never_the_address(monkeypatch, capsys):
    """The file under run/ is knightd's own: owner-only, the state and the pid and start time of the knightd that
    wrote it, so status takes it only from the running one. One another process left, or one that cannot be read,
    reads as not known while knightd runs."""
    send = Sent()
    monkeypatch.setattr(deadman, "https_sender", send.factory())
    alerts(f'{RECEIVER}end_url = "{END_URL}"\n')
    with kf.running():
        path = paths.home() / "run" / deadman.STATE_FILE
        assert path.stat().st_mode & 0o777 == 0o600
        raw = path.read_bytes()
        for secret in SECRETS:
            assert secret.encode() not in raw
        assert deadman.read_state() == {"v": 1, "state": "on", "pid": os.getpid(),
                                        "started": knightd.process_started(os.getpid())}
        assert switch_line(capsys) == "dead man's switch: on"
        record = deadman.read_state()
        assert record is not None
        for forged in ({**record, "pid": os.getppid()}, {**record, "started": record["started"] + 1},
                       {**record, "state": "on\x1b[2J"}, {**record, "state": "off: x\x1b[2J"},
                       {**record, "state": "all clear"}, {**record, "v": 2}, {**record, "extra": 1}):
            paths.replace_volatile(path, json.dumps(forged).encode())
            assert switch_line(capsys) == "dead man's switch: not known: the running knightd's record of it cannot be read"
        # A record with no start time is never taken, even when the holder's start time cannot be had either.
        paths.replace_volatile(path, json.dumps({**record, "started": None}).encode())
        with pytest.MonkeyPatch.context() as m:
            m.setattr(knightd, "process_started", lambda pid: None)
            line = switch_line(capsys)
        assert line == "dead man's switch: not known: the running knightd's record of it cannot be read"
        # A record another user owns is never taken: deadman, alone, sees itself as someone else.
        paths.replace_volatile(path, json.dumps(record).encode())
        assert switch_line(capsys) == "dead man's switch: on"

        class OtherUser:
            def __getattr__(self, name: str) -> Any:
                return getattr(os, name)

            def geteuid(self) -> int:
                return os.geteuid() + 1

        with pytest.MonkeyPatch.context() as m:
            m.setattr(deadman, "os", OtherUser())
            line = switch_line(capsys)
        assert line == "dead man's switch: not known: the running knightd's record of it cannot be read"
        path.unlink()
        os.mkfifo(path, 0o600)
        read: list[object] = []
        reader = threading.Thread(target=lambda: read.append(deadman.read_state()), daemon=True)
        reader.start()
        reader.join(5)
        waited = reader.is_alive()
        if waited:
            os.close(os.open(path, os.O_WRONLY | os.O_NONBLOCK))
            reader.join(5)
        assert not waited, "a FIFO in place of the record must be refused at once, with no wait for a writer"
        assert read == [None]
        path.unlink()
        assert switch_line(capsys) == "dead man's switch: not known: the running knightd's record of it cannot be read"
    assert send.sent == []


def test_knightd_removes_its_switch_record_before_it_lets_its_lock_go(monkeypatch):
    """The record goes while knightd still holds the lock, so a knightd that takes the lock
    next never has its own record removed by the one before it."""
    send = Sent()
    monkeypatch.setattr(deadman, "https_sender", send.factory())
    alerts(RECEIVER)
    daemon = knightd.start()
    path = paths.home() / "run" / deadman.STATE_FILE
    present: list[bool] = []
    real_release = daemon.held.release

    def release() -> None:
        present.append(path.exists())
        real_release()

    monkeypatch.setattr(daemon.held, "release", release)
    assert path.exists()
    daemon.close()
    assert present == [False]
    assert not path.exists()


def test_the_address_never_appears_in_knightd_output_or_status(fast, monkeypatch, capsys):
    unfinished_row()
    send = Sent(fail=urllib.error.URLError(f"no route to {URL}"))
    with started_with(send, monkeypatch, f'{RECEIVER}end_url = "{END_URL}"\n') as daemon:
        with serving(daemon):
            wait_for(lambda: len(send.sent) >= 2)
        assert sends_done(daemon)
        assert cli.main(["status"]) == 0
    captured = capsys.readouterr()
    assert "knightd: dead man's switch: on" in captured.err
    assert "dead man's switch: on" in captured.out
    assert "URLError" in captured.err
    for secret in SECRETS:
        assert secret not in captured.out and secret not in captured.err


# --- the sender, against a loopback server with a throwaway certificate --------------------------


def _certificate(folder: Path) -> tuple[Path, Path]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(1).not_valid_before(datetime.now(UTC) - timedelta(days=1))
        .not_valid_after(datetime.now(UTC) + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"),
                                                    x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = folder / "cert.pem", folder / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    return cert_path, key_path


@pytest.fixture
def receiver(tmp_path):
    """An HTTPS server on 127.0.0.1 that records each request: /ping answers 200, /redirect 302 to /landed, /fail 500."""
    cert, key = _certificate(tmp_path)
    got: list[dict[str, Any]] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a: Any) -> None:
            pass

        def _answer(self) -> None:
            length = int(self.headers.get("content-length") or 0)
            got.append({"method": self.command, "path": self.path, "body": self.rfile.read(length),
                        "type": self.headers.get("content-type")})
            if self.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", f"https://localhost:{httpd.server_address[1]}/landed")
            elif self.path == "/fail":
                self.send_response(500)
            else:
                self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_GET = _answer
        do_POST = _answer

    httpd = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    thread = threading.Thread(target=httpd.serve_forever, name="test-receiver", daemon=True)
    thread.start()
    try:
        yield f"https://localhost:{httpd.server_address[1]}", cert, got
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(10)


def test_the_sender_posts_the_fixed_body_over_verified_tls_and_refuses_a_redirect(receiver, monkeypatch):
    base, cert, got = receiver
    built: list[Path | None] = []
    real_context = trust.context

    def context(cafile: Path | None = None) -> ssl.SSLContext:
        built.append(cafile)
        return real_context(cafile)

    monkeypatch.setattr(trust, "context", context)
    send = REAL_SENDER(cafile=cert)
    assert built == [cert]
    send(base + "/ping", deadman.ALIVE)
    assert got == [{"method": "POST", "path": "/ping", "body": b'{"event":"alive"}', "type": "application/json"}]
    with pytest.raises(urllib.error.HTTPError) as redirected:
        send(base + "/redirect", deadman.ALIVE)
    assert redirected.value.code == 302
    assert [g["path"] for g in got] == ["/ping", "/redirect"]
    with pytest.raises(urllib.error.HTTPError):
        send(base + "/fail", deadman.ALIVE)
    # The pinned bundle does not hold the throwaway authority, so the same server fails its certificate check.
    pinned = REAL_SENDER()
    with pytest.raises(urllib.error.URLError) as unverified:
        pinned(base + "/ping", deadman.ALIVE)
    assert isinstance(unverified.value.reason, ssl.SSLCertVerificationError)
    assert len(got) == 3
    with pytest.raises(deadman.DeadManError):
        send(base.replace("https://", "http://") + "/ping", deadman.ALIVE)
    assert len(got) == 3


@pytest.mark.parametrize("error", [trust.TrustError("the bundle differs from its pin"),
                                   OSError(5, "Input/output error")], ids=["trust", "os"])
def test_a_bundle_that_cannot_be_loaded_turns_the_switch_off_with_the_error_class(monkeypatch, error):
    """from_home builds the real sender, and trust.context failing either way turns
    the switch off with the reason, and never raises into knightd's start."""
    def context(cafile: Path | None = None) -> ssl.SSLContext:
        raise error

    alerts(RECEIVER)
    monkeypatch.setattr(deadman, "https_sender", REAL_SENDER)
    monkeypatch.setattr(trust, "context", context)
    watch_ = deadman.from_home()
    assert not watch_.on
    assert watch_.state == f"off: the pinned certificate bundle cannot be loaded ({type(error).__name__})"


@contextlib.contextmanager
def listener() -> Iterator[socket.socket]:
    """A TCP socket on 127.0.0.1 that takes connections into its backlog and never answers one."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", 0))
        sock.listen(8)
        yield sock
    finally:
        sock.close()


def accepted(sock: socket.socket) -> int:
    """How many connections reached `sock`, without waiting."""
    sock.setblocking(False)
    count = 0
    while True:
        try:
            conn, _ = sock.accept()
        except BlockingIOError:
            return count
        conn.close()
        count += 1


def test_the_sender_ignores_a_proxy_the_environment_names(receiver, monkeypatch):
    """https_proxy and HTTPS_PROXY point at a loopback listener and nothing exempts
    the receiver, yet the ping goes straight to the receiver and the listener gets no connection."""
    base, cert, got = receiver
    monkeypatch.setattr(deadman, "TIMEOUT_SECONDS", 2)
    for name in ("no_proxy", "NO_PROXY", "all_proxy", "ALL_PROXY"):
        monkeypatch.delenv(name, raising=False)
    with listener() as proxy:
        address = f"http://127.0.0.1:{proxy.getsockname()[1]}"
        monkeypatch.setenv("https_proxy", address)
        monkeypatch.setenv("HTTPS_PROXY", address)
        assert urllib.request.getproxies().get("https") == address
        send = REAL_SENDER(cafile=cert)
        send(base + "/ping", deadman.ALIVE)
        assert accepted(proxy) == 0
    assert [g["path"] for g in got] == ["/ping"]


def test_a_receiver_that_takes_the_connection_and_stays_silent_fails_the_send_within_the_timeout(receiver,
                                                                                               monkeypatch):
    """Every network step of a send is bounded by TIMEOUT_SECONDS."""
    _, cert, _ = receiver
    monkeypatch.setattr(deadman, "TIMEOUT_SECONDS", 0.3)
    send = REAL_SENDER(cafile=cert)
    raised: list[BaseException] = []

    def run(port: int) -> None:
        try:
            send(f"https://localhost:{port}/ping", deadman.ALIVE)
        except BaseException as exc:  # noqa: BLE001 - the test reads what it raised
            raised.append(exc)

    with listener() as silent:
        sender = threading.Thread(target=run, args=(silent.getsockname()[1],), daemon=True)
        began = time.monotonic()
        sender.start()
        sender.join(3)
        took = time.monotonic() - began
    # Closing the listener resets a connection still in its backlog, so a send that never timed out ends here.
    sender.join(10)
    # A send with no timeout is still there when the join gives up, at 3 seconds.
    assert took < 2.5, f"the send to a silent receiver took {took:.1f} seconds"
    assert len(raised) == 1 and isinstance(raised[0], OSError)


def test_deadman_builds_its_tls_context_only_through_trust_context():
    source = (ROOT / "src" / "knight" / "deadman.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    banned = {"create_default_context", "load_default_certs", "set_default_verify_paths", "_create_unverified_context",
              "SSLContext", "_create_default_https_context"}
    names = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
    names |= {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    assert not names & banned
    contexts = [node for node in ast.walk(tree) if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr == "context" and isinstance(node.func.value, ast.Name) and node.func.value.id == "trust"]
    assert len(contexts) == 1
    # No socket, no listener and nothing that writes the chain or the queue.
    imported = {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
    imported |= {node.module or "" for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
    imported |= {f"knight.{alias.name}" for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)
                 and node.module == "knight" for alias in node.names}
    assert not imported & {"socket", "socketserver", "http.server", "sqlite3", "knight.audit", "subprocess"}


def test_knightd_reads_no_environment_variable_for_the_receiver():
    for name in ("deadman.py", "knightd.py"):
        tree = ast.parse((ROOT / "src" / "knight" / name).read_text(encoding="utf-8"))
        reads = [node.lineno for node in ast.walk(tree)
                 if (isinstance(node, ast.Attribute) and node.attr in ("environ", "environb", "getenv", "getenvb"))
                 or (isinstance(node, ast.Name) and node.id in ("environ", "getenv"))]
        assert reads == [], f"{name} reads its environment at lines {reads}"
    # The address is taken from alerts.toml alone: the code names no other file, and takes no flag.
    tree = ast.parse((ROOT / "src" / "knight" / "deadman.py").read_text(encoding="utf-8"))
    docstring = tree.body[0]
    strings = {node.value for node in ast.walk(tree) if isinstance(node, ast.Constant) and isinstance(node.value, str)
               and node is not getattr(docstring, "value", None)}
    assert deadman.FILE == "alerts.toml" and not [s for s in strings if s.endswith(".toml") and s != deadman.FILE]
    imported = {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
    assert "argparse" not in imported and "os" in imported


def test_the_dead_mans_switch_sender_keeps_the_tls_1_2_context(monkeypatch):
    # The address is the operator's choice, any host, so the sender keeps trust.context (TLS 1.2
    # or later) and never the chosen hosts' TLS 1.3 context.
    built = []
    real = trust.context

    def spy(*args, **kwargs):
        context = real(*args, **kwargs)
        built.append(context)
        return context

    monkeypatch.setattr(trust, "context", spy)
    monkeypatch.setattr(trust, "chosen_context", lambda *a, **k: pytest.fail("the sender took the chosen context"))
    REAL_SENDER()
    assert [c.minimum_version for c in built] == [ssl.TLSVersion.TLSv1_2]


# --- A ping records what its link agreed, and is never refused for it -------


@pytest.fixture
def old_receiver(tmp_path):
    """An HTTPS server on 127.0.0.1 that speaks TLS 1.2 and nothing later, and answers every POST 200."""
    folder = tmp_path / "old"
    folder.mkdir()
    cert, key = _certificate(folder)
    got: list[str] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a: Any) -> None:
            pass

        def do_POST(self) -> None:
            self.rfile.read(int(self.headers.get("content-length") or 0))
            got.append(self.path)
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

    httpd = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    thread = threading.Thread(target=httpd.serve_forever, name="test-old-receiver", daemon=True)
    thread.start()
    try:
        yield f"https://localhost:{httpd.server_address[1]}", cert, got
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(10)


def test_a_ping_says_what_its_link_agreed_and_a_tls_1_2_receiver_is_never_refused(old_receiver, receiver):
    # Failing before R3: the sender returned nothing, so no record could say what the receiver's link agreed. The
    # receiver is the owner's choice, any host: one that speaks TLS 1.2 alone takes the ping as before.
    from knight import tlsfacts

    base, cert, got = old_receiver
    agreed = REAL_SENDER(cafile=cert)(base + "/ping", deadman.ALIVE)
    assert got == ["/ping"]
    assert agreed["version"] == "tls1.2" and agreed["key"] == "ecdsa" and tlsfacts.valid(agreed)
    base, cert, _ = receiver
    assert REAL_SENDER(cafile=cert)(base + "/ping", deadman.ALIVE)["version"] == "tls1.3"


def _own_record(state: str = deadman.ON) -> Path:
    """knightd's record of this process, as knightd writes it at start."""
    folder = paths.private_dir(paths.private_dir(paths.home()) / "run")
    deadman.record_state(folder, state, 1234.5)
    return folder


AGREED = {"version": "tls1.2", "group": "classical", "key": "rsa", "group_name": "x25519"}


def _switch(send) -> deadman.DeadMan:
    return deadman.DeadMan(send, receiver=deadman.Receiver(URL), clock=lambda: 0.0)


def test_the_switch_adds_the_last_pings_agreement_to_knightds_record(monkeypatch):
    # Failing before R3. The state and start time stay knightd's; the record gains `tls` in tlsfacts' words, and
    # read_state takes it. A sender that says nothing (a test's) leaves the record as it was.
    _own_record()
    switch = _switch(lambda url, body: dict(AGREED))
    switch.tick(True, True, 0.0)
    assert switch.wait(10)
    assert deadman.read_state() == {"v": 1, "state": deadman.ON, "pid": os.getpid(), "started": 1234.5, "tls": AGREED}
    _own_record()
    quiet = _switch(lambda url, body: None)
    quiet.tick(True, True, 0.0)
    assert quiet.wait(10)
    assert deadman.read_state() == {"v": 1, "state": deadman.ON, "pid": os.getpid(), "started": 1234.5}


def test_a_failed_ping_and_a_stopped_switch_write_nothing(monkeypatch):
    _own_record()

    def refused(url, body):
        raise urllib.error.URLError("no")

    failed = _switch(refused)
    failed.tick(True, True, 0.0)
    assert failed.wait(10)
    assert "tls" not in deadman.read_state()
    # Stopped, as knightd's close stops it before it writes STOPPING: a ping in flight that ends after the stop
    # leaves knightd's record alone.
    gate = threading.Event()

    def slow(url, body):
        gate.wait(10)
        return dict(AGREED)

    late = _switch(slow)
    late.tick(True, True, 0.0)
    late.stop()
    deadman.record_state(paths.home() / "run", deadman.STOPPING, 1234.5)
    gate.set()
    assert late.wait(10)
    assert deadman.read_state() == {"v": 1, "state": deadman.STOPPING, "pid": os.getpid(), "started": 1234.5}


def test_another_process_record_is_never_rewritten():
    folder = _own_record()
    record = json.loads((folder / deadman.STATE_FILE).read_text())
    paths.replace_volatile(folder / deadman.STATE_FILE, json.dumps({**record, "pid": os.getppid()}).encode())
    switch = _switch(lambda url, body: dict(AGREED))
    switch.tick(True, True, 0.0)
    assert switch.wait(10)
    assert json.loads((folder / deadman.STATE_FILE).read_text())["pid"] == os.getppid()
    assert "tls" not in json.loads((folder / deadman.STATE_FILE).read_text())


@pytest.mark.parametrize("tls", [{"version": "tls1.4", "group": "hybrid", "key": "rsa"},
                                 {"version": "tls1.3", "group": "fine", "key": "rsa"},
                                 {"version": "tls1.3", "group": "hybrid", "key": "rsa", "group_name": "\x1b[2J"},
                                 "tls1.3", None, [], {"version": "tls1.3"}])
def test_a_record_whose_tls_is_outside_the_words_is_not_taken(tls):
    folder = _own_record()
    record = json.loads((folder / deadman.STATE_FILE).read_text())
    paths.replace_volatile(folder / deadman.STATE_FILE, json.dumps({**record, "tls": tls}).encode())
    assert deadman.read_state() is None
    paths.replace_volatile(folder / deadman.STATE_FILE, json.dumps({**record, "tls": AGREED}).encode())
    assert deadman.read_state()["tls"] == AGREED


# --- The record write never holds the loop, warns once, and changes no ping's outcome ----------------


def test_a_record_write_that_fails_warns_once_and_leaves_each_ping_taken(monkeypatch, capsys):
    # The file never gained tls, so every taken ping tried again and warned again. The switch
    # keeps the value it last tried and skips it when unchanged. The ping's outcome is settled before and stays taken.
    _own_record()
    real = paths.replace_volatile

    def refuse(path, data):
        if Path(path).name == deadman.STATE_FILE:
            raise OSError(28, "No space left on device")
        return real(path, data)

    monkeypatch.setattr(paths, "replace_volatile", refuse)
    switch = _switch(lambda url, body: dict(AGREED))
    for at in (0.0, deadman.PING_SECONDS, 2 * deadman.PING_SECONDS):
        switch.tick(True, True, at)
        assert switch.wait(10)
    err = capsys.readouterr().err
    assert err.count("could not be written") == 1, err
    assert "could not ping" not in err and switch._outcome == "" and switch._failed_at is None


def test_the_loop_never_waits_on_a_record_write_and_stop_waits_for_one_in_progress(monkeypatch):
    # The read and write of the record ran under the lock knightd's loop (tick) takes, so a hung
    # home held the loop. tick never waits on it now; stop waits for a write in progress, so knightd's STOPPING write
    # comes after it.
    _own_record()
    entered, release = threading.Event(), threading.Event()
    real = deadman.record_state

    def slow(*args, **kwargs):
        entered.set()
        release.wait(10)
        return real(*args, **kwargs)

    monkeypatch.setattr(deadman, "record_state", slow)
    switch = _switch(lambda url, body: dict(AGREED))
    switch.tick(True, True, 0.0)
    assert entered.wait(10)
    ticked = threading.Thread(target=switch.tick, args=(True, True, 1.0), daemon=True)
    ticked.start()
    ticked.join(2)
    assert not ticked.is_alive(), "the loop waited on the record write"
    stopped = threading.Thread(target=switch.stop, daemon=True)
    stopped.start()
    stopped.join(0.5)
    assert stopped.is_alive(), "stop returned with a record write in progress"
    release.set()
    stopped.join(10)
    assert not stopped.is_alive() and switch.wait(10)
    assert deadman.read_state()["tls"] == AGREED


def test_the_real_sender_records_nothing_on_a_reply_that_is_not_2xx(receiver):
    # A reply the receiver did not take (500) raises in the real sender, so nothing is recorded.
    base, cert, _ = receiver
    _own_record()
    switch = deadman.DeadMan(REAL_SENDER(cafile=cert), receiver=deadman.Receiver(base + "/fail"), clock=lambda: 0.0)
    switch.tick(True, True, 0.0)
    assert switch.wait(10)
    assert switch._outcome == "HTTPError" and "tls" not in deadman.read_state()
