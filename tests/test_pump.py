"""knightd's pump: each admitted submission runs through `dispatch.execute_many`.

One submission runs at a time in the whole daemon, the oldest first; the rows of every other submission wait with
`wait_reason` `behind_submission`. The pump hands the dispatcher the submission's queue call ids and its hooks: `hold`
keeps every worker from taking another call while the engagement is held, `on_take` leases the row and `on_result`
finishes it, which drops its call document. Rank order, the target slots, the decoy lane stop and the injection pause
are the dispatcher's own, so the tests here run each through knightd.

The exit clause "pause stops new starts within 1 s during a 5,000-call submission" runs with the engagement's cap
raised to 10,000 through `knight.toml` `[queue] cap`. Every test stubs `run.execute` as tests/test_dispatch.py's
`tracker` does, so no Docker is reached. Every knightd here runs in this process under a short home and is stopped
in its test, which waits for the calls it was running; every client socket is closed before its test returns.
"""

from __future__ import annotations

import base64
import dataclasses
import fcntl
import json
import logging
import os
import shutil
import sqlite3
import struct
import sys
import threading
import time
import types
import zlib
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

import pytest
import yaml

import knightd_fixtures as kf
import queue_rows
from knight import admission, approval, audit, commitsvc, control, credential, dispatch, eventlog, events, failure, keystore, knightd, observe, osint, passkey, paths, pump, queuestore, run, sched, scope
from knight import broker as kbroker
from knight import records as knight_records
from knight import schedjournal
from knightd_fixtures import short_home  # noqa: F401 - a fixture

pytestmark = pytest.mark.usefixtures("threads_end_with_their_test", "short_home")

ENG = kf.ENGAGEMENT
# How long after a pause's hold is set a batch of the pump may first see it, with room for a loaded machine, where
# each worker's next look waits behind the commit thread (docs/engineering/known-gaps.md, Known gaps). No start depends on it.
SEES_PAUSE_SECONDS = 10.0


class Starts:
    """Stands in for run.execute: notes when each call starts, in this process's monotonic clock, under which call id,
    and answers each as the gate would. `decoys` are refused with the gate's stop_lane, `refused` as out of scope by
    the gate, and a call whose target is in `blocked` waits for `release` first.

    With `asks`, it asks the caller's `held` once its `seconds` of preparation are over, as a lane asks it last before
    the call's commit (run.execute), hands the call back if held, and otherwise notes the tool's start in `tools`."""

    def __init__(self, seconds: float = 0.0, decoys: tuple[str, ...] = (), refused: tuple[str, ...] = (),
                 blocked: tuple[str, ...] = (), asks: bool = False) -> None:
        self.seconds = seconds
        self.asks = asks
        self.tools: list[tuple[float, str | None]] = []
        self.decoys = set(decoys)
        self.refused = set(refused)
        self.blocked = set(blocked)
        self.release = threading.Event()
        self.lock = threading.Lock()
        self.seen: list[tuple[float, str | None, dict[str, Any]]] = []
        self.running = 0
        self.overlaps: list[tuple[str | None, str | None]] = []
        self._now: list[str | None] = []

    def __call__(self, c: dict[str, Any], *args: Any, **kwargs: Any) -> run.Result:
        call_id = kwargs.get("call_id")
        with self.lock:
            self.seen.append((time.monotonic(), call_id, dict(c)))
            self._now.append(call_id)
        try:
            if c["target"] in self.blocked:
                assert self.release.wait(30), "the test never released the call"
            time.sleep(self.seconds)
            held = kwargs.get("held")
            if self.asks and held is not None:
                if held():
                    return run.Result("refused", dict(c), reasons=[run.HELD_BEFORE_COMMIT], failure_class=failure.OPERATOR,
                                      held_back=True)
                with self.lock:
                    self.tools.append((time.monotonic(), call_id))
            if c["target"] in self.decoys:
                return run.Result("refused", dict(c), reasons=[f'target "{c["target"]}" is flagged as a decoy, lane stops'],
                                  stop_lane=True, gate_refused=True)
            if c["target"] in self.refused:
                return run.Result("refused", dict(c), reasons=[f'target "{c["target"]}" is not in scope'], gate_refused=True)
            return run.Result("done", dict(c))
        finally:
            with self.lock:
                self._now.remove(call_id)

    @property
    def count(self) -> int:
        with self.lock:
            return len(self.seen)

    def ids(self) -> list[str | None]:
        with self.lock:
            return [call_id for _, call_id, _ in self.seen]

    def targets(self) -> list[str]:
        with self.lock:
            return [c["target"] for _, _, c in self.seen]

    def in_flight(self) -> list[str | None]:
        with self.lock:
            return list(self._now)


@pytest.fixture
def signed(tmp_path):
    return kf.signed_scope(tmp_path)


def wait_for(done: Callable[[], bool], seconds: float = 30, what: str = "the condition") -> None:
    deadline = time.monotonic() + seconds
    while not done():
        assert time.monotonic() < deadline, f"waited {seconds} seconds for {what}"
        time.sleep(0.01)


def stub(monkeypatch, starts: Starts) -> Starts:
    monkeypatch.setattr(run, "execute", starts)
    return starts


def submitted(signed: tuple[Path, Path], batch: list[dict[str, Any]], **more: Any) -> dict[str, Any]:
    found = kf.ask(kf.submit(signed, batch, kf.operator_token(), **more), timeout=300)
    assert found["refused"] == [] and len(found["admitted"]) == len(batch), found["refused"]
    return found


def call(target: str, rank: int | None = None, lane: str = "scout", run_id: str = "r1") -> dict[str, Any]:
    c: dict[str, Any] = {"engagement": ENG, "run_id": run_id, "lane": lane, "tool": "nmap", "target": target}
    if rank is not None:
        c["rank"] = rank
    return c


def stored(engagement: str = ENG) -> list[queuestore.Row]:
    """The engagement's rows as a reader of queue.db sees them, beside the running knightd."""
    reader = queuestore.SqliteQueue(queuestore.queue_path())
    try:
        return reader.rows(engagement)
    finally:
        reader.close()


def by_id(rows: list[queuestore.Row]) -> dict[str, queuestore.Row]:
    return {r.call_id: r for r in rows}


def settled(daemon) -> Callable[[], bool]:
    """True once no row of ENG is leased or started, so every call a worker took has its outcome."""
    return lambda: all(daemon.commit.counts(ENG)[s] == 0 for s in ("leased", "started"))


def finished(daemon, count: int) -> Callable[[], bool]:
    return lambda: sum(daemon.commit.counts(ENG)[s] for s in queuestore.FINAL) == count


def kinds(engagement: str = ENG) -> list[str]:
    return [e["kind"] for e in audit.entries(engagement)]


def test_pause_stops_new_starts_within_one_second_during_a_5000_call_submission(monkeypatch, signed, record_property):
    """Exit clause 3, read from the pump's own events (`Pump.on_event`) in this process's monotonic clock, from the
    moment knightd has set the engagement's hold, which the pause does before it answers.

    Every call that starts is let go ("go") by the hold, asked again once the call's row is leased and the scheduler
    counts it taken ("taken"), and then by the call's lane last before its commit: the stub stands in for run.execute,
    takes its preparation time, asks the hold as the lane does and notes its tool's start (`Starts.tools`). So the
    lease, the scheduler's tick and the lane's preparation all come before the last word on the call. Each "go"
    carries the time read before its check, so every one must come before the hold: a check begun after it finds the
    engagement held. A call let go before the hold may still start after it, at run.execute's entry or at its tool:
    one a worker at most, and none more than the exit clause's one second after the hold, at either point, with no
    margin added. The stub starts its tool straight after its last ask; the real lanes' window from that ask to the
    tool process start is measured on its own (docs/engineering/known-gaps.md, Known gaps).

    Only the time from the hold to a batch of the pump first seeing it ("held") is bounded with room for a loaded
    machine, `SEES_PAUSE_SECONDS`, since it waits for a worker's next look, behind the commit thread (docs/engineering/known-gaps.md,
    Known gaps). Each measured interval goes in the test's report properties."""
    paths.private_dir(paths.home())
    (paths.home() / "knight.toml").write_text("[queue]\ncap = 10000\n", encoding="utf-8")
    starts = stub(monkeypatch, Starts(seconds=0.002, asks=True))
    held_at: list[float] = []
    hold = control.Holds.hold

    def stamped(self, engagement: str, reason: str) -> None:
        hold(self, engagement, reason)
        # Read once the hold is in place, so every look at it that found the engagement free came before this.
        if engagement == ENG:
            held_at.append(time.monotonic())

    monkeypatch.setattr(control.Holds, "hold", stamped)
    events: list[tuple[str, str, float]] = []
    noted = threading.Lock()

    def note(kind: str, subject: str, at: float) -> None:
        with noted:
            events.append((kind, subject, at))

    workers = 4
    with kf.running() as daemon:
        daemon.pump.on_event = note
        admitted = submitted(signed, kf.calls(5000), workers=workers)["admitted"]
        # Only a start for the pause to land among. Each call's lease, scheduler tick and outcome wait on the commit
        # thread, so on a loaded machine the first 20 can take longer than 30 seconds, as they did on the base too.
        wait_for(lambda: starts.count >= 20, seconds=120, what="the submission to be dispatching")
        found = kf.ask({"verb": "pause", "token": kf.operator_token(), "engagement": ENG}, kf.control_path(), 10)
        answered = time.monotonic()
        assert found["refused"] == [] and found["paused"] is True
        assert held_at, "the pause never held the engagement"
        paused_at = held_at[0]
        assert paused_at <= answered
        wait_for(settled(daemon), what="the calls taken before the pause to finish")
        wait_for(lambda: any(kind == "held" for kind, _, _ in list(events)), seconds=SEES_PAUSE_SECONDS + 5,
                 what="a batch of the pump to see the pause")
        # Watch past the bound, so a start late by more than a second would be seen.
        time.sleep(max(0.0, paused_at + 1.5 - time.monotonic()))
        with noted:
            log = list(events)
        with starts.lock:
            begun = [(at, call_id) for at, call_id, _ in starts.seen]
            tools = list(starts.tools)
        seen = len(tools)
        sees = next(at for kind, subject, at in log if kind == "held" and subject == ENG)
        taken = {subject: i for i, (kind, subject, _) in enumerate(log) if kind == "taken"}
        # Each call's first go after its lease is the dispatcher's re-ask; the stub's lane asks again after the start.
        went: dict[str, float] = {}
        for i, (kind, subject, at) in enumerate(log):
            if kind == "go" and i > taken.get(subject, len(log)):
                went.setdefault(subject, at)
        after = [at - paused_at for at, _ in begun if at > paused_at]
        tools_after = [at - paused_at for at, _ in tools if at > paused_at]
        record_property("sees_pause_seconds", round(sees - paused_at, 6))
        record_property("starts_after_the_hold", len(after))
        record_property("last_start_after_the_hold_seconds", round(max(after, default=0.0), 6))
        record_property("starts_after_the_pump_saw_it", sum(at > sees for at, _ in begun))
        record_property("longest_go_to_start_seconds", round(max((at - went[i] for at, i in begun if i in went),
                                                                 default=0.0), 6))
        record_property("tools_started_after_the_hold", len(tools_after))
        record_property("last_tool_start_after_the_hold_seconds", round(max(tools_after, default=0.0), 6))
        # Every check that let a call go began before the hold was in place: none found the engagement free after it.
        late_go = [at - paused_at for kind, _, at in log if kind == "go" and at >= paused_at]
        assert late_go == [], f"the hold let calls go {late_go} seconds after it was set"
        # The pump's last word on each call that started came after its lease and the scheduler's tick, and every
        # call it let go started.
        assert {call_id for _, call_id in begun} == set(went), "a call started with no go after its lease"
        assert sees - paused_at <= SEES_PAUSE_SECONDS, f"the pump saw the pause {sees - paused_at} seconds after it"
        assert all(late <= 1.0 for late in after), f"calls started {sorted(after)} seconds after the pause"
        assert len(after) <= workers, f"{len(after)} calls started after the pause, with {workers} workers"
        # The same bounds at the lane, where the call's last ask before its commit sits: every tool that started had a
        # go after its lease.
        assert {call_id for _, call_id in tools} <= set(went), "a tool started with no go after its lease"
        assert all(late <= 1.0 for late in tools_after), f"tools started {sorted(tools_after)} seconds after the pause"
        assert len(tools_after) <= workers, f"{len(tools_after)} tools started after the pause, with {workers} workers"
        assert seen < 5000
        counts = daemon.commit.counts(ENG)
        assert counts["done"] == seen and counts["queued"] == 5000 - seen
        assert sum(counts.values()) == 5000
        assert daemon.holds.held(ENG)
    # Every call no worker took stays queued with its call document, under the id admission gave it.
    rows = stored()
    assert {r.call_id for r in rows} == set(admitted)
    queued = [r for r in rows if r.state == "queued"]
    assert len(queued) == 5000 - seen and all(r.payload is not None for r in queued)
    # A call a worker took on a look before the pause, and asked the hold about again after it, went back with its one
    # lease, one a worker at most.
    assert all(r.lease_count <= 1 for r in queued) and sum(r.lease_count for r in queued) <= workers
    assert {call_id for _, call_id in tools} == {r.call_id for r in rows if r.state == "done"}


def test_a_call_whose_lease_waits_while_the_pump_sees_a_pause_goes_back_to_queued_and_never_starts(monkeypatch, signed):
    """A worker asks the hold before it picks its next call. The lease that follows goes through the commit thread,
    and the scheduler then records its tick through it too, so on a loaded machine a pause can land and be seen by
    the pump while one worker still waits on them. Here the second call's lease waits until another worker has found
    the engagement held. That call then goes back to queued with its one lease and never starts, so no call starts
    after the pump has seen the pause."""
    starts = stub(monkeypatch, Starts(blocked=("a.lab.test",)))
    events: list[tuple[str, str, float]] = []
    entered, opened = threading.Event(), threading.Event()
    with kf.running() as daemon:
        daemon.pump.on_event = lambda kind, subject, at: events.append((kind, subject, at))
        real_lease = daemon.commit.lease

        def lease(call_id: str) -> bool:
            if by_id(stored())[call_id].idx == 1:
                entered.set()
                assert opened.wait(30), "the test never let the lease go on"
            return real_lease(call_id)

        monkeypatch.setattr(daemon.commit, "lease", lease)
        batch = [call("a.lab.test", rank=1), call("b.lab.test", rank=2), call("c.lab.test", rank=3)]
        admitted = submitted(signed, batch, workers=2)["admitted"]
        wait_for(lambda: entered.is_set() and starts.in_flight() == [admitted[0]], what="a running and b's lease waiting")
        assert not events or all(kind != "held" for kind, _, _ in events)
        # a was let go only once it was taken, and b is not taken while its lease waits.
        order = [(kind, subject) for kind, subject, _ in events]
        assert order.index(("taken", admitted[0])) < order.index(("go", admitted[0])), order
        assert ("taken", admitted[1]) not in order, order
        assert _operator("pause")["refused"] == []
        # a ends, and its worker finds the engagement held before it asks for another call.
        starts.release.set()
        wait_for(lambda: any(kind == "held" for kind, _, _ in events), what="the pump to see the pause")
        seen = next(at for kind, _, at in events if kind == "held")
        opened.set()
        wait_for(lambda: by_id(stored())[admitted[1]].lease_count == 1 and settled(daemon)(),
                 what="b leased and then settled")
        assert starts.ids() == [admitted[0]], "a call leased while the pause landed started after the pump saw it"
        # b was taken once its lease went through, and its re-ask found the engagement held, so the hold never let it go.
        order = [(kind, subject) for kind, subject, _ in events]
        assert ("taken", admitted[1]) in order and ("go", admitted[1]) not in order, order
        with starts.lock:
            assert [at - seen for at, _, _ in starts.seen if at > seen] == []
        rows = by_id(stored())
        assert rows[admitted[0]].state == "done"
        b, c = rows[admitted[1]], rows[admitted[2]]
        assert (b.state, b.lease_count) == ("queued", 1) and b.payload is not None
        assert (c.state, c.lease_count) == ("queued", 0) and c.payload is not None
        assert daemon.holds.held(ENG)


# --- the hold asked by the lanes up to the call's first chain write -----------------
# Each test below runs a call through its real lane on tests/fakebackend.py, with the gate saying yes, and failed
# before its change: the pump's last look at the hold came before the lane prepared the call, so a pause the pump saw
# while the call prepared still let its tool start.

LAB = "juice-shop.lab.test"
# A global unicast IPv6 address stands in for a lookup's public endpoint, as in tests/test_osint.py.
PUBLIC = "2606:2800:220:1::1"


def _real_lanes(monkeypatch) -> Any:
    """The run and osint lanes as they run, on a fake daemon, with the gate saying yes to every call."""
    import fakebackend

    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={LAB: "172.18.0.2"}))
    monkeypatch.setattr(run.gate, "ask", lambda c, s, **k: run.gate.Decision(True, []))
    monkeypatch.setattr(osint, "_ask_resolver", lambda host, family, left: [PUBLIC])
    monkeypatch.setattr(osint.authorize, "host_networks", lambda: [])
    fake.answers = {"nmap.service_scan": lambda r: b'<nmaprun><host><address addr="172.18.0.2" addrtype="ipv4"/></host></nmaprun>',
                    "crtsh.names": lambda r: (json.dumps({
                        "question": "certificates for %.example.com", "method": "GET", "path": "/", "status": 200,
                        "started": "2026-10-16T00:00:00.000000Z", "request_bytes": 120, "response_bytes": 2,
                        "body_b64": "W10="}) + "\n").encode()}
    return fake


def _until_held(events: list[tuple[str, str, float]], entered: threading.Event) -> None:
    """Called once from the step under test: tells the test, then waits until the pump has seen the pause."""
    entered.set()
    deadline = time.monotonic() + 30
    while not any(kind == "held" for kind, _, _ in list(events)):
        assert time.monotonic() < deadline, "the pump never saw the pause"
        time.sleep(0.01)


def _held_back_unrecorded(daemon, fake, admitted: list[str]) -> None:
    """The first call went back to queued with its one lease, its tool never started and the chain names it nowhere;
    the second, which waited behind it for its slot, was never taken."""

    def answered() -> bool:
        row = by_id(stored())[admitted[0]]
        return row.lease_count >= 1 and row.state not in ("leased", "started")

    wait_for(answered, what="the first call's outcome")
    assert fake.tools == [], "a tool started after the pump saw the pause"
    named = [e["kind"] for e in audit.entries(ENG) if isinstance(e.get("data"), dict) and e["data"].get("call_id") == admitted[0]
             and e["kind"] != commitsvc.SCHED]
    assert named == [], f"the chain names the call held back: {named}"
    rows = by_id(stored())
    first, second = rows[admitted[0]], rows[admitted[1]]
    assert (first.state, first.lease_count) == ("queued", 1) and first.payload is not None
    assert (second.state, second.lease_count) == ("queued", 0) and second.payload is not None


def test_a_pause_the_pump_sees_while_a_let_go_call_prepares_stops_its_tool(monkeypatch, signed):
    """The pump lets the first call go, and the pause lands while its lane checks its image. Another worker, waiting
    for the target's slot, sees the pause. The lane asks the pump's hold again before the call's commit, so the call
    goes back to queued with its one lease, no chain entry names it and its tool never starts."""
    fake = _real_lanes(monkeypatch)
    events: list[tuple[str, str, float]] = []
    entered = threading.Event()
    image = fake.image

    def checked(prof: Any, engagement: str | None = None, **more: Any) -> str:
        if not entered.is_set():
            _until_held(events, entered)
        return image(prof, engagement, **more)

    monkeypatch.setattr(fake, "image", checked)
    batch = [dict(call(LAB, rank=n + 1), inputs={"port_profile": "top100"}) for n in range(2)]
    with kf.running() as daemon:
        daemon.pump.on_event = lambda kind, subject, at: events.append((kind, subject, at))
        admitted = submitted(signed, batch, workers=2, per_target=1)["admitted"]
        assert entered.wait(60), "the first call never reached its image check"
        assert _operator("pause")["refused"] == []
        _held_back_unrecorded(daemon, fake, admitted)
        assert daemon.holds.held(ENG)


def test_a_pause_the_pump_sees_while_a_let_go_lookup_waits_for_its_rate_stops_its_fetch(monkeypatch, signed):
    """The osint twin: the pause lands while the lookup waits for its source's rate. The lane asks the pump's hold
    again once the wait ends, before the lookup's start entry, so the lookup goes back to queued with its one lease,
    no chain entry names it and its fetch never starts."""
    fake = _real_lanes(monkeypatch)
    events: list[tuple[str, str, float]] = []
    entered = threading.Event()
    needed = osint.wait_needed

    def waited(*args: Any) -> float:
        if not entered.is_set():
            _until_held(events, entered)
        return needed(*args)

    monkeypatch.setattr(osint, "wait_needed", waited)
    batch = [{"engagement": ENG, "run_id": "r1", "lane": "osint", "tool": "crtsh", "subject_kind": "domain",
              "subject": "example.com", "rank": n + 1} for n in range(2)]
    with kf.running() as daemon:
        daemon.pump.on_event = lambda kind, subject, at: events.append((kind, subject, at))
        admitted = submitted(signed, batch, workers=2, per_target=1)["admitted"]
        assert entered.wait(60), "the first lookup never reached its rate wait"
        assert _operator("pause")["refused"] == []
        _held_back_unrecorded(daemon, fake, admitted)
        assert daemon.holds.held(ENG)


def test_a_raised_lookups_text_reaches_neither_the_event_log_nor_the_queue_database(monkeypatch, signed):
    """Row X8.15, condition 7 of the follow-up's plan read: one pass through knightd's pump. A lookup that raises out
    of its lane keeps its text sealed for the key holder; the event log and the queue database, which close cannot
    reach, are made and shown to exist, and neither holds it, nor does any other file under the Knight home."""
    _real_lanes(monkeypatch)
    canary = "x8-15-pump-canary the source wrote this to the lane"

    def broken(c: dict[str, Any], *a: Any, **k: Any) -> Any:
        raise RuntimeError(canary)

    monkeypatch.setattr(osint, "execute", broken)
    batch = [{"engagement": ENG, "run_id": "r1", "lane": "osint", "tool": "crtsh", "subject_kind": "domain",
              "subject": "example.com", "rank": 1}]
    with kf.running():
        (admitted,) = submitted(signed, batch)["admitted"]
        wait_for(lambda: any(e["kind"] == osint.QUERY for e in audit.entries(ENG)), what="the raised lookup's query")
        wait_for(lambda: by_id(stored())[admitted].state not in ("queued", "leased", "started"), what="the lookup's row to end")
    (query,) = [e["data"] for e in audit.entries(ENG) if e["kind"] == osint.QUERY]
    assert query["reasons"] == ["the call raised RuntimeError out of its lane"]
    assert query["reason_code"] == osint.LANE_RAISED and type(query["detail_kept"]) is bool
    home = knight_records.home()
    made = [queuestore.queue_path(), home / eventlog.FOLDER / eventlog.DAEMON_FILE]
    for place in made:
        assert place.is_file() and place.stat().st_size > 0, place
    files = [p for p in home.rglob("*") if p.is_file()]
    assert set(made) <= set(files)
    for p in files:
        assert b"x8-15-pump-canary" not in p.read_bytes(), p


def test_a_call_beside_an_injection_pause_that_prepares_as_the_pause_lands_never_starts_its_tool(monkeypatch, signed):
    """The pause need not be the operator's: once another batch of the engagement finds its run paused as likely
    injection, the pump holds the batches beside it (`_paused_beside`) while the batch that paused still runs. A call
    of a batch beside it, let go before the pause and preparing as it lands, goes back to queued with its one lease,
    no chain entry names it and its tool never starts, before the engagement itself is held."""
    fake = _real_lanes(monkeypatch)
    pausing = Gated(gated=("slow.lab.test",), refused=("offscope.lab.test", "excluded.lab.test", "0x0a000001"))
    lane = run.execute
    monkeypatch.setattr(run, "execute", lambda c, *a, **k: lane(c, *a, **k) if c["target"] == LAB else pausing(c, *a, **k))
    events: list[tuple[str, str, float]] = []
    entered = threading.Event()
    image = fake.image

    def checked(prof: Any, engagement: str | None = None, **more: Any) -> str:
        if not entered.is_set():
            _until_held(events, entered)
        return image(prof, engagement, **more)

    monkeypatch.setattr(fake, "image", checked)
    beside = [dict(call(LAB, rank=n + 1, run_id="r2"), inputs={"port_profile": "top100"}) for n in range(2)]
    paused = [call(target, rank=n + 1) for n, target in enumerate(
        ["slow.lab.test", "offscope.lab.test", "excluded.lab.test", "0x0a000001"])]
    with kf.running() as daemon:
        daemon.pump.on_event = lambda kind, subject, at: events.append((kind, subject, at))
        admitted = submitted(signed, beside, workers=2, per_target=1)["admitted"]
        assert entered.wait(60), "the first call never reached its image check"
        first = submitted(signed, paused, workers=2, per_target=1)["admitted"]
        _held_back_unrecorded(daemon, fake, admitted)
        # The batch that paused still runs, so only the batch beside it held the call back.
        assert "slow.lab.test" in pausing.running_targets()
        assert not daemon.holds.held(ENG)
        pausing.open("slow.lab.test")
        wait_for(lambda: by_id(stored())[first[0]].state == "done", what="the batch that paused to end")
        wait_for(lambda: daemon.holds.reason(ENG) == pump.INJECTION_SUSPECTED, what="the hold")


def test_the_hold_asked_under_the_chain_lock_never_waits_for_the_schedulers_lock(monkeypatch, signed):
    """Section 4 (failed before its change, as run.ask_under_lock did not exist; with the pump's hold asked
    as every other ask, a halt that ask found first told the scheduler under its lock, so the ask waited the holder's
    whole 10 seconds). A lane asks the pump's hold once more under the engagement's chain lock, where a wait for the
    scheduler's lock could deadlock against a tick that waits on the commit thread. Another thread holds the
    scheduler's lock while the ask under the chain lock is the first to see a halt: it says stop at once and places no
    hold, and the call handed back runs in the submission's next batch."""
    real_halted = audit.halted
    asking: list[threading.Thread] = []
    said: list[tuple[bool, bool, str | None]] = []

    def halted(engagement: str) -> bool:
        return threading.current_thread() in asking or real_halted(engagement)

    monkeypatch.setattr(audit, "halted", halted)

    def execute(c: dict[str, Any], *args: Any, **kwargs: Any) -> run.Result:
        if said:
            return run.Result("done", dict(c))
        locked, done, waited = threading.Event(), threading.Event(), []

        def lock_scheduler() -> None:
            with daemon.pump.sched._cond:
                locked.set()
                waited.append(not done.wait(10))

        holder = threading.Thread(target=lock_scheduler)
        holder.start()
        try:
            assert locked.wait(30), "the scheduler's lock was never taken"
            asking.append(threading.current_thread())
            try:
                stop = run.ask_under_lock(kwargs["held"])
            finally:
                asking.clear()
                done.set()
        finally:
            done.set()
            holder.join()
        said.append((stop, waited[0], daemon.holds.reason(ENG)))
        return run.Result("refused", dict(c), reasons=[run.HELD_BEFORE_COMMIT], failure_class=failure.OPERATOR,
                          held_back=True)

    monkeypatch.setattr(run, "execute", execute)
    with kf.running() as daemon:
        (call_id,) = submitted(signed, [call("a.lab.test")], workers=1)["admitted"]
        wait_for(lambda: bool(said), what="the ask under the chain lock")
        # Said stop, before the holder of the scheduler's lock gave up, with no hold placed.
        assert said == [(True, False, None)], said
        wait_for(lambda: by_id(stored())[call_id].state == "done", what="the call handed back to run again")
    assert by_id(stored())[call_id].lease_count == 2


def test_a_call_that_ended_unknown_settles_failed_and_completes_no_submission(monkeypatch, signed):
    # OOM-FC Q2(b), the pump: a call whose memory verdict was unknown ends with an infra_transient Result; the pump
    # settles its row failed (on_result reads the result's status), never done, so no submission is completed by it. It
    # is not a refusal, so no run credential counts it, and nothing gives it a retry budget of its own (Q2 a).
    def execute(c: dict[str, Any], *args: Any, **kwargs: Any) -> run.Result:
        return run.Result("failed", dict(c), reasons=[run.MEM_NO_DOCKER], failure_class=failure.INFRA_TRANSIENT)

    monkeypatch.setattr(run, "execute", execute)
    with kf.running() as daemon:  # noqa: F841
        (call_id,) = submitted(signed, [call("a.lab.test")], workers=1)["admitted"]
        wait_for(lambda: by_id(stored())[call_id].state == "failed", what="the call settled failed")
    rows = by_id(stored())
    assert rows[call_id].state == "failed"
    # No row of the submission is done: the unknown call completed nothing.
    assert all(row.state != "done" for row in rows.values())


def test_the_window_from_a_calls_last_ask_to_its_tool_start_is_measured(monkeypatch, signed, record_property):
    """The window docs/engineering/known-gaps.md names in Known gaps: once a call's lane has asked the hold for the last time, under
    the engagement's chain lock once the commit's check has passed (run.execute) or as its start is appended
    (osint.execute), a pause that lands lets its tool start. Calls run through their real lanes on the fake daemon,
    so the window covers Knight's own work from that ask to the tool's start (the rest of the commit's append and its
    spend, the stop asked once more) and not the time Docker takes to start a container: the tool's for a call, and
    for a lookup its fetcher's guard and then its fetcher, with the stop asked again between them. Another
    thread takes the engagement's chain lock again and again while the calls run, so commits wait for it, and
    that wait now comes before the last ask. Each call's window runs from its last "go", stamped before its check, to
    its tool's start, and the longest of each lane goes in the test's report properties, with the load average it ran
    under and the longest wait any writer of the chain had for its lock: a commit, a start or any other append of the
    engagement's chain, and no other lock audit.wait_lock takes, such as a source's rate lock."""
    fake = _real_lanes(monkeypatch)
    events: list[tuple[str, str, float]] = []
    noted = threading.Lock()
    tools: dict[str, float] = {}
    contending = threading.Event()
    holds: list[float] = []
    waits: list[float] = []
    wait_lock = audit.wait_lock

    def timed(fd: int, operation: int, seconds: float, what: str) -> None:
        began = time.monotonic()
        wait_lock(fd, operation, seconds, what)
        # The engagement's chain alone (audit.append names it so), never a source's rate lock or the tools chain.
        if operation == fcntl.LOCK_EX and what == f"the audit chain of {ENG!r}":
            with noted:
                waits.append(time.monotonic() - began)

    def contend() -> None:
        # Another writer of the chain: it holds the lock 20 milliseconds of every 50 while the calls run.
        while not contending.is_set():
            fd = os.open(audit.chain_path(ENG), os.O_RDWR | os.O_APPEND)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                holds.append(time.monotonic())
                contending.wait(0.02)
            finally:
                os.close(fd)
            contending.wait(0.03)

    monkeypatch.setattr(audit, "wait_lock", timed)
    contender = threading.Thread(target=contend)

    def note(kind: str, subject: str, at: float) -> None:
        with noted:
            events.append((kind, subject, at))

    def started(r: Any) -> None:
        if not r.resolving:
            # The tool's container is named knight-<call id>-<attempt> (run.py, osint.py).
            tools[r.name.split("-")[1]] = time.monotonic()

    fake.on_tool = started
    scans = [dict(call(LAB, rank=n + 1), inputs={"port_profile": "top100"}) for n in range(20)]
    lookups = [{"engagement": ENG, "run_id": "r2", "lane": "osint", "tool": "crtsh", "subject_kind": "domain",
                "subject": "example.com", "rank": 1}]
    with kf.running() as daemon:
        daemon.pump.on_event = note
        ran = submitted(signed, scans, workers=2, per_target=1)["admitted"]
        # The chain exists once the first submission's admit entry is written.
        contender.start()
        try:
            looked = submitted(signed, lookups, workers=1)["admitted"]
            wait_for(lambda: all(by_id(stored())[i].state not in ("queued", "leased", "started") for i in ran + looked),
                     seconds=120, what="every call to finish")
        finally:
            contending.set()
            contender.join()
        assert holds, "the contender never held the chain lock"
        assert waits, "no writer of the chain was timed taking its lock"
        rows = by_id(stored())
        assert all(rows[i].state == "done" for i in ran + looked), [(n, rows[i].state) for n, i in enumerate(ran + looked)
                                                                     if rows[i].state != "done"]
    with noted:
        log = list(events)
    windows: dict[str, float] = {}
    for call_id in ran + looked:
        went = [at for kind, subject, at in log if kind == "go" and subject == call_id]
        # The dispatcher's second ask, then the lane's own up to its last, all before the tool's start.
        assert len(went) >= 2, (call_id, went)
        assert max(went) < tools[call_id], "a tool started before its lane's last ask"
        windows[call_id] = tools[call_id] - max(went)
    record_property("load_average_1min", round(os.getloadavg()[0], 2))
    record_property("longest_run_last_ask_to_tool_seconds", round(max(windows[i] for i in ran), 6))
    record_property("longest_osint_last_ask_to_fetch_seconds", round(max(windows[i] for i in looked), 6))
    with noted:
        record_property("longest_chain_lock_wait_seconds", round(max(waits, default=0.0), 6))


def test_knightd_runs_a_submission_in_rank_order_under_its_queue_ids(monkeypatch, signed):
    starts = stub(monkeypatch, Starts())
    batch = [call("a.lab.test"), call("b.lab.test", rank=3), call("c.lab.test", rank=1), call("d.lab.test"),
             call("e.lab.test", rank=2)]
    with kf.running() as daemon:
        admitted = submitted(signed, batch, workers=1)["admitted"]
        wait_for(finished(daemon, len(batch)), what="the submission to finish")
        epoch = daemon.epoch
    # Ranked first by rank, then the unranked in the order given, as `knight run --calls` starts them.
    assert starts.targets() == ["c.lab.test", "e.lab.test", "b.lab.test", "a.lab.test", "d.lab.test"]
    order = [2, 4, 1, 0, 3]
    assert starts.ids() == [admitted[n] for n in order]
    rows = by_id(stored())
    for n, call_id in enumerate(admitted):
        row = rows[call_id]
        assert (row.idx, row.state, row.lease_count, row.epoch) == (n, "done", 1, epoch)
        assert row.wait_reason is None


def test_the_pump_orders_every_batch_by_its_scheduler_so_a_loops_ranks_never_order_its_calls(monkeypatch, signed):
    """2e follow-up 3: the pump always hands execute_many its `pick`, so the dispatcher's own order by the ranks in
    the call documents never orders a knightd batch. A loop's ranks are ignored at admission and its calls start in
    the order sent, where execute_many with no pick would start them by those ranks."""
    starts = stub(monkeypatch, Starts())
    picks: list[bool] = []
    real = dispatch.execute_many

    def execute_many(*args: Any, **kwargs: Any) -> Any:
        picks.append(callable(kwargs.get("pick")))
        return real(*args, **kwargs)

    monkeypatch.setattr(dispatch, "execute_many", execute_many)
    batch = [call(f"h{n}.lab.test", rank=5 - n) for n in range(5)]
    with kf.running() as daemon:
        loop = daemon.tokens.issue("loop")
        found = kf.ask(kf.submit(signed, batch, loop, workers=1), timeout=300)
        assert found["refused"] == [] and len(found["admitted"]) == 5
        submitted(signed, [call("op.lab.test", rank=1)], workers=1)
        wait_for(finished(daemon, 6), what="both submissions to finish")
    assert picks == [True, True]
    loops = [(target, i) for target, i in zip(starts.targets(), starts.ids(), strict=True) if target != "op.lab.test"]
    assert loops == [(f"h{n}.lab.test", found["admitted"][n]) for n in range(5)]


def test_a_decoy_through_knightd_stops_its_lane_and_writes_one_record(monkeypatch, signed):
    starts = stub(monkeypatch, Starts(decoys=("lure.lab.test",)))
    killed: list[tuple[str, str | None]] = []
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: killed.append((engagement, lane)) or ["c1"])
    batch = [call("lure.lab.test", rank=1), call("a.lab.test", rank=2), call("b.lab.test", rank=3, lane="web"),
             call("c.lab.test", rank=4)]
    with kf.running() as daemon:
        admitted = submitted(signed, batch, workers=1)["admitted"]
        wait_for(finished(daemon, len(batch)), what="the submission to finish")
    assert starts.targets() == ["lure.lab.test", "b.lab.test"]
    assert killed == [(ENG, "scout")]
    stops = [e["data"] for e in audit.entries(ENG) if e["kind"] == "lane_stopped"]
    assert len(stops) == 1 and stops[0]["lane"] == "scout" and stops[0]["containers_killed"] == ["c1"]
    rows = by_id(stored())
    assert [rows[i].state for i in admitted] == ["refused", "refused", "done", "refused"]
    # The two scout calls after the decoy were taken and refused without running: leased once, never started.
    assert [rows[i].lease_count for i in admitted] == [1, 1, 1, 1]


def test_three_target_caused_refusals_pause_the_run_through_knightd(monkeypatch, signed):
    starts = stub(monkeypatch, Starts(refused=("offscope.lab.test", "excluded.lab.test", "0x0a000001")))
    batch = [call(target, rank=n + 1, lane=lane) for n, (target, lane) in enumerate(
        [("offscope.lab.test", "scout"), ("excluded.lab.test", "web"), ("lure.lab.test", "scout"), ("0x0a000001", "scout"),
         ("lure.lab.test", "web"), ("lure.lab.test", "scout")])]
    with kf.running() as daemon:
        admitted = submitted(signed, batch, workers=1)["admitted"]
        wait_for(finished(daemon, len(batch)), what="the submission to finish")
    # The third gate refusal pauses the run: nothing after it starts, in any lane.
    assert starts.targets() == ["offscope.lab.test", "excluded.lab.test", "lure.lab.test", "0x0a000001"]
    entries = audit.entries(ENG)
    suspected = [e["data"] for e in entries if e["kind"] == "injection_suspected"]
    assert len(suspected) == 1 and suspected[0]["threshold"] == dispatch.PAUSE_AFTER_REFUSALS
    assert [r["target"] for r in suspected[0]["refusals"]] == ["offscope.lab.test", "excluded.lab.test", "0x0a000001"]
    revoked = [e["data"] for e in entries if e["kind"] == "credential_revoke"]
    assert len(revoked) == 1 and revoked[0]["reason"].startswith(dispatch.PAUSED)
    rows = by_id(stored())
    assert [rows[i].state for i in admitted] == ["refused", "refused", "done", "refused", "refused", "refused"]


class Gated(Starts):
    """Starts, with one gate per target: a call to a target in `gated` waits until the test opens that target's gate.
    `peak` is the most calls it saw running at once, across every submission and engagement."""

    def __init__(self, gated: tuple[str, ...] = (), **more: Any) -> None:
        super().__init__(**more)
        self.gates = {target: threading.Event() for target in gated}
        self.peak = 0

    def open(self, *targets: str) -> None:
        for target in targets or tuple(self.gates):
            self.gates[target].set()

    def __call__(self, c: dict[str, Any], *args: Any, **kwargs: Any) -> run.Result:
        call_id = kwargs.get("call_id")
        with self.lock:
            self.seen.append((time.monotonic(), call_id, dict(c)))
            self._now.append(call_id)
            self.peak = max(self.peak, len(self._now))
        try:
            gate = self.gates.get(c["target"])
            if gate is not None:
                assert gate.wait(30), f"the test never opened {c['target']}"
            time.sleep(self.seconds)
            if c["target"] in self.decoys:
                return run.Result("refused", dict(c), reasons=[f'target "{c["target"]}" is flagged as a decoy, lane stops'],
                                  stop_lane=True, gate_refused=True)
            if c["target"] in self.refused:
                return run.Result("refused", dict(c), reasons=[f'target "{c["target"]}" is not in scope'], gate_refused=True)
            return run.Result("done", dict(c))
        finally:
            with self.lock:
                self._now.remove(call_id)

    def running_targets(self) -> set[str]:
        with self.lock:
            now = set(self._now)
            return {c["target"] for _, call_id, c in self.seen if call_id in now}


def test_submissions_run_side_by_side_within_the_slots(monkeypatch, signed):
    """Submissions once ran one at a time: a submission admitted
    while another holds a call open runs beside it, and the two never run more calls at once than the slots."""
    kf.scheduler_slots(3)
    starts = stub(monkeypatch, Gated(gated=("a0.lab.test",), seconds=0.01))
    first = [call(f"a{n}.lab.test", rank=n + 1) for n in range(4)]
    second = [call(f"b{n}.lab.test", rank=n + 1) for n in range(4)]
    with kf.running() as daemon:
        older = submitted(signed, first, workers=2, per_target=1)["admitted"]
        wait_for(lambda: "a0.lab.test" in starts.targets(), what="the first submission to start")
        newer = submitted(signed, second, workers=2, per_target=1)["admitted"]
        # The second runs whole while the first still holds a0 open.
        wait_for(lambda: all(r.state == "done" for r in stored() if r.call_id in newer), seconds=10,
                 what="the second submission to run beside the first")
        assert starts.in_flight() == [older[0]]
        rows = by_id(stored())
        assert all(rows[i].wait_reason is None for i in older + newer)
        starts.open()
        wait_for(finished(daemon, 8), what="both submissions to finish")
    assert set(starts.ids()) == set(older) | set(newer)
    assert starts.peak <= 3
    rows = by_id(stored())
    assert all(rows[i].state == "done" and rows[i].lease_count == 1 for i in older + newer)


def test_a_finished_row_keeps_no_call_document(monkeypatch, signed):
    stub(monkeypatch, Starts(refused=("offscope.lab.test",)))
    batch = [call("a.lab.test", rank=1), call("offscope.lab.test", rank=2), call("b.lab.test", rank=3)]
    with kf.running() as daemon:
        # Held before it is sent, so the rows are seen with their documents first.
        assert kf.ask({"verb": "pause", "token": kf.operator_token(), "engagement": ENG}, kf.control_path())["refused"] == []
        admitted = submitted(signed, batch, workers=1)["admitted"]
        time.sleep(0.3)
        rows = by_id(stored())
        assert [rows[i].state for i in admitted] == ["queued"] * 3
        assert all(rows[i].payload is not None for i in admitted)
        answer = kf.ask({"verb": "continue", "token": kf.operator_token(), "engagement": ENG, "presence": "terminal"},
                        kf.control_path())
        assert answer["refused"] == []
        wait_for(finished(daemon, 3), what="the submission to finish")
    rows = by_id(stored())
    assert [rows[i].state for i in admitted] == ["done", "refused", "done"]
    assert all(rows[i].payload is None for i in admitted)
    assert "lane_stopped" not in kinds()


# --- A call waiting for its target's slot never starts while its engagement is held -----------------
# Each failed before its change: the waiting call started once its slot freed, or ran into the halt and was refused.
# Under the scheduler a call whose target's slot is busy is never handed to a worker, so it is never leased
# while it waits; the dispatcher's own hand-back of a leased waiting call stays pinned in tests/test_dispatch.py.


def waiting_unleased(daemon, starts: Starts, waiting: str) -> Callable[[], bool]:
    """True once the first call has started and `waiting`, on the same busy target, is still queued and never leased."""
    def check() -> bool:
        row = by_id(stored())[waiting]
        return starts.count == 1 and daemon.commit.counts(ENG)["queued"] == 1 and (row.state, row.lease_count) == (
            "queued", 0)
    return check


def test_a_pause_never_starts_a_call_waiting_for_its_targets_slot_and_it_stays_queued(monkeypatch, signed):
    starts = stub(monkeypatch, Starts(blocked=("x.lab.test",)))
    # Two calls to one target, one slot per target, two workers: the second waits for the slot, never leased.
    batch = [call("x.lab.test", rank=1), call("x.lab.test", rank=2)]
    with kf.running() as daemon:
        admitted = submitted(signed, batch, workers=2, per_target=1)["admitted"]
        wait_for(waiting_unleased(daemon, starts, admitted[1]), what="the first call running, the second queued")
        time.sleep(0.2)
        assert by_id(stored())[admitted[1]].lease_count == 0
        found = kf.ask({"verb": "pause", "token": kf.operator_token(), "engagement": ENG}, kf.control_path(), 10)
        assert found["refused"] == []
        starts.release.set()
        wait_for(finished(daemon, 1), what="the first call to finish")
        wait_for(settled(daemon), what="no call leased or started")
        time.sleep(0.5)
        assert starts.ids() == [admitted[0]]
        rows = by_id(stored())
        assert rows[admitted[0]].state == "done"
        second = rows[admitted[1]]
        # Still queued with its call document, never leased, never finished as refused.
        assert (second.state, second.lease_count, second.epoch) == ("queued", 0, None)
        assert second.payload is not None
        assert daemon.holds.held(ENG)
        # Continue runs it.
        answer = kf.ask({"verb": "continue", "token": kf.operator_token(), "engagement": ENG, "presence": "terminal"},
                        kf.control_path())
        assert answer["refused"] == []
        wait_for(finished(daemon, 2), what="the second call to run after continue")
    assert starts.ids() == admitted
    assert by_id(stored())[admitted[1]].lease_count == 1


def test_a_leased_call_waiting_for_its_targets_slot_goes_back_to_queued_when_a_pause_lands(monkeypatch, signed):
    # The pump's backstop behind the scheduler: were the scheduler to hand out a call whose target's slot is busy, the
    # dispatcher's slot wait asks hold() again, and a pause sends the leased call back to queued, never started.
    real = sched.decide.decide

    def wider(snapshot: Any, now: float) -> Any:
        # The scheduler allows two calls a target, the dispatcher still one.
        return real(dataclasses.replace(
            snapshot, items=tuple(dataclasses.replace(i, per_target=2) for i in snapshot.items),
            running=tuple(dataclasses.replace(r, per_target=2) for r in snapshot.running)), now)

    monkeypatch.setattr(sched.decide, "decide", wider)
    starts = stub(monkeypatch, Starts(blocked=("x.lab.test",)))
    batch = [call("x.lab.test", rank=1), call("x.lab.test", rank=2)]
    with kf.running() as daemon:
        admitted = submitted(signed, batch, workers=2, per_target=1)["admitted"]
        wait_for(lambda: starts.count == 1, what="a call to start")
        # The two workers race for the dispatcher's slot: whichever call won it runs, and the other waits for it.
        first = starts.ids()[0]
        (other,) = set(admitted) - {first}
        wait_for(lambda: by_id(stored())[other].state == "leased", what="the other call leased and waiting for the slot")
        assert _operator("pause")["refused"] == []
        starts.release.set()
        wait_for(lambda: by_id(stored())[first].state == "done", what="the running call to finish")
        wait_for(settled(daemon), what="no call leased or started")
        second = by_id(stored())[other]
        assert (second.state, second.lease_count) == ("queued", 1)
        assert second.payload is not None
        assert starts.ids() == [first]
        assert daemon.holds.held(ENG)
        assert _operator("continue", presence="terminal")["refused"] == []
        wait_for(finished(daemon, 2), what="the other call to run after continue")
    assert starts.ids() == [first, other]


def test_a_stopping_knightd_never_starts_a_call_waiting_for_its_slot_and_it_stays_queued(monkeypatch, signed):
    starts = stub(monkeypatch, Starts(blocked=("x.lab.test",)))
    batch = [call("x.lab.test", rank=1), call("x.lab.test", rank=2)]
    with kf.running() as daemon:
        admitted = submitted(signed, batch, workers=2, per_target=1)["admitted"]
        wait_for(waiting_unleased(daemon, starts, admitted[1]), what="the first call running, the second queued")
        time.sleep(0.2)
        # What a SIGTERM leads to: the pump takes no more calls and lets each running one finish.
        stopping = threading.Thread(target=daemon.pump.stop)
        stopping.start()
        time.sleep(0.2)
        starts.release.set()
        stopping.join(10)
        assert not stopping.is_alive()
        rows = by_id(stored())
        assert [rows[i].state for i in admitted] == ["done", "queued"]
        assert rows[admitted[1]].lease_count == 0
        assert rows[admitted[1]].payload is not None
    assert starts.ids() == [admitted[0]]


def test_a_halt_after_admission_keeps_the_calls_not_started_queued(monkeypatch, signed):
    starts = stub(monkeypatch, Starts(blocked=("h0.lab.test",)))
    with kf.running() as daemon:
        admitted = submitted(signed, kf.calls(6), workers=1)["admitted"]
        wait_for(lambda: starts.count == 1, what="the first call")
        path = audit.halt_path(ENG)
        paths.private_dir(path.parent)
        path.write_text(json.dumps({"engagement": ENG, "halted": True}))
        starts.release.set()
        wait_for(lambda: daemon.commit.counts(ENG)["done"] == 1, what="the first call to finish")
        time.sleep(0.5)
        counts = daemon.commit.counts(ENG)
        assert {k: v for k, v in counts.items() if v} == {"done": 1, "queued": 5}
        assert daemon.holds.reason(ENG) == pump.HALTED
        # Its submission is not taken up again while the halt stands.
        assert daemon.pump.next() is None
    assert starts.ids() == [admitted[0]]
    rows = by_id(stored())
    assert all(rows[i].state == "queued" and rows[i].payload is not None for i in admitted[1:])
    assert not [e for e in audit.entries(ENG) if e["kind"] == "call" and e["data"].get("status") == "refused"]


def test_a_closed_engagement_is_held_halted_and_its_submission_not_taken(monkeypatch, signed):
    starts = stub(monkeypatch, Starts())
    with kf.running() as daemon:
        assert kf.ask({"verb": "pause", "token": kf.operator_token(), "engagement": ENG}, kf.control_path())["refused"] == []
        submitted(signed, kf.calls(2), workers=1)
        marker = audit.closed_path(ENG)
        paths.private_dir(marker.parent)
        marker.write_text("closed\n")
        # The pause goes, and the close still holds every call.
        daemon.holds.release(ENG)
        control.clear_pause(ENG)
        time.sleep(0.6)
        assert starts.count == 0
        assert daemon.holds.reason(ENG) == pump.HALTED
        assert daemon.commit.counts(ENG)["queued"] == 2


def _submission(signed: tuple[Path, Path]) -> queuestore.Submission:
    return queuestore.Submission(sub_id="s" * 32, engagement=ENG, run_ids=("r1",), scope_path=str(signed[0]),
                                 pub_path=str(signed[1]), batch_path=None, workers=1, per_target=1,
                                 client_kind="operator", payload_sha256="0" * 64, admitted_at="")


def test_the_pump_verifies_read_only_and_holds_a_scope_that_needs_a_write_scope_unrecorded(tmp_path, capsys):
    signed = kf.unpinned_passkey_scope(tmp_path)
    chain = audit.read_text(ENG)
    holds = control.Holds()
    runner = pump.Pump(None, holds)  # type: ignore[arg-type]  # _setup never asks the commit service
    assert runner._setup(_submission(signed)) is None
    assert holds.reason(ENG) == "scope_unrecorded" and "knight scope verify" in capsys.readouterr().err
    assert passkey.pinned(ENG) is None and audit.read_text(ENG) == chain



def test_a_renewal_recheck_that_would_write_passkey_state_writes_nothing(monkeypatch, tmp_path):
    signed = kf.unpinned_passkey_scope(tmp_path)
    # The foreground verify pins the scope's approvers, so knightd admits it and the pump sets it up.
    scope.verify(*signed)
    assert passkey.pinned(ENG) is not None
    # That run makes the evidence key too, so admission can seal the call.
    kf.evidence_key(*signed)
    seen: list[str] = []

    def renewal(calls, verified, pub, *, recheck, **more):
        # The pin is dropped while the batch runs, so the scope would need it written again: the renewal's recheck.
        passkey.write_pin(ENG, [])
        try:
            recheck()
        except Exception as exc:  # noqa: BLE001 - the drill records what the recheck raised
            seen.append(type(exc).__name__)
        else:
            seen.append("verified")
        raise RuntimeError("the drill's dispatcher stops after one renewal")

    monkeypatch.setattr(dispatch, "execute_many", renewal)
    with kf.running() as daemon:
        submitted(signed, kf.calls(1))
        wait_for(lambda: daemon.holds.reason(ENG) == pump.DISPATCH_FAILED, what="the drill's dispatcher to stop")
    assert seen == [scope.Unrecorded.__name__]
    assert passkey.pinned(ENG) is None


def test_the_pump_checks_a_halt_before_it_verifies_the_scope(tmp_path, monkeypatch):
    signed = kf.signed_scope(tmp_path)
    asked: list[Any] = []
    monkeypatch.setattr(scope, "verify", lambda *a, **k: asked.append(k))
    halt = audit.halt_path(ENG)
    paths.private_dir(halt.parent)
    halt.write_text("{}", encoding="utf-8")
    holds = control.Holds()
    runner = pump.Pump(None, holds)  # type: ignore[arg-type]
    assert runner._setup(_submission(signed)) is None
    assert holds.reason(ENG) == "halted" and asked == []


def test_the_pump_holds_a_scope_or_batch_that_is_not_a_regular_file_of_this_user_file_refused(tmp_path, capsys):
    (tmp_path / "good").mkdir()
    good = kf.signed_scope(tmp_path / "good")
    link = tmp_path / "lab.yaml"
    link.symlink_to(good[0])
    shutil.copy(scope.signature_path(good[0]), scope.signature_path(link))
    holds = control.Holds()
    runner = pump.Pump(None, holds)  # type: ignore[arg-type]
    assert runner._setup(_submission((link, good[1]))) is None
    assert holds.reason(ENG) == "file_refused" and str(link) in capsys.readouterr().err
    holds.release(ENG)
    # A batch approval past its cap is refused before it is read.
    big = tmp_path / "plan.json"
    big.write_bytes(b" " * (16 * 1024 * 1024 + 1))
    assert runner._setup(dataclasses.replace(_submission(good), batch_path=str(big))) is None
    assert holds.reason(ENG) == "file_refused"
    assert (admission.SCOPE_FILE_MAX, admission.BATCH_FILE_MAX) == (256 * 1024, 16 * 1024 * 1024)


# --- The pump's failure paths -----------------------------------------------------------------


def _operator(verb: str, engagement: str = ENG, **more: Any) -> dict[str, Any]:
    return kf.ask({"verb": verb, "token": kf.operator_token(), "engagement": engagement, **more}, kf.control_path())


def test_a_scope_rewritten_after_admission_holds_scope_invalid_with_its_rows_queued(monkeypatch, signed):
    starts = stub(monkeypatch, Starts())
    with kf.running() as daemon:
        assert _operator("pause")["refused"] == []
        submitted(signed, kf.calls(3), workers=1)
        # The scope gains a host once admission has verified it, so its signature no longer matches.
        text = signed[0].read_text(encoding="utf-8")
        assert text.count("    - juice-shop.lab.test\n") == 1
        signed[0].write_text(text.replace("    - juice-shop.lab.test\n",
                                          "    - juice-shop.lab.test\n    - added.lab.test\n"), encoding="utf-8")
        assert _operator("continue", presence="terminal")["refused"] == []
        wait_for(lambda: daemon.holds.reason(ENG) == pump.SCOPE_INVALID, what="the pump to hold the engagement")
        time.sleep(0.3)
        assert daemon.holds.reason(ENG) == pump.SCOPE_INVALID
        assert {k: v for k, v in daemon.commit.counts(ENG).items() if v} == {"queued": 3}
    assert starts.count == 0
    assert audit.CALL_STARTED not in kinds()


def test_a_finish_that_raises_once_settles_its_row_and_holds_dispatch_failed(monkeypatch, signed):
    starts = stub(monkeypatch, Starts())
    with kf.running() as daemon:
        real = daemon.commit.finish
        raised: list[str] = []

        def finish(call_id: str, result: Any, outcome_seq: int | None = None) -> bool:
            if not raised:
                raised.append(call_id)
                raise commitsvc.CommitError("the drill's finish fails once")
            return real(call_id, result, outcome_seq)

        monkeypatch.setattr(daemon.commit, "finish", finish)
        admitted = submitted(signed, kf.calls(3), workers=1)["admitted"]
        wait_for(lambda: daemon.holds.reason(ENG) == pump.DISPATCH_FAILED, what="the pump to hold the engagement")
        time.sleep(0.3)
        rows = by_id(stored())
        # The row whose finish raised is finished all the same, as the dispatcher answered it; the rest stay queued.
        assert raised == [admitted[0]]
        assert (rows[admitted[0]].state, rows[admitted[0]].payload) == ("done", None)
        assert [rows[i].state for i in admitted[1:]] == ["queued", "queued"]
        assert all(rows[i].payload is not None for i in admitted[1:])
    assert starts.ids() == [admitted[0]]


def _signed_for(folder: Path, engagement: str) -> tuple[Path, Path]:
    """The lab scope for `engagement`, signed with a throwaway key made in `folder`, and its evidence key made."""
    folder.mkdir()
    path = folder / "lab.yaml"
    path.write_text(kf.EXAMPLE.read_text(encoding="utf-8").replace(f"engagement: {ENG}", f"engagement: {engagement}"),
                    encoding="utf-8")
    private, public = folder / "op.key", folder / "op.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    kf.evidence_key(path, public)
    return path, public


def test_a_paused_engagement_does_not_keep_another_engagements_submission_waiting(monkeypatch, signed, tmp_path):
    starts = stub(monkeypatch, Starts())
    other = _signed_for(tmp_path / "other", "lab-002")
    with kf.running() as daemon:
        assert _operator("pause")["refused"] == []
        held = submitted(signed, kf.calls(2), workers=1)["admitted"]
        found = kf.ask(kf.submit(other, kf.calls(2, "lab-002"), kf.operator_token(), workers=1))
        assert found["refused"] == [] and len(found["admitted"]) == 2
        # The older submission is held; the one behind it, of another engagement, runs.
        wait_for(lambda: daemon.commit.counts("lab-002")["done"] == 2, what="the other engagement's calls to run")
        assert daemon.commit.counts(ENG)["queued"] == 2 and daemon.holds.held(ENG)
    assert sorted(starts.ids()) == sorted(found["admitted"])
    assert not set(starts.ids()) & set(held)


# --- What the pump holds itself -------------------------------------------------------------------
# Each failed before its change.


def test_an_injection_pause_holds_the_engagement_so_its_next_submission_waits_for_continue(monkeypatch, signed, capsys):
    starts = stub(monkeypatch, Starts(refused=("offscope.lab.test", "excluded.lab.test", "0x0a000001"),
                                      blocked=("offscope.lab.test",)))
    first = [call(target, rank=n + 1) for n, target in enumerate(
        ["offscope.lab.test", "excluded.lab.test", "0x0a000001", "a.lab.test"])]
    # One slot, and the second submission's ranks behind every rank of the first, so no call of the second can take
    # a slot before the first submission's pause lands, however the threads are scheduled.
    second = [call("b.lab.test", rank=5, run_id="r2"), call("c.lab.test", rank=6, run_id="r2")]
    kf.scheduler_slots(1)
    with kf.running() as daemon:
        submitted(signed, first, workers=1)
        wait_for(lambda: starts.count == 1, what="the first call")
        later = submitted(signed, second, workers=1)["admitted"]
        starts.release.set()
        wait_for(finished(daemon, len(first)), what="the first submission to finish")
        time.sleep(0.5)
        # The dispatcher paused the run; knightd holds the engagement, so the second submission never starts.
        assert daemon.holds.reason(ENG) == pump.INJECTION_SUSPECTED
        assert not set(starts.ids()) & set(later)
        assert daemon.commit.counts(ENG)["queued"] == 2
        assert pump.INJECTION_SUSPECTED in capsys.readouterr().err
        assert _operator("continue", presence="terminal")["refused"] == []
        wait_for(lambda: daemon.commit.counts(ENG)["done"] == 2, what="the second submission after continue")
    assert starts.ids()[-2:] == later


def _halt(engagement: str, recorded: bool = False) -> None:
    """The halt file, which knight halt writes first. `recorded` writes the chain entry it writes last as well: no resume lifts
    a halt the chain does not record."""
    path = audit.halt_path(engagement)
    paths.private_dir(path.parent)
    doc = {"engagement": engagement, "halted": True, "reason": "drill", "by": "tester", "time": audit._now()}
    path.write_text(json.dumps(doc))
    if recorded:
        audit.append(engagement, "halt", {**doc, "daemons": []})


def _resume(signed: tuple[Path, Path]) -> None:
    verified = scope.verify(signed[0], signed[1])
    audit.resume(verified["engagement"], verified.get("operator"), signed[0].parent / "op.key", signed[1],
                 verified_scope=verified)


def test_a_halt_lifted_while_its_submission_waits_behind_another_engagements_still_needs_continue(monkeypatch, signed,
                                                                                                 tmp_path):
    starts = stub(monkeypatch, Starts(blocked=("h0.lab.test",)))
    other = _signed_for(tmp_path / "other", "lab-002")
    with kf.running() as daemon:
        submitted(signed, kf.calls(2), workers=1)
        wait_for(lambda: starts.count == 1, what="the first call")
        waiting = kf.ask(kf.submit(other, kf.calls(2, "lab-002"), kf.operator_token(), workers=1))["admitted"]
        _halt("lab-002", recorded=True)
        # What knightd's main thread does every POLL_SECONDS: the halt is held before the pump looks at lab-002.
        daemon.poll()
        assert daemon.holds.reason("lab-002") == pump.HALTED
        _resume(other)
        starts.release.set()
        wait_for(finished(daemon, 2), what="the first submission to finish")
        time.sleep(0.5)
        assert not set(starts.ids()) & set(waiting)
        assert daemon.commit.counts("lab-002")["queued"] == 2
        assert _operator("continue", "lab-002", presence="terminal")["refused"] == []
        wait_for(lambda: daemon.commit.counts("lab-002")["done"] == 2, what="lab-002 after continue")


class QuickRenewer(credential.Renewer):
    """The run credential's renewer every 0.2 seconds, so a halt outlasts a renewal within the test."""

    def __init__(self, cred: credential.RunCredential, every: timedelta = timedelta(seconds=0.2), **more: Any) -> None:
        super().__init__(cred, every, **more)


def test_a_halt_that_outlasts_a_renewal_ends_the_batch_and_continue_runs_the_rest_under_a_new_credential(monkeypatch,
                                                                                                         signed):
    monkeypatch.setattr(credential, "Renewer", QuickRenewer)
    starts = stub(monkeypatch, Starts(blocked=("h0.lab.test",)))
    with kf.running() as daemon:
        admitted = submitted(signed, kf.calls(6), workers=1)["admitted"]
        wait_for(lambda: starts.count == 1, what="the first call")
        _halt(ENG, recorded=True)
        starts.release.set()
        wait_for(lambda: daemon.commit.counts(ENG)["done"] == 1, what="the first call to finish")
        # Several renewals pass under the halt; each would revoke the credential of a batch still waiting.
        time.sleep(1.0)
        assert daemon.holds.reason(ENG) == pump.HALTED and daemon.pump.running is None
        assert {k: v for k, v in daemon.commit.counts(ENG).items() if v} == {"done": 1, "queued": 5}
        _resume(signed)
        assert _operator("continue", presence="terminal")["refused"] == []
        wait_for(finished(daemon, 6), what="the rest after continue")
        assert daemon.commit.counts(ENG)["done"] == 6
    assert starts.ids() == admitted
    issued = [e for e in audit.entries(ENG) if e["kind"] == "credential_issue"]
    assert len(issued) == 2


def test_a_close_while_its_submission_runs_ends_the_batch_so_another_engagements_runs(monkeypatch, signed, tmp_path):
    starts = stub(monkeypatch, Starts(blocked=("h0.lab.test",)))
    other = _signed_for(tmp_path / "other", "lab-002")
    with kf.running() as daemon:
        submitted(signed, kf.calls(4), workers=1)
        wait_for(lambda: starts.count == 1, what="the first call")
        marker = audit.closed_path(ENG)
        paths.private_dir(marker.parent)
        marker.write_text("closed\n")
        starts.release.set()
        wait_for(lambda: daemon.commit.counts(ENG)["done"] == 1, what="the first call to finish")
        found = kf.ask(kf.submit(other, kf.calls(2, "lab-002"), kf.operator_token(), workers=1))
        assert found["refused"] == []
        wait_for(lambda: daemon.commit.counts("lab-002")["done"] == 2, seconds=10, what="lab-002's calls")
        assert daemon.commit.counts(ENG)["queued"] == 3 and daemon.holds.reason(ENG) == pump.HALTED


def test_a_close_that_lands_after_a_halt_and_before_the_pumps_next_halt_read_holds_the_engagement_halted(monkeypatch, signed):
    """E2's finisher round. A halt, then the closed marker, both while the first call runs, so neither is read by the
    pump before the scheduler next records a start. From E2 on the closed marker refuses that record (audit.not_closed),
    and the pump held the engagement `sched_unwritten`, an infrastructure hold that says knight continue takes it up
    again, which is wrong for an engagement that is halted and closed. It is held `halted`, by the halt and close on
    disk, and no call of it starts. Failed before its fix."""
    starts = stub(monkeypatch, Starts(blocked=("h0.lab.test",)))
    with kf.running() as daemon:
        submitted(signed, kf.calls(4), workers=1)
        wait_for(lambda: starts.count == 1, what="the first call")
        _halt(ENG)
        marker = audit.closed_path(ENG)
        paths.private_dir(marker.parent)
        marker.write_text("closed\n")
        starts.release.set()
        wait_for(lambda: daemon.commit.counts(ENG)["done"] == 1, what="the first call to finish")
        wait_for(lambda: daemon.holds.reason(ENG) is not None, what="the engagement to be held")
        assert daemon.holds.reason(ENG) == pump.HALTED
        assert daemon.commit.counts(ENG)["queued"] == 3 and starts.count == 1


def test_knight_continue_is_refused_for_an_engagement_held_after_its_closed_marker_refused_a_record(monkeypatch, signed):
    """E2's finisher round, the dispatcher's test. The closed marker lands while the batch runs, the scheduler's next
    record is refused, and the engagement is held. knight continue is refused, since the engagement is closed, and it
    starts nothing: the hold stays `halted` and its three calls stay queued. The refusal held before the fix too, so the
    old hold's words, "knight continue takes it up again", could never have reopened a closed engagement; the hold's
    reason is what failed before the fix."""
    starts = stub(monkeypatch, Starts(blocked=("h0.lab.test",)))
    with kf.running() as daemon:
        submitted(signed, kf.calls(4), workers=1)
        wait_for(lambda: starts.count == 1, what="the first call")
        marker = audit.closed_path(ENG)
        paths.private_dir(marker.parent)
        marker.write_text("closed\n")
        starts.release.set()
        wait_for(lambda: daemon.commit.counts(ENG)["done"] == 1, what="the first call to finish")
        wait_for(lambda: daemon.holds.reason(ENG) is not None, what="the engagement to be held")
        (refused,) = _operator("continue", presence="terminal")["refused"]
        assert refused["reason_code"] == "halted" and "continue never lifts a halt" in refused["reason"]
        # Nothing moved: no call of it started, and it is still held.
        time.sleep(0.5)
        assert starts.count == 1 and daemon.commit.counts(ENG)["queued"] == 3
        assert daemon.holds.reason(ENG) == pump.HALTED


def test_a_close_while_its_submission_runs_with_the_marker_a_link_to_nowhere_holds_the_engagement_halted(monkeypatch,
                                                                                                         signed):
    """A5, T12 of the plan. The closed marker lands as a link to nowhere while the first call runs. Failed first:
    audit.halted asked closed_path(...).exists(), which follows a link, so the pump found no halt on disk and held the
    engagement `sched_unwritten`, which says knight continue takes it up again. It is held `halted`, and no other
    call of it starts."""
    starts = stub(monkeypatch, Starts(blocked=("h0.lab.test",)))
    with kf.running() as daemon:
        submitted(signed, kf.calls(4), workers=1)
        wait_for(lambda: starts.count == 1, what="the first call")
        marker = audit.closed_path(ENG)
        paths.private_dir(marker.parent)
        os.symlink(marker.parent / "nowhere", marker)
        starts.release.set()
        wait_for(lambda: daemon.commit.counts(ENG)["done"] == 1, what="the first call to finish")
        wait_for(lambda: daemon.holds.reason(ENG) is not None, what="the engagement to be held")
        assert daemon.holds.reason(ENG) == pump.HALTED
        time.sleep(0.5)
        assert starts.count == 1 and daemon.commit.counts(ENG)["queued"] == 3
        assert daemon.holds.reason(ENG) == pump.HALTED and marker.is_symlink()


# --- Every admitted submission runs at once under one scheduler -------------------------------------------
# Each failed before the change: the pump ran one submission at a time, a call whose target's slot was busy held a
# worker, and knightd had no scheduler.


def _other(engagement: str, target: str, rank: int, lane: str = "scout") -> dict[str, Any]:
    return dict(call(target, rank=rank, lane=lane), engagement=engagement)


def test_ranks_five_to_seven_start_while_ranks_two_to_four_wait_for_host_a(monkeypatch, signed):
    """The design's head-of-line example through the pump: 4 slots, `per_target` 1, ranks 1 to 4 on host A and ranks
    5 to 12 on eight other hosts. While rank 1 holds A, ranks 5 to 12 run and ranks 2 to 4 wait queued, never leased:
    no worker is ever held on A's slot."""
    kf.scheduler_slots(4)
    starts = stub(monkeypatch, Gated(gated=("a.lab.test",)))
    # The rows go in out of rank order, so only the scheduler's rank can put rank 1 and ranks 5 to 7 first.
    order = [9, 3, 12, 6, 1, 10, 4, 7, 2, 11, 5, 8]
    batch = [call("a.lab.test" if n < 5 else f"o{n}.lab.test", rank=n) for n in order]
    with kf.running() as daemon:
        # Eight workers, more than the four slots, so the slots are what holds the run to four at once.
        ids = dict(zip(order, submitted(signed, batch, workers=8, per_target=1)["admitted"], strict=True))
        ranked = [ids[n] for n in range(1, 13)]
        wait_for(lambda: daemon.commit.counts(ENG)["done"] == 8, what="ranks 5 to 12 while A is held")
        rows = by_id(stored())
        assert [rows[i].state for i in ranked] == ["leased"] + ["queued"] * 3 + ["done"] * 8
        assert [rows[i].lease_count for i in ranked[1:4]] == [0, 0, 0]
        assert starts.in_flight() == [ranked[0]]
        starts.open()
        wait_for(finished(daemon, 12), what="ranks 2 to 4 once A is free")
    # Rank 1 and ranks 5, 6 and 7 are the scheduler's first tick, as the chain records it: the order the workers reach
    # the stub in is the box's, not the scheduler's (flakes.md). A's other calls wait to the end.
    dispatched = [e["data"] for e in audit.entries(ENG) if e["kind"] == commitsvc.SCHED and e["data"].get("op") == "dispatch"]
    first = min(d["tick"] for d in dispatched)
    assert {d["call_id"] for d in dispatched if d["tick"] == first} == {ranked[0], ranked[4], ranked[5], ranked[6]}
    assert starts.ids()[-3:] == ranked[1:4]
    assert starts.peak <= 4


def test_a_decoy_submitted_through_intake_stops_its_lane_like_run_call(monkeypatch, signed):
    """Exit clause 5. An interactive (P2) submission holds a decoy at rank 1, then a scout call, a web call and another
    scout call. It is admitted while a P3 submission of the engagement holds a call open, and runs beside it: the
    decoy stops the scout lane with one `lane_stopped` entry, each later scout call, P2 as it is, is refused with the
    dispatcher's own text and never started, and the web lane runs."""
    starts = stub(monkeypatch, Gated(gated=("slow.lab.test",), decoys=("lure.lab.test",)))
    killed: list[tuple[str, str | None]] = []
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: killed.append((engagement, lane)) or ["c1"])
    batch = [call("lure.lab.test", rank=1), call("a.lab.test", rank=2), call("b.lab.test", rank=3, lane="web"),
             call("c.lab.test", rank=4)]
    with kf.running() as daemon:
        answers: dict[str, list[str]] = {}
        real = daemon.commit.finish

        def finish(call_id: str, result: Any, outcome_seq: int | None = None) -> bool:
            answers[call_id] = list(result.reasons)
            return real(call_id, result, outcome_seq)

        monkeypatch.setattr(daemon.commit, "finish", finish)
        long = submitted(signed, [call("slow.lab.test", rank=1, lane="web")], workers=1)["admitted"]
        wait_for(lambda: starts.count == 1, what="the long batch to start")
        admitted = submitted(signed, batch, workers=1, interactive=True)["admitted"]
        wait_for(lambda: all(r.state in queuestore.FINAL for r in stored() if r.call_id in admitted), seconds=10,
                 what="the interactive submission beside the long batch")
        rows = by_id(stored())
        assert [rows[i].priority_class for i in admitted] == ["P2"] * 4
        assert [rows[i].state for i in admitted] == ["refused", "refused", "done", "refused"]
        assert starts.in_flight() == long
        starts.open()
        wait_for(finished(daemon, 5), what="the long batch")
    assert starts.targets() == ["slow.lab.test", "lure.lab.test", "b.lab.test"]
    assert killed == [(ENG, "scout")]
    stops = [e["data"] for e in audit.entries(ENG) if e["kind"] == "lane_stopped"]
    assert len(stops) == 1 and stops[0]["lane"] == "scout" and stops[0]["call"] == 0
    stopped = "lane scout stopped: call 0 reached a flagged decoy (lure.lab.test)"
    assert answers[admitted[1]] == [stopped] and answers[admitted[3]] == [stopped]
    rows = by_id(stored())
    # The scout calls after the decoy were taken and refused without running: leased once, never started.
    assert [rows[i].lease_count for i in admitted] == [1, 1, 1, 1]


def deferred(call_ids: list[str]) -> Callable[[], bool]:
    """True once the chain holds a sched defer entry for each of `call_ids`: the scheduler holds those calls and they
    wait. A row's wait_reason reads None for a moment before the scheduler takes it, so it cannot tell this."""
    def check() -> bool:
        named = {e["data"].get("call_id") for e in audit.entries(ENG)
                 if e["kind"] == commitsvc.SCHED and e["data"].get("op") == "defer"}
        return set(call_ids) <= named
    return check


def test_a_p2_call_submitted_during_a_long_batch_starts_before_the_batch_calls_not_yet_started(monkeypatch, signed):
    kf.scheduler_slots(1)
    starts = stub(monkeypatch, Gated(gated=("p0.lab.test",)))
    batch = [call(f"p{n}.lab.test", rank=n + 1) for n in range(6)]
    with kf.running() as daemon:
        long = submitted(signed, batch, workers=1)["admitted"]
        wait_for(lambda: starts.count == 1, what="the long batch's first call")
        urgent = submitted(signed, [call("q.lab.test", rank=1)], workers=1, interactive=True)["admitted"]
        # The scheduler holds it once it writes the call's deferral: the one slot is busy.
        wait_for(deferred(urgent), seconds=10, what="the P2 submission to be taken up")
        starts.open()
        wait_for(finished(daemon, 7), what="both submissions")
    assert starts.ids() == [long[0], urgent[0], *long[1:]]


def test_two_submissions_of_one_engagement_run_together_and_the_lower_class_waits_for_a_slot(monkeypatch, signed):
    kf.scheduler_slots(2)
    starts = stub(monkeypatch, Gated(gated=("a0.lab.test", "a1.lab.test", "b0.lab.test", "b1.lab.test")))
    planned = [call(f"a{n}.lab.test", rank=n + 1) for n in range(3)]
    interactive = [call(f"b{n}.lab.test", rank=n + 1) for n in range(2)]
    with kf.running() as daemon:
        low = submitted(signed, planned, workers=2)["admitted"]
        wait_for(lambda: starts.count == 2, what="the P3 submission to fill both slots")
        high = submitted(signed, interactive, workers=2, interactive=True)["admitted"]
        wait_for(deferred(high), seconds=10, what="the P2 submission to be taken up")
        time.sleep(0.3)
        assert starts.count == 2
        starts.open("a0.lab.test")
        # The freed slot goes to P2; the P3 call a2 waits, and the two submissions run together.
        wait_for(lambda: starts.running_targets() == {"a1.lab.test", "b0.lab.test"}, what="b0 beside a1")
        starts.open("a1.lab.test")
        wait_for(lambda: starts.running_targets() == {"b0.lab.test", "b1.lab.test"}, what="b1 beside b0")
        assert by_id(stored())[low[2]].state == "queued"
        starts.open()
        wait_for(finished(daemon, 5), what="both submissions")
    assert starts.ids() == [*low[:2], *high, low[2]] or starts.ids() == [low[1], low[0], *high, low[2]]
    assert starts.peak == 2


def test_an_assignment_made_as_a_pause_lands_goes_back_and_the_row_stays_queued(monkeypatch, signed):
    starts = stub(monkeypatch, Starts())
    with kf.running() as daemon:
        scheduler = daemon.pump.sched
        real = scheduler.pick_for
        assigned: list[int] = []

        def pick_for(sub_id: str, give_up: Callable[[], bool]) -> int | None:
            found = real(sub_id, give_up)
            if found is not None and not assigned:
                # The pause lands after the scheduler assigned the call and before the worker takes it.
                assigned.append(found)
                assert _operator("pause")["refused"] == []
            return found

        monkeypatch.setattr(scheduler, "pick_for", pick_for)
        admitted = submitted(signed, kf.calls(2), workers=1)["admitted"]
        wait_for(lambda: assigned, what="the first assignment")
        time.sleep(0.5)
        assert starts.count == 0
        rows = by_id(stored())
        assert [(rows[i].state, rows[i].lease_count) for i in admitted] == [("queued", 0), ("queued", 0)]
        assert all(rows[i].payload is not None for i in admitted)
        # The scheduler holds the call waiting again, in its place, with no slot taken.
        assert scheduler.snapshot().running == ()
        assert _operator("continue", presence="terminal")["refused"] == []
        wait_for(finished(daemon, 2), what="both calls after continue")
    assert assigned == [0] and starts.ids() == admitted
    rows = by_id(stored())
    assert [rows[i].lease_count for i in admitted] == [1, 1]


def test_a_halt_ends_every_submission_of_the_engagement_and_leaves_another_engagements_running(monkeypatch, signed,
                                                                                               tmp_path):
    starts = stub(monkeypatch, Gated(gated=("x0.lab.test", "y0.lab.test", "z0.lab.test")))
    other = _signed_for(tmp_path / "other", "lab-002")
    with kf.running() as daemon:
        first = submitted(signed, [call(f"x{n}.lab.test", rank=n + 1) for n in range(3)], workers=1)["admitted"]
        second = submitted(signed, [call(f"y{n}.lab.test", rank=n + 1, run_id="r2") for n in range(2)],
                           workers=1)["admitted"]
        found = kf.ask(kf.submit(other, [_other("lab-002", f"z{n}.lab.test", n + 1) for n in range(3)],
                                 kf.operator_token(), workers=1))
        assert found["refused"] == []
        wait_for(lambda: starts.count == 3, seconds=10, what="one call of each submission")
        _halt(ENG)
        starts.open("x0.lab.test", "y0.lab.test")
        wait_for(lambda: daemon.commit.counts(ENG)["done"] == 2, what="the two calls running at the halt")
        time.sleep(0.5)
        assert daemon.holds.reason(ENG) == pump.HALTED
        assert {k: v for k, v in daemon.commit.counts(ENG).items() if v} == {"done": 2, "queued": 3}
        starts.open("z0.lab.test")
        wait_for(lambda: daemon.commit.counts("lab-002")["done"] == 3, what="lab-002 to run on")
    assert set(starts.ids()) == {first[0], second[0], *found["admitted"]}
    rows = by_id(stored())
    assert all(rows[i].state == "queued" and rows[i].lease_count == 0 for i in first[1:] + second[1:])
    assert not [e for e in audit.entries(ENG) if e["kind"] == "call" and e["data"].get("status") == "refused"]


def test_the_configured_slots_bound_the_calls_running_across_submissions(monkeypatch, signed, tmp_path):
    kf.scheduler_slots(3)
    targets = [f"t{n}.lab.test" for n in range(6)]
    starts = stub(monkeypatch, Gated(gated=tuple(targets)))
    other = _signed_for(tmp_path / "other", "lab-002")
    with kf.running() as daemon:
        submitted(signed, [call(t, rank=n + 1) for n, t in enumerate(targets[:2])], workers=2)
        submitted(signed, [call(t, rank=n + 1, run_id="r2") for n, t in enumerate(targets[2:4])], workers=2)
        found = kf.ask(kf.submit(other, [_other("lab-002", t, n + 1) for n, t in enumerate(targets[4:])],
                                 kf.operator_token(), workers=2))
        assert found["refused"] == []
        wait_for(lambda: starts.count == 3, seconds=10, what="three calls across the submissions")
        time.sleep(0.5)
        assert starts.count == 3 and len(starts.in_flight()) == 3
        starts.open()
        wait_for(lambda: daemon.commit.counts(ENG)["done"] == 4 and daemon.commit.counts("lab-002")["done"] == 2,
                 what="every call")
    assert starts.peak == 3


def test_knightd_tells_the_scheduler_which_engagements_are_held_on_each_poll(monkeypatch):
    told: list[frozenset[str]] = []
    with kf.running() as daemon:
        given = daemon.pump.sched.sync_held
        monkeypatch.setattr(daemon.pump.sched, "sync_held", lambda read, parked=(): (
            told.append(frozenset(read())), given(read, parked)))
        found = kf.ask({"verb": "pause", "token": kf.operator_token(), "engagement": ENG}, kf.control_path(), 10)
        assert found["refused"] == []
        assert told == []
        # No submission runs, so only the poll tells the scheduler.
        daemon.poll()
        assert ENG in told[-1]
        answer = kf.ask({"verb": "continue", "token": kf.operator_token(), "engagement": ENG, "presence": "terminal"},
                        kf.control_path())
        assert answer["refused"] == []
        daemon.poll()
        assert ENG not in told[-1]


def test_an_injection_pause_stops_the_batches_beside_it_before_the_batch_that_paused_ends(monkeypatch, signed):
    """A batch beside the one whose run paused as likely injection takes no call from the moment the pause is in the
    chain, though the batch that paused still holds a call open; once that batch ends the engagement is held."""
    starts = stub(monkeypatch, Gated(gated=("slow.lab.test", "y1.lab.test"),
                                     refused=("offscope.lab.test", "excluded.lab.test", "0x0a000001")))
    beside = [call("y1.lab.test", rank=1, run_id="r2"), call("y2.lab.test", rank=2, run_id="r2")]
    paused = [call(target, rank=n + 1) for n, target in enumerate(
        ["slow.lab.test", "offscope.lab.test", "excluded.lab.test", "0x0a000001", "a.lab.test"])]
    with kf.running() as daemon:
        later = submitted(signed, beside, workers=1)["admitted"]
        wait_for(lambda: starts.running_targets() == {"y1.lab.test"}, seconds=10, what="y1 running")
        first = submitted(signed, paused, workers=2, per_target=1)["admitted"]
        wait_for(lambda: daemon.commit.counts(ENG)["refused"] == 4, seconds=10, what="the pause and its refusals")
        assert any(e["kind"] == "injection_suspected" for e in audit.entries(ENG))
        assert "slow.lab.test" in starts.running_targets()
        starts.open("y1.lab.test")
        wait_for(lambda: by_id(stored())[later[0]].state == "done", seconds=10, what="y1 to finish")
        time.sleep(0.5)
        # The batch that paused has not ended, and the call beside it has not started.
        assert by_id(stored())[first[0]].state != "done"
        assert later[1] not in starts.ids()
        assert by_id(stored())[later[1]].lease_count == 0
        starts.open("slow.lab.test")
        wait_for(lambda: by_id(stored())[first[0]].state == "done", seconds=10, what="the batch that paused to end")
        time.sleep(0.3)
        assert daemon.holds.reason(ENG) == pump.INJECTION_SUSPECTED
        assert later[1] not in starts.ids()
        assert _operator("continue", presence="terminal")["refused"] == []
        wait_for(lambda: by_id(stored())[later[1]].state == "done", seconds=10, what="y2 after continue")


# --- calls that run beside each other
# --------------------------------------------------------------------------------------- Each failed before its
# change.


@pytest.mark.parametrize("fails", ["raises", "refuses"])
def test_a_lease_that_raises_frees_its_slot_and_the_batch_ends_held_dispatch_failed(monkeypatch, signed, fails):
    """A worker that dies after the scheduler handed it a call frees the call's slot, the worker beside it waiting on
    the same target gives up, and the batch ends held `dispatch_failed`. Continue takes the submission up again and
    the scheduler takes it as new: the batch that ended left nothing of it behind. The lease fails by raising, or by
    answering that the call was no longer queued."""
    starts = stub(monkeypatch, Starts())
    with kf.running() as daemon:
        real = daemon.commit.lease
        raised: list[str] = []

        def lease(call_id: str) -> bool:
            if not raised:
                raised.append(call_id)
                if fails == "refuses":
                    return False
                raise commitsvc.CommitError("the drill's lease fails once")
            return real(call_id)

        monkeypatch.setattr(daemon.commit, "lease", lease)
        admitted = submitted(signed, [call("a.lab.test", rank=1), call("a.lab.test", rank=2)], workers=2,
                             per_target=1)["admitted"]
        wait_for(lambda: daemon.holds.reason(ENG) == pump.DISPATCH_FAILED, seconds=10, what="the dispatch_failed hold")
        wait_for(lambda: daemon.pump.running is None, seconds=10, what="the batch to end")
        snapshot = daemon.pump.sched.snapshot()
        assert (snapshot.running, snapshot.items) == ((), ())
        rows = by_id(stored())
        assert raised == [admitted[0]]
        assert [(rows[i].state, rows[i].lease_count) for i in admitted] == [("queued", 0), ("queued", 0)]
        assert starts.ids() == []
        assert _operator("continue", presence="terminal")["refused"] == []
        wait_for(finished(daemon, 2), seconds=10, what="both calls after continue")
    assert starts.ids() == admitted


class Sequenced(Gated):
    """Gated, noting for each call it starts the seq of the newest chain entry at that moment, so a test can tell
    whether a call started after an entry was written."""

    def __init__(self, **more: Any) -> None:
        super().__init__(**more)
        self.at: list[tuple[str, int]] = []

    def __call__(self, c: dict[str, Any], *args: Any, **kwargs: Any) -> run.Result:
        newest = audit.entries(ENG)[-1]["seq"]
        with self.lock:
            self.at.append((c["target"], newest))
        return super().__call__(c, *args, **kwargs)


def _lane_stop_seq() -> int:
    (seq,) = [e["seq"] for e in audit.entries(ENG) if e["kind"] == "lane_stopped"]
    return seq


def test_a_decoy_in_one_batch_stops_its_lane_in_a_batch_beside_it(monkeypatch, signed):
    """The case: batch B holds b0 open in the scout lane
    while batch A, of the same engagement, reaches a decoy in that lane. B's later scout calls never start; each is
    refused for the lane."""
    kf.scheduler_slots(3)
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: ["c1"])
    starts = stub(monkeypatch, Sequenced(gated=("b0.lab.test",), decoys=("lure.lab.test",)))
    with kf.running() as daemon:
        answers: dict[str, list[str]] = {}
        real = daemon.commit.finish

        def finish(call_id: str, result: Any, outcome_seq: int | None = None) -> bool:
            answers[call_id] = list(result.reasons)
            return real(call_id, result, outcome_seq)

        monkeypatch.setattr(daemon.commit, "finish", finish)
        b = submitted(signed, [call(f"b{n}.lab.test", rank=n + 1) for n in range(3)], workers=1)["admitted"]
        wait_for(lambda: "b0.lab.test" in starts.targets(), seconds=10, what="b0")
        submitted(signed, [call("lure.lab.test", rank=1)], workers=1)
        wait_for(lambda: "lane_stopped" in kinds(), seconds=10, what="the lane stop")
        starts.open()
        wait_for(finished(daemon, 4), seconds=10, what="every call")
    assert starts.targets() == ["b0.lab.test", "lure.lab.test"]
    rows = by_id(stored())
    stopped = "lane scout stopped: call 0 reached a flagged decoy (lure.lab.test)"
    assert [rows[i].state for i in b] == ["done", "refused", "refused"]
    assert [rows[i].lease_count for i in b[1:]] == [1, 1]
    assert [answers[i] for i in b[1:]] == [[stopped], [stopped]]


def test_a_batch_beside_a_decoy_that_picks_while_the_stop_is_written_starts_nothing_in_the_lane(monkeypatch, signed):
    """The 2e criterion for KN-ISO-05: a sibling batch races the stop. Batch B's worker is let go to pick its next
    scout call while batch A's lane stop is being written (its container sweep waits for B's call to start or be
    answered), and no call of the lane starts at a chain seq after the lane_stopped entry, or at all once the stop is
    decided."""
    kf.scheduler_slots(3)
    starts = stub(monkeypatch, Sequenced(gated=("b0.lab.test",), decoys=("lure.lab.test",)))
    b: list[str] = []
    swept: list[bool] = []

    def stop_containers(engagement: str, lane: str | None = None) -> list[str]:
        # The stop is decided; B's worker finishes b0 and picks b1 now, while the stop is written.
        starts.open("b0.lab.test")
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if "b1.lab.test" in starts.targets() or by_id(stored())[b[1]].state in queuestore.FINAL:
                swept.append(True)
                break
            time.sleep(0.01)
        return ["c1"]

    monkeypatch.setattr(audit, "stop_containers", stop_containers)
    with kf.running() as daemon:
        b.extend(submitted(signed, [call(f"b{n}.lab.test", rank=n + 1) for n in range(3)], workers=1)["admitted"])
        wait_for(lambda: "b0.lab.test" in starts.targets(), seconds=10, what="b0")
        submitted(signed, [call("lure.lab.test", rank=1)], workers=1)
        wait_for(finished(daemon, 4), seconds=20, what="every call")
    assert swept == [True], "B's worker never picked while the stop was written"
    stop = _lane_stop_seq()
    late = [(target, seq) for target, seq in starts.at if seq >= stop]
    assert late == [], f"lane calls started after the lane_stopped entry at seq {stop}: {late}"
    assert starts.targets() == ["b0.lab.test", "lure.lab.test"]
    rows = by_id(stored())
    assert [rows[i].state for i in b] == ["done", "refused", "refused"]


def test_a_call_beside_an_injection_pause_gets_no_dispatch_entry_and_no_slot_while_the_pausing_batch_runs(
        monkeypatch, signed):
    """Once a batch's run is paused as likely injection, the scheduler starts no call of another batch of the same
    engagement: no dispatch entry names one, and none holds a slot, while the batch that paused still runs. Failed
    before its change: y2 got a dispatch entry after the injection_suspected entry and held a slot."""
    starts = stub(monkeypatch, Gated(gated=("slow.lab.test", "y1.lab.test"),
                                     refused=("offscope.lab.test", "excluded.lab.test", "0x0a000001")))
    beside = [call("y1.lab.test", rank=1, run_id="r2"), call("y2.lab.test", rank=2, run_id="r2")]
    paused = [call(target, rank=n + 1) for n, target in enumerate(
        ["slow.lab.test", "offscope.lab.test", "excluded.lab.test", "0x0a000001", "a.lab.test"])]
    with kf.running() as daemon:
        later = submitted(signed, beside, workers=1)["admitted"]
        wait_for(lambda: starts.running_targets() == {"y1.lab.test"}, seconds=10, what="y1 running")
        first = submitted(signed, paused, workers=2, per_target=1)["admitted"]
        wait_for(lambda: daemon.commit.counts(ENG)["refused"] == 4, seconds=10, what="the pause and its refusals")
        suspected = next(e["seq"] for e in audit.entries(ENG) if e["kind"] == "injection_suspected")
        starts.open("y1.lab.test")
        wait_for(lambda: by_id(stored())[later[0]].state == "done", seconds=10, what="y1 to finish")
        time.sleep(0.5)
        assert by_id(stored())[first[0]].state != "done"
        dispatched = [e["data"]["call_id"] for e in audit.entries(ENG)
                      if e["kind"] == commitsvc.SCHED and e["data"].get("op") == "dispatch" and e["seq"] > suspected]
        assert later[1] not in dispatched
        assert later[1] not in {r.call_id for r in daemon.pump.sched.snapshot().running}
        starts.open("slow.lab.test")
        wait_for(lambda: by_id(stored())[first[0]].state == "done", seconds=10, what="the batch that paused to end")
        wait_for(lambda: daemon.holds.reason(ENG) == pump.INJECTION_SUSPECTED, seconds=10, what="the hold")
        assert _operator("continue", presence="terminal")["refused"] == []
        wait_for(lambda: by_id(stored())[later[1]].state == "done", seconds=10, what="y2 after continue")


def test_a_pause_whose_entry_cannot_be_written_still_stops_the_batches_beside_it(monkeypatch, signed):
    """The dispatcher's injection_suspected append raises, so its worker dies before the pump is told of the pause.
    The batch beside takes no call from then on, and the engagement is held once the batch that died ends. Failed
    before its change: y2 started beside the batch whose worker died."""
    starts = stub(monkeypatch, Gated(gated=("slow.lab.test", "y1.lab.test"),
                                     refused=("offscope.lab.test", "excluded.lab.test", "0x0a000001")))
    real = audit.append
    raised: list[str] = []

    def append(engagement: str, kind: str, *args: Any, **kwargs: Any) -> dict[str, Any]:
        if kind == "injection_suspected":
            raised.append(kind)
            raise OSError("the drill's append of the pause fails")
        return real(engagement, kind, *args, **kwargs)

    monkeypatch.setattr(audit, "append", append)
    beside = [call("y1.lab.test", rank=1, run_id="r2"), call("y2.lab.test", rank=2, run_id="r2")]
    paused = [call(target, rank=n + 1) for n, target in enumerate(
        ["slow.lab.test", "offscope.lab.test", "excluded.lab.test", "0x0a000001", "a.lab.test"])]
    with kf.running() as daemon:
        later = submitted(signed, beside, workers=1)["admitted"]
        wait_for(lambda: starts.running_targets() == {"y1.lab.test"}, seconds=10, what="y1 running")
        first = submitted(signed, paused, workers=2, per_target=1)["admitted"]
        wait_for(lambda: raised == ["injection_suspected"], seconds=10, what="the pause's append to fail")
        assert "slow.lab.test" in starts.running_targets()
        starts.open("y1.lab.test")
        wait_for(lambda: by_id(stored())[later[0]].state == "done", seconds=10, what="y1 to finish")
        time.sleep(0.5)
        # The batch whose worker died still runs its slow call, and the call beside it has not started.
        assert by_id(stored())[first[0]].state != "done"
        assert later[1] not in starts.ids()
        assert by_id(stored())[later[1]].lease_count == 0
        starts.open("slow.lab.test")
        wait_for(lambda: by_id(stored())[first[0]].state == "done", seconds=10, what="the batch that died to end")
        wait_for(lambda: daemon.holds.reason(ENG) is not None, seconds=10, what="the hold")
        time.sleep(0.3)
        assert daemon.holds.reason(ENG) in (pump.DISPATCH_FAILED, pump.INJECTION_SUSPECTED)
        assert later[1] not in starts.ids()
        # The operator goes on, and the call beside runs.
        assert _operator("continue", presence="terminal")["refused"] == []
        wait_for(lambda: by_id(stored())[later[1]].state == "done", seconds=10, what="y2 after continue")


class RecordsAfterOneFailure:
    """A recorder whose first dispatch record raises, as a full disk would, and whose later ones are written."""

    def __init__(self) -> None:
        self.dispatched: list[str] = []

    def dispatch(self, engagement: str, start: Any, frame: Any, tick: int) -> None:
        if not self.dispatched:
            self.dispatched.append("")
            raise OSError("the drill's first dispatch record fails")
        self.dispatched.append(start.call_id)

    def defer(self, engagement: str, deferral: Any, frame: Any) -> None:
        return None


def test_a_hold_the_scheduler_places_while_the_holds_are_read_is_not_undone_by_that_read(monkeypatch, tmp_path):
    """A decision whose record fails holds its engagement sched_unwritten. A sync of the held engagements that read the
    holds before that hold landed must not hand the scheduler a set without it. Failed before its change: the read
    ran outside the scheduler's lock, so the stale set let the engagement go and the next tick dispatched its call."""
    holds = control.Holds()
    recorder = RecordsAfterOneFailure()
    runner = pump.Pump(recorder, holds, sched.Scheduler(1))  # type: ignore[arg-type]
    sub = dataclasses.replace(_submission((tmp_path / "scope.yaml", tmp_path / "scope.pub")), sub_id="a" * 32)
    rows = [queuestore.Row(call_id="c" * 32, sub_id=sub.sub_id, idx=0, engagement=ENG, run_id="r1", lane="scout",
                           tool="nmap", rank=None, payload=json.dumps(call("a.lab.test")).encode(),
                           priority_class="P3", cost=0)]
    real = holds.snapshot
    racing: list[threading.Thread] = []

    def snapshot() -> dict[str, str]:
        found = real()
        if not racing:
            # A tick on another thread fails to record, and holds the engagement, after this read.
            racing.append(threading.Thread(target=runner.sched.add, args=(sub, rows), daemon=True))
            racing[0].start()
            racing[0].join(0.5)
        return found

    monkeypatch.setattr(holds, "snapshot", snapshot)
    runner.sync_held()
    racing[0].join(5)
    assert not racing[0].is_alive()
    assert holds.reason(ENG) == pump.SCHED_UNWRITTEN
    assert runner.sched.snapshot().held == frozenset({0})
    assert runner.sched.snapshot().running == () and recorder.dispatched == [""]


class Queued:
    """A commit service that names two queued submissions, newest admitted last, and records whatever it is asked."""

    def __init__(self, sub_ids: list[str]) -> None:
        self.sub_ids = sub_ids

    def queued_submissions(self) -> list[str]:
        return list(self.sub_ids)

    def submission(self, sub_id: str) -> None:
        return None

    def dispatch(self, *args: Any) -> None:
        return None

    def defer(self, *args: Any) -> None:
        return None


def test_the_pump_shows_the_scheduler_the_admission_order_of_the_queued_submissions(tmp_path):
    """The scheduler places each submission by the order it was admitted in,
    which the pump reads from the queue on each poll, so one taken up later or again keeps its place."""
    older = dataclasses.replace(_submission((tmp_path / "scope.yaml", tmp_path / "scope.pub")), sub_id="a" * 32)
    newer = dataclasses.replace(older, sub_id="b" * 32)
    runner = pump.Pump(Queued([older.sub_id, newer.sub_id]), control.Holds(), sched.Scheduler(1))  # type: ignore[arg-type]
    assert runner.next() is None
    runner.sched.set_held({ENG})
    for n, sub in enumerate((newer, older)):
        runner.sched.add(sub, [queuestore.Row(
            call_id=f"{n}" * 32, sub_id=sub.sub_id, idx=0, engagement=ENG, run_id="r1", lane="scout", tool="nmap",
            rank=None, payload=json.dumps(call(f"h{n}.lab.test")).encode(), priority_class="P3", cost=0)])
    assert {i.call_id: i.enq for i in runner.sched.snapshot().items} == {"1" * 32: 0, "0" * 32: sched.STRIDE}


class Admitted(Queued):
    """A commit service that names queued submissions and returns each, admitted, by its id, with one queued row of
    the class `classes` names for it, P3 when it names none."""

    def __init__(self, subs: list[queuestore.Submission], classes: dict[str, str] | None = None) -> None:
        super().__init__([s.sub_id for s in subs])
        self.subs = {s.sub_id: s for s in subs}
        self.classes = classes or {}

    def submission(self, sub_id: str) -> queuestore.Submission | None:  # type: ignore[override]
        return self.subs.get(sub_id)

    def queued(self, sub_id: str, limit: int) -> list[queuestore.Row]:
        sub = self.subs[sub_id]
        return [queuestore.Row(call_id="c" * 32, sub_id=sub_id, idx=0, engagement=sub.engagement, run_id="r1",
                               lane="scout", tool="nmap", rank=None, payload=None,
                               priority_class=self.classes.get(sub_id, "P3"), cost=0)][:limit]


def test_the_pump_takes_up_no_submission_while_another_batch_of_its_engagement_is_pausing(tmp_path):
    # A batch whose run paused holds its engagement only when it ends; until then no other submission of it is taken
    # up, so none starts beside the pause. A submission of another engagement is taken up as before.
    base = dataclasses.replace(_submission((tmp_path / "scope.yaml", tmp_path / "scope.pub")), admit_seq=1)
    waiting = dataclasses.replace(base, sub_id="w" * 32)
    other = dataclasses.replace(base, sub_id="o" * 32, engagement="lab-002")
    runner = pump.Pump(Admitted([waiting]), control.Holds(), sched.Scheduler(1))  # type: ignore[arg-type]
    assert runner.next() == waiting
    runner._pausing.add((ENG, "p" * 32))
    assert runner.next() is None
    runner.commit = Admitted([waiting, other])  # type: ignore[assignment]
    assert runner.next() == other
    runner._pausing.discard((ENG, "p" * 32))
    assert runner.next() == waiting


# --- more calls beside each other ---


def test_two_batches_of_one_engagement_whose_workers_both_die_both_end_held_dispatch_failed(monkeypatch, signed):
    # Each batch's dead worker puts it in _pausing. A batch that is itself pausing must not wait on the other one in
    # hold(), and a batch whose worker died must end even while the engagement is held: both end, the engagement held
    # dispatch_failed, and the pump runs nothing.
    kf.scheduler_slots(4)
    starts = stub(monkeypatch, Gated(gated=("a0.lab.test", "b0.lab.test")))
    with kf.running() as daemon:
        real = daemon.commit.lease
        go = threading.Event()
        bad: set[str] = set()
        waiting: list[str] = []

        def lease(call_id: str) -> bool:
            if call_id in bad:
                waiting.append(call_id)
                go.wait(20)
                raise commitsvc.CommitError("drill")
            return real(call_id)

        monkeypatch.setattr(daemon.commit, "lease", lease)
        a = submitted(signed, [call("a0.lab.test", rank=1), call("a1.lab.test", rank=2)], workers=2, per_target=1)["admitted"]
        bad.add(a[1])
        b = submitted(signed, [call("b0.lab.test", rank=1, run_id="r2"), call("b1.lab.test", rank=2, run_id="r2")],
                      workers=2, per_target=1)["admitted"]
        bad.add(b[1])
        wait_for(lambda: len(waiting) == 2, seconds=10, what="both bad leases")
        go.set()
        time.sleep(0.5)
        starts.open()
        wait_for(lambda: daemon.holds.reason(ENG) == pump.DISPATCH_FAILED and daemon.pump.running is None,
                 seconds=8, what="both batches to end held dispatch_failed")


def test_two_batches_pausing_at_once_neither_parks_the_other():
    # Two batches of one engagement pausing at once, by their runs or by a worker's death, each go on to their end:
    # neither waits on the other in hold() or is parked by it in the scheduler. A third batch beside them waits.
    runner = pump.Pump(Queued([]), control.Holds(), sched.Scheduler(1))  # type: ignore[arg-type]
    a, b, c = "a" * 32, "b" * 32, "c" * 32
    runner._live.update({a: ENG, b: ENG, c: ENG})
    runner._pausing.update({(ENG, a), (ENG, b)})
    assert not runner._paused_beside(ENG, a) and not runner._paused_beside(ENG, b)
    assert runner._paused_beside(ENG, c)
    runner.sync_held()
    assert runner.sched._parked == frozenset({c})


def _wrapped_hooks(monkeypatch, pick: Callable[[Callable[[], int | None]], int | None],
                   on_died: Callable[[Callable[[str], None], str], None]) -> None:
    """Passes the pump's own pick and on_died to execute_many through the test's `pick` and `on_died`."""
    real = dispatch.execute_many

    def execute_many(*args: Any, **kwargs: Any) -> Any:
        mine, dead = kwargs["pick"], kwargs["on_died"]
        kwargs["pick"] = lambda: pick(mine)
        kwargs["on_died"] = lambda why: on_died(dead, why)
        return real(*args, **kwargs)

    monkeypatch.setattr(dispatch, "execute_many", execute_many)


def test_a_call_handed_out_and_left_untaken_as_a_worker_dies_goes_back_to_the_scheduler(monkeypatch, signed):
    # Worker B's pick hands it b1, then worker A's lease of a0 raises before B takes b1, so the
    # dispatcher leaves b1 untaken. The batch ends held dispatch_failed and gives b1 back (`_release`): the scheduler
    # holds no call of the submission as running.
    kf.scheduler_slots(4)
    starts = stub(monkeypatch, Starts())
    b_picked, a_died = threading.Event(), threading.Event()
    order: list[int | None] = []
    lock = threading.Lock()

    def pick(real: Callable[[], int | None]) -> int | None:
        n = real()
        with lock:
            order.append(n)
            second = len(order) == 2
        if second:
            # B holds its call until A's worker has died, so the dispatcher finds the death before B takes it.
            b_picked.set()
            assert a_died.wait(10), "A's worker never died"
        return n

    def on_died(real: Callable[[str], None], why: str) -> None:
        a_died.set()
        real(why)

    _wrapped_hooks(monkeypatch, pick, on_died)
    with kf.running() as daemon:
        real_lease = daemon.commit.lease

        def lease(call_id: str) -> bool:
            if not b_picked.is_set():
                assert b_picked.wait(10), "B never picked"
                raise commitsvc.CommitError("the drill's lease fails once")
            return real_lease(call_id)

        monkeypatch.setattr(daemon.commit, "lease", lease)
        admitted = submitted(signed, [call("a0.lab.test", rank=1), call("b1.lab.test", rank=2)], workers=2,
                             per_target=1)["admitted"]
        wait_for(lambda: daemon.holds.reason(ENG) == pump.DISPATCH_FAILED and daemon.pump.running is None,
                 seconds=10, what="the batch to end held dispatch_failed")
        assert len([n for n in order if n is not None]) == 2
        snapshot = daemon.pump.sched.snapshot()
        assert (snapshot.running, snapshot.items) == ((), ())
        rows = by_id(stored())
        assert [(rows[i].state, rows[i].lease_count) for i in admitted] == [("queued", 0), ("queued", 0)]
        assert starts.ids() == []


@pytest.mark.parametrize("target", ["x.lab.test", "y.lab.test"], ids=["waits_for_its_slot", "own_slot"])
def test_a_call_claimed_before_a_lane_stop_and_leased_after_it_is_refused_lane_stopped(monkeypatch, signed, target):
    # Batch B's worker is handed b1 and its lease waits until batch A's decoy has stopped the lane, so
    # b1 is claimed before the stop and leased after it. B's dispatcher never stopped the lane itself; b1 is refused for
    # the pump's hold. On x.lab.test, whose dispatcher slot b0 holds, the pull's own lane check refuses b1 at once,
    # with b0 still running; without it b1 would wait for the slot.
    kf.scheduler_slots(4)
    real_decide = sched.decide.decide

    def wider(snapshot: Any, now: float) -> Any:
        # The scheduler allows two calls a target, the dispatcher still one.
        return real_decide(dataclasses.replace(
            snapshot, items=tuple(dataclasses.replace(i, per_target=2) for i in snapshot.items),
            running=tuple(dataclasses.replace(r, per_target=2) for r in snapshot.running)), now)

    monkeypatch.setattr(sched.decide, "decide", wider)
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: ["c1"])
    starts = stub(monkeypatch, Gated(gated=("x.lab.test",), decoys=("lure.lab.test",)))
    with kf.running() as daemon:
        real_lease, real_finish = daemon.commit.lease, daemon.commit.finish
        answers: dict[str, list[str]] = {}
        claimed: list[str] = []

        def lease(call_id: str) -> bool:
            if by_id(stored())[call_id].idx == 1:
                claimed.append(call_id)
                wait_for(lambda: daemon.pump.lanes.held(ENG, "scout"), seconds=10, what="the lane stop")
            return real_lease(call_id)

        def finish(call_id: str, result: Any, outcome_seq: int | None = None) -> bool:
            answers[call_id] = list(result.reasons)
            return real_finish(call_id, result, outcome_seq)

        monkeypatch.setattr(daemon.commit, "lease", lease)
        monkeypatch.setattr(daemon.commit, "finish", finish)
        b = submitted(signed, [call("x.lab.test", rank=1), call(target, rank=2)], workers=2, per_target=1)["admitted"]
        wait_for(lambda: claimed == [b[1]] and "x.lab.test" in starts.running_targets(), seconds=10,
                 what="b0 running and b1 claimed")
        submitted(signed, [call("lure.lab.test", rank=1)], workers=1)
        # b1 is answered while b0 still holds x.lab.test.
        wait_for(lambda: by_id(stored())[b[1]].state == "refused", seconds=10, what="b1 refused")
        assert "x.lab.test" in starts.running_targets()
        starts.open()
        wait_for(finished(daemon, 3), seconds=10, what="every call")
    assert starts.targets() == ["x.lab.test", "lure.lab.test"]
    assert answers[b[1]] == ["lane scout stopped: call 0 reached a flagged decoy (lure.lab.test)"]
    assert by_id(stored())[b[1]].lease_count == 1


def test_a_batch_whose_worker_waits_for_a_slot_gets_no_call_from_the_slot_an_injection_pause_frees(monkeypatch,
                                                                                                    signed):
    # Batch B's second worker waits in the scheduler for a slot when batch A's call that pauses the run
    # finishes and frees one. The pump parks B before that slot frees, so the scheduler's tick gives y2 nothing: no
    # dispatch entry names it, it holds no slot and it is never leased. A has no call left waiting, so y2 is the one
    # call that slot could start.
    kf.scheduler_slots(3)
    starts = stub(monkeypatch, Gated(gated=("slow.lab.test", "0x0a000001", "y1.lab.test"),
                                     refused=("offscope.lab.test", "excluded.lab.test", "0x0a000001")))
    paused = [call(target, rank=n + 1) for n, target in enumerate(
        ["slow.lab.test", "offscope.lab.test", "excluded.lab.test", "0x0a000001"])]
    with kf.running() as daemon:
        first = submitted(signed, paused, workers=2, per_target=1)["admitted"]
        wait_for(lambda: starts.running_targets() == {"slow.lab.test", "0x0a000001"}
                 and daemon.commit.counts(ENG)["refused"] == 2, seconds=10, what="A holding two slots")
        later = submitted(signed, [call("y1.lab.test", rank=1, run_id="r2"), call("y2.lab.test", rank=2, run_id="r2")],
                          workers=2, per_target=1)["admitted"]
        wait_for(lambda: starts.running_targets() == {"slow.lab.test", "0x0a000001", "y1.lab.test"}, seconds=10,
                 what="y1 in the last slot")
        time.sleep(0.3)
        starts.open("0x0a000001")
        wait_for(lambda: daemon.commit.counts(ENG)["refused"] == 3, seconds=10, what="the call that pauses the run")
        suspected = next(e["seq"] for e in audit.entries(ENG) if e["kind"] == "injection_suspected")
        time.sleep(0.5)
        dispatched = [e["data"]["call_id"] for e in audit.entries(ENG)
                      if e["kind"] == commitsvc.SCHED and e["data"].get("op") == "dispatch" and e["seq"] > suspected]
        assert later[1] not in dispatched
        assert later[1] not in {r.call_id for r in daemon.pump.sched.snapshot().running}
        assert by_id(stored())[later[1]].lease_count == 0
        starts.open()
        wait_for(lambda: by_id(stored())[first[0]].state == "done", seconds=10, what="the batch that paused to end")
        wait_for(lambda: daemon.holds.reason(ENG) == pump.INJECTION_SUSPECTED, seconds=10, what="the hold")
        assert _operator("continue", presence="terminal")["refused"] == []
        wait_for(lambda: by_id(stored())[later[1]].state == "done", seconds=10, what="y2 after continue")


# --- A decoy stop holds its lane until knight continue (owner decision) ---


def _hidden_until(monkeypatch, daemon, shown: set[str], let_go: threading.Event) -> None:
    """Keeps the pump from taking up any submission whose id is not in `shown` until `let_go` is set."""
    real = daemon.commit.queued_submissions
    monkeypatch.setattr(daemon.commit, "queued_submissions",
                        lambda: real() if let_go.is_set() else [s for s in real() if s in shown])


def _stop_scout(monkeypatch, signed, daemon, starts: Starts) -> None:
    """A batch of its own reaches a decoy in the scout lane and ends."""
    submitted(signed, [call("lure.lab.test", rank=1)], workers=1)
    wait_for(lambda: "lane_stopped" in kinds(), seconds=10, what="the lane stop")
    wait_for(lambda: daemon.pump.running is None, seconds=10, what="the decoy's batch to end")


def _scout_and_web(signed, daemon, name: str, count: int) -> list[str]:
    """A submission of one scout call and one web call, run to its end; its call ids."""
    found = submitted(signed, [call(f"{name}0.lab.test", rank=1), call(f"{name}w.lab.test", rank=2, lane="web")],
                      workers=1)["admitted"]
    wait_for(finished(daemon, count), seconds=10, what=f"submission {name}")
    return found


def test_a_batch_taken_up_before_a_lane_stop_but_still_in_setup_refuses_the_lane(monkeypatch, signed):
    """Failed before: batch B is taken up and still verifying its
    scope when batch A of the same engagement reaches a decoy, and A ends before B registers. The lane is held, so b0
    never starts and is refused for the lane. Failed before its change: b0 ran, at a seq after the lane_stopped
    entry."""
    kf.scheduler_slots(3)
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: ["c1"])
    starts = stub(monkeypatch, Sequenced(decoys=("lure.lab.test",)))
    gate = threading.Event()
    in_setup = threading.Event()
    calls_seen: list[str] = []
    with kf.running() as daemon:
        real = daemon.pump._setup

        def setup(sub: queuestore.Submission) -> Any:
            calls_seen.append(sub.sub_id)
            if len(calls_seen) == 1:
                in_setup.set()
                assert gate.wait(20)
            return real(sub)

        monkeypatch.setattr(daemon.pump, "_setup", setup)
        b = submitted(signed, [call("b0.lab.test", rank=1)], workers=1)["admitted"]
        assert in_setup.wait(10)
        submitted(signed, [call("lure.lab.test", rank=1)], workers=1)
        wait_for(lambda: "lane_stopped" in kinds(), seconds=10, what="the lane stop")
        wait_for(lambda: len(daemon.pump._batches) == 1, seconds=10, what="A to end")
        gate.set()
        wait_for(finished(daemon, 2), seconds=10, what="every call")
    stop = _lane_stop_seq()
    late = [(target, seq) for target, seq in starts.at if seq >= stop]
    rows = by_id(stored())
    assert late == [] and rows[b[0]].state == "refused", (late, rows[b[0]].state)


def test_a_submission_admitted_before_a_lane_stop_and_taken_up_after_its_batch_ends_refuses_the_lane(
        monkeypatch, signed):
    """(f) of the owner decision, admitted before and taken up after: B is admitted while A runs and before A reaches
    a decoy, and is taken up only once A has ended. Its scout call is refused for the lane and its web call runs.
    Failed before its change: b0 ran with the lane open."""
    kf.scheduler_slots(3)
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: ["c1"])
    starts = stub(monkeypatch, Sequenced(gated=("lure.lab.test",), decoys=("lure.lab.test",)))
    let_go = threading.Event()
    with kf.running() as daemon:
        shown: set[str] = set()
        _hidden_until(monkeypatch, daemon, shown, let_go)
        a = submitted(signed, [call("lure.lab.test", rank=1)], workers=1)["admitted"]
        shown.add(by_id(stored())[a[0]].sub_id)
        wait_for(lambda: "lure.lab.test" in starts.targets(), seconds=10, what="the decoy call")
        b = submitted(signed, [call("b0.lab.test", rank=1), call("w0.lab.test", rank=2, lane="web")],
                      workers=1)["admitted"]
        starts.open()
        wait_for(lambda: "lane_stopped" in kinds(), seconds=10, what="the lane stop")
        wait_for(lambda: daemon.pump.running is None, seconds=10, what="A to end")
        let_go.set()
        wait_for(finished(daemon, 3), seconds=10, what="every call")
    rows = by_id(stored())
    assert starts.targets() == ["lure.lab.test", "w0.lab.test"]
    assert [rows[i].state for i in b] == ["refused", "done"]


def test_a_submission_admitted_after_a_lane_stop_is_refused_the_lane_while_the_engagement_runs_on(
        monkeypatch, signed, capsys):
    """(d) and (e) of the owner decision, admitted after the stop: once every batch has ended, a submission admitted
    later still has its scout call refused for the lane, and its web call runs. knight status, with knightd down,
    names the held lane with reason decoy_stop. Failed before its change: b0 ran with the lane open."""
    kf.scheduler_slots(3)
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: ["c1"])
    starts = stub(monkeypatch, Sequenced(decoys=("lure.lab.test",)))
    with kf.running() as daemon:
        _stop_scout(monkeypatch, signed, daemon, starts)
        b = _scout_and_web(signed, daemon, "b", 3)
    rows = by_id(stored())
    assert starts.targets() == ["lure.lab.test", "bw.lab.test"]
    assert [rows[i].state for i in b] == ["refused", "done"]
    from knight import cli
    capsys.readouterr()
    assert cli.main(["status"]) == 0
    assert f"  lanes held: scout ({control.DECOY_STOP})" in capsys.readouterr().out.splitlines()


def test_a_lane_stop_is_held_again_from_the_chain_after_a_restart_of_knightd(monkeypatch, signed):
    """(b) of the owner decision: the lane_stopped entry, with no continue after it, holds the lane in the next
    knightd though its lane flag is gone, and the flag is written again."""
    kf.scheduler_slots(3)
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: ["c1"])
    starts = stub(monkeypatch, Sequenced(decoys=("lure.lab.test",)))
    with kf.running() as daemon:
        _stop_scout(monkeypatch, signed, daemon, starts)
    assert control.read_lanes(ENG).keys() == {"scout"}
    control.lane_path(ENG).unlink()
    with kf.running() as daemon:
        b = _scout_and_web(signed, daemon, "b", 3)
    rows = by_id(stored())
    assert starts.targets() == ["lure.lab.test", "bw.lab.test"]
    assert [rows[i].state for i in b] == ["refused", "done"]
    assert control.read_lanes(ENG).keys() == {"scout"}


def test_a_lane_stop_whose_entry_was_never_written_is_held_after_a_restart_by_its_lane_flag(monkeypatch, signed):
    """(a) and (b) of the owner decision: the lane is held, and its flag written, when the batch tells the pump,
    before the sweep and the lane_stopped entry. A knightd that dies before the entry leaves the flag, which holds the
    lane in the next one."""
    kf.scheduler_slots(3)
    flagged: list[dict[str, str]] = []
    monkeypatch.setattr(audit, "stop_containers",
                        lambda engagement, lane=None: flagged.append(control.read_lanes(engagement)) or ["c1"])
    real = audit.append

    def append(engagement: str, kind: str, *args: Any, **kwargs: Any) -> Any:
        if kind == "lane_stopped":
            raise audit.AuditError("drill: knightd died before the entry")
        return real(engagement, kind, *args, **kwargs)

    monkeypatch.setattr(audit, "append", append)
    starts = stub(monkeypatch, Sequenced(decoys=("lure.lab.test",)))
    with kf.running() as daemon:
        submitted(signed, [call("lure.lab.test", rank=1)], workers=1)
        wait_for(lambda: daemon.pump.running is None and finished(daemon, 1)(), seconds=10, what="the decoy's batch")
    monkeypatch.setattr(audit, "append", real)
    assert [list(f) for f in flagged] == [["scout"]]
    assert "lane_stopped" not in kinds()
    with kf.running() as daemon:
        b = _scout_and_web(signed, daemon, "b", 3)
    rows = by_id(stored())
    assert starts.targets() == ["lure.lab.test", "bw.lab.test"]
    assert [rows[i].state for i in b] == ["refused", "done"]


def test_a_lane_whose_decoy_was_reached_is_held_after_a_restart_with_no_lane_stop_entry_and_no_flag(
        monkeypatch, signed):
    """The lane flag cannot be written, so the hold returns an error, and knightd dies before
    the lane_stopped entry. The decoy call's own outcome entry, which run.py writes once the lane is killed, records
    that the decoy was reached, and the next knightd holds the lane from it. Failed before its change: b0 ran with
    the lane open."""
    kf.scheduler_slots(3)
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: ["c1"])
    real_append, real_write = audit.append, control.write_lanes
    told: list[Exception | None] = []
    real_hold = control.LaneHolds.hold

    def hold(self: control.LaneHolds, engagement: str, lane: str, why: str) -> Exception | None:
        told.append(real_hold(self, engagement, lane, why))
        return told[-1]

    def append(engagement: str, kind: str, *args: Any, **kwargs: Any) -> Any:
        if kind == "lane_stopped":
            raise audit.AuditError("drill: knightd died before the entry")
        return real_append(engagement, kind, *args, **kwargs)

    def write_lanes(engagement: str, lanes: dict[str, str]) -> None:
        raise OSError("drill: the lane flag cannot be written")

    starts = stub(monkeypatch, Sequenced(decoys=("lure.lab.test",)))

    def execute(c: dict[str, Any], *args: Any, **kwargs: Any) -> run.Result:
        # The outcome entry run.py's _record_call writes for a call the gate refused at a decoy, as the stub writes none.
        result = starts(c, *args, **kwargs)
        if result.stop_lane:
            real_append(c["engagement"], "call", {"call_id": kwargs.get("call_id"), "status": result.status,
                                                  "run_id": c["run_id"], "lane": c["lane"], "tool": c["tool"],
                                                  "target": c["target"], "reasons": result.reasons, "decoy": True,
                                                  "lane_stopped": False, "run_stopped": False})
        return result

    monkeypatch.setattr(run, "execute", execute)
    monkeypatch.setattr(control.LaneHolds, "hold", hold)
    monkeypatch.setattr(audit, "append", append)
    monkeypatch.setattr(control, "write_lanes", write_lanes)
    with kf.running() as daemon:
        submitted(signed, [call("lure.lab.test", rank=1)], workers=1)
        wait_for(lambda: daemon.pump.running is None and finished(daemon, 1)(), seconds=10, what="the decoy's batch")
    monkeypatch.setattr(audit, "append", real_append)
    monkeypatch.setattr(control, "write_lanes", real_write)
    assert len(told) == 1 and isinstance(told[0], OSError)
    assert "lane_stopped" not in kinds() and not control.lane_path(ENG).exists()
    assert [e["data"]["lane"] for e in audit.entries(ENG) if e["kind"] == "call" and e["data"].get("decoy")] == ["scout"]
    with kf.running() as daemon:
        b = _scout_and_web(signed, daemon, "b", 3)
    rows = by_id(stored())
    assert starts.targets() == ["lure.lab.test", "bw.lab.test"]
    assert [rows[i].state for i in b] == ["refused", "done"]
    assert control.read_lanes(ENG).keys() == {"scout"}


def test_a_lane_flag_that_cannot_be_written_promises_the_outcome_entry_only_if_the_chain_takes_it():
    """The outcome entry is written after the kill, and a disk too full for the lane flag is too full for it as well."""
    said: list[str] = []
    lanes = types.SimpleNamespace(hold=lambda engagement, lane, why: OSError("no space left"))
    pump.Pump._stop_lane(cast(Any, types.SimpleNamespace(lanes=lanes, _warn=said.append)), ENG, "scout", "a decoy")
    assert len(said) == 1 and said[0].endswith("the decoy call's outcome entry holds it, if the audit chain takes that entry")


@pytest.mark.parametrize("kind", ["call", "osint_query"])
def test_the_chain_holds_the_lane_of_an_outcome_that_reached_a_decoy_until_the_operators_continue(kind):
    """From the chain alone: an outcome entry that records a reached decoy holds its lane, a
    lookup's in the osint lane, as a lane_stopped entry does; an outcome that only follows a stop holds nothing, and
    only the operator's continue clears the hold."""
    # A lookup's entry names no lane: osint.py's lane is the only one it runs in.
    lane, named = ("osint", {}) if kind == "osint_query" else ("scout", {"lane": "scout"})
    reached = {"kind": kind, "data": {**named, "target": "lure.lab.test", "decoy": True}}
    follows = {"kind": kind, "data": {**named, "target": "w.lab.test", "decoy": False, "lane_stopped": True}}
    loop = {"kind": commitsvc.SCHED, "data": {"op": "continue", "client": {"kind": "loop"}}}
    operator = {"kind": commitsvc.SCHED, "data": {"op": "continue", "client": {"kind": "operator"}}}
    assert control.chain_lanes([follows]) == {}
    assert control.chain_lanes([reached, follows]).keys() == {lane}
    assert control.chain_lanes([reached, loop]).keys() == {lane}
    assert control.chain_lanes([reached, operator]) == {}
    assert control.chain_lanes([operator, reached]).keys() == {lane}


def test_the_operators_continue_reopens_a_held_lane_and_its_entry_names_the_lane(monkeypatch, signed):
    """(c) of the owner decision: only the operator's continue reopens the lane. Its sched continue entry names the
    lanes it reopened, the lane flag is gone, and a scout call then runs; a knightd started after it holds nothing."""
    kf.scheduler_slots(3)
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: ["c1"])
    starts = stub(monkeypatch, Sequenced(decoys=("lure.lab.test",)))
    with kf.running() as daemon:
        _stop_scout(monkeypatch, signed, daemon, starts)
        b = _scout_and_web(signed, daemon, "b", 3)
        answer = _operator("continue", presence="terminal")
        assert answer["refused"] == [] and answer["lanes"] == ["scout"]
        assert not control.lane_path(ENG).exists() and daemon.pump.lanes.held(ENG, "scout") is None
        c = _scout_and_web(signed, daemon, "c", 5)
    (cont,) = [e["data"] for e in audit.entries(ENG) if e["kind"] == commitsvc.SCHED and e["data"]["op"] == "continue"]
    assert cont["lanes"] == "scout" and cont["client"]["kind"] == "operator"
    with kf.running() as daemon:
        d = submitted(signed, [call("d0.lab.test", rank=1)], workers=1)["admitted"]
        wait_for(finished(daemon, 6), seconds=10, what="submission d")
    rows = by_id(stored())
    assert [rows[i].state for i in b + c + d] == ["refused", "done", "done", "done", "done"]


def test_a_loop_tokens_continue_is_refused_and_the_lane_stays_held(monkeypatch, signed):
    """(c) of the owner decision: a continue from a loop token is refused verb_not_allowed, and writes nothing; the
    lane stays held, so the next scout call is refused."""
    kf.scheduler_slots(3)
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: ["c1"])
    starts = stub(monkeypatch, Sequenced(decoys=("lure.lab.test",)))
    with kf.running() as daemon:
        _stop_scout(monkeypatch, signed, daemon, starts)
        loop = daemon.tokens.issue("loop")
        before = len(audit.entries(ENG))
        answer = kf.ask({"verb": "continue", "token": loop, "engagement": ENG, "presence": "terminal"},
                        kf.control_path())
        assert [r["reason_code"] for r in answer["refused"]] == ["verb_not_allowed"]
        assert len(audit.entries(ENG)) == before
        b = _scout_and_web(signed, daemon, "b", 3)
    assert control.read_lanes(ENG).keys() == {"scout"}
    rows = by_id(stored())
    assert [rows[i].state for i in b] == ["refused", "done"]


def test_each_go_carries_a_time_read_before_its_check(monkeypatch, signed):
    # "go" names the time the pump read before it checked the hold, so a pause set while the
    # check ran comes after it, and the 5000 call test's "no go at or after the pause" reads the check's own time.
    stub(monkeypatch, Starts(asks=True))
    checked = threading.local()
    real = pump.Pump.held

    def held(self, engagement):
        checked.at = time.monotonic()
        time.sleep(0.001)
        return real(self, engagement)

    monkeypatch.setattr(pump.Pump, "held", held)
    late, goes = [], []

    def note(kind, subject, at):
        if kind == "go":
            goes.append(subject)
            if at > checked.at:
                late.append((subject, at - checked.at))

    with kf.running() as daemon:
        daemon.pump.on_event = note
        submitted(signed, [call(f"{n}.lab.test", rank=n + 1) for n in range(3)], workers=2)
        wait_for(lambda: len(goes) >= 6 and settled(daemon)(), what="three calls let go twice each")
    assert goes and late == [], late


# The pump binds each call a worker takes to that worker thread (observe.bind) once its lease
# succeeds, unbinds it once its result lands, and clears the batch's in-flight files when the batch ends.

INSPECT = "docker image inspect"


class Inspects(Gated):
    """Gated, with each call's whole run named in flight as the docker image inspect, as images._labelled names its
    inspect on the worker thread that took the call."""

    def __call__(self, c: dict[str, Any], *args: Any, **kwargs: Any) -> run.Result:
        with observe.in_flight(INSPECT):
            return super().__call__(c, *args, **kwargs)


class Observed:
    """Every observe.bind and observe.unbind, and every in-flight file written, in order and each with the thread that
    made it; a test adds its own marks (`mark`), such as a row's finish."""

    def __init__(self, monkeypatch) -> None:
        self.lock = threading.Lock()
        self.events: list[tuple[int, str, str | None]] = []
        real_bind, real_unbind, real_write = observe.bind, observe.unbind, paths.replace_volatile

        def bind(call_id: str, engagement: str) -> None:
            self.mark("bind", call_id)
            real_bind(call_id, engagement)

        def unbind() -> None:
            self.mark("unbind", None)
            real_unbind()

        def write(path: Path, data: bytes) -> None:
            # Only the in-flight files: knightd also writes its dead man's switch record (deadman.record_state).
            if path.parent.name == "inflight":
                self.mark("write", path.stem)
            real_write(path, data)

        monkeypatch.setattr(observe, "bind", bind)
        monkeypatch.setattr(observe, "unbind", unbind)
        monkeypatch.setattr(paths, "replace_volatile", write)

    def mark(self, what: str, call_id: str | None) -> None:
        with self.lock:
            self.events.append((threading.get_ident(), what, call_id))

    def threads(self) -> list[list[tuple[str, str | None]]]:
        """Each thread's events, the threads in the order of their first event. Each thread unbinds every call it
        binds before it binds another, writes only the file of the call it has bound, and ends with none bound."""
        with self.lock:
            events = list(self.events)
        seen: dict[int, list[tuple[str, str | None]]] = {}
        for ident, what, call_id in events:
            seen.setdefault(ident, []).append((what, call_id))
        for each in seen.values():
            bound: str | None = None
            for what, call_id in each:
                if what == "bind":
                    assert bound is None, each
                    bound = call_id
                elif what == "unbind":
                    assert bound is not None, each
                    bound = None
                elif what == "write":
                    assert call_id == bound, each
            assert bound is None, each
        return list(seen.values())

    def count(self, what: str) -> int:
        with self.lock:
            return sum(1 for _, done, _ in self.events if done == what)

    def bound(self) -> list[str | None]:
        with self.lock:
            return [call_id for _, what, call_id in self.events if what == "bind"]

    def written(self) -> list[str | None]:
        with self.lock:
            return [call_id for _, what, call_id in self.events if what == "write"]


def inflight() -> list[str]:
    """The names in run/inflight."""
    folder = paths.home() / "run" / "inflight"
    return sorted(p.name for p in folder.iterdir()) if folder.exists() else []


def records() -> list[dict[str, Any]]:
    found = observe.read()
    assert found.skipped == 0
    return found.records


def marked(monkeypatch, observed: Observed, daemon, *names: str) -> None:
    """Marks each call of the commit service named, on the thread that makes it, before it runs."""
    for name in names:
        real = getattr(daemon.commit, name)

        def wrapped(call_id: str, *args: Any, _real: Any = real, _name: str = name) -> Any:
            observed.mark(_name, call_id)
            return _real(call_id, *args)

        monkeypatch.setattr(daemon.commit, name, wrapped)


def test_a_call_a_worker_takes_is_bound_to_its_in_flight_file_until_its_result_lands(monkeypatch, signed):
    """The stub names the inspect in flight while it waits: the file holds the call's queue id, its engagement and
    this knightd's pid and start time, and it is gone once the call ends. The worker binds once the lease is in and
    unbinds only after the row is finished."""
    starts = stub(monkeypatch, Inspects(gated=("a.lab.test",)))
    observed = Observed(monkeypatch)
    with kf.running() as daemon:
        marked(monkeypatch, observed, daemon, "lease", "finish")
        [only] = submitted(signed, [call("a.lab.test", rank=1)], workers=1)["admitted"]
        wait_for(lambda: bool(records()), seconds=10, what="the in-flight record")
        [record] = records()
        assert record == {"v": 2, "call_id": only, "engagement": ENG, "stage": None, "label": INSPECT,
                          "since": record["since"], "pid": os.getpid(), "started": knightd.process_started(os.getpid())}
        assert abs(record["since"] - time.time()) < 60
        assert inflight() == [f"{only}.json"]
        starts.open()
        wait_for(finished(daemon, 1), seconds=10, what="the call to finish")
        wait_for(lambda: daemon.pump.running is None, seconds=10, what="the batch to end")
        assert inflight() == []
    assert observed.threads() == [[("lease", only), ("bind", only), ("write", only), ("finish", only),
                                   ("unbind", None)]]


def test_a_call_handed_back_unbinds_too(monkeypatch, signed):
    """A leased call that waited for its target's slot while a pause landed is handed back (dispatch.HeldBack) and
    put back to queued: its worker unbinds it all the same, and it wrote no file, since no command of it ran."""
    real = sched.decide.decide

    def wider(snapshot: Any, now: float) -> Any:
        # The scheduler allows two calls a target, the dispatcher still one.
        return real(dataclasses.replace(
            snapshot, items=tuple(dataclasses.replace(i, per_target=2) for i in snapshot.items),
            running=tuple(dataclasses.replace(r, per_target=2) for r in snapshot.running)), now)

    monkeypatch.setattr(sched.decide, "decide", wider)
    starts = stub(monkeypatch, Inspects(gated=("x.lab.test",)))
    observed = Observed(monkeypatch)
    with kf.running() as daemon:
        marked(monkeypatch, observed, daemon, "finish", "put_back")
        admitted = submitted(signed, [call("x.lab.test", rank=1), call("x.lab.test", rank=2)], workers=2,
                             per_target=1)["admitted"]
        wait_for(lambda: starts.count == 1, seconds=10, what="a call to start")
        first = starts.ids()[0]
        (other,) = set(admitted) - {first}
        wait_for(lambda: by_id(stored())[other].state == "leased", seconds=10, what="the other call leased")
        assert [r["call_id"] for r in records()] == [first]
        assert _operator("pause")["refused"] == []
        starts.open()
        wait_for(lambda: by_id(stored())[first].state == "done", seconds=10, what="the running call to finish")
        wait_for(settled(daemon), seconds=10, what="no call leased or started")
        assert by_id(stored())[other].state == "queued"
        wait_for(lambda: observed.count("unbind") == 2, seconds=10, what="both calls unbound")
        assert inflight() == []
        threads = observed.threads()
        assert [("bind", other), ("put_back", other), ("unbind", None)] in threads
        assert [("bind", first), ("write", first), ("finish", first), ("unbind", None)] in threads
        assert _operator("continue", presence="terminal")["refused"] == []
        wait_for(finished(daemon, 2), seconds=10, what="the other call after continue")
        wait_for(lambda: daemon.pump.running is None, seconds=10, what="the batch to end")
    bound = observed.bound()
    assert sorted(bound[:2]) == sorted([first, other]) and bound[2:] == [other]
    assert observed.written() == [first, other]
    assert inflight() == []


@pytest.mark.parametrize("dies_in", ["lease", "finish"])
def test_a_batch_leaves_no_in_flight_file_behind_when_a_worker_dies(monkeypatch, signed, dies_in):
    """The worker dies on 2.4's B1 path, the next call's lease raising, or as the finish of the call it ran raises.
    That call's own remove of its file failed, as a remove the file system refuses does, so the file is still there
    when the worker dies: the batch removes it as it ends, held dispatch_failed. The call whose lease raised was never
    bound, and the one whose finish raised was unbound all the same."""
    starts = stub(monkeypatch, Inspects(gated=("a.lab.test",)))
    observed = Observed(monkeypatch)
    real_remove = observe._remove
    refused: list[str] = []

    def remove(call_id: str) -> None:
        if not refused:
            refused.append(call_id)
            return
        real_remove(call_id)

    monkeypatch.setattr(observe, "_remove", remove)
    with kf.running() as daemon:
        real_lease, real_finish = daemon.commit.lease, daemon.commit.finish
        fail: set[str] = set()

        def lease(call_id: str) -> bool:
            if dies_in == "lease" and call_id in fail:
                raise commitsvc.CommitError("the drill's lease fails")
            return real_lease(call_id)

        def finish(call_id: str, *args: Any) -> bool:
            if dies_in == "finish" and call_id in fail:
                raise commitsvc.CommitError("the drill's finish fails")
            return real_finish(call_id, *args)

        monkeypatch.setattr(daemon.commit, "lease", lease)
        monkeypatch.setattr(daemon.commit, "finish", finish)
        # Marked before the drill's finish runs, so a finish that raises is marked too.
        marked(monkeypatch, observed, daemon, "finish")
        admitted = submitted(signed, [call("a.lab.test", rank=1), call("b.lab.test", rank=2)], workers=1)["admitted"]
        fail.add(admitted[1] if dies_in == "lease" else admitted[0])
        wait_for(lambda: bool(records()), seconds=10, what="the in-flight record")
        starts.open()
        wait_for(lambda: daemon.holds.reason(ENG) == pump.DISPATCH_FAILED and daemon.pump.running is None,
                 seconds=10, what="the batch to end held dispatch_failed")
        assert refused == [admitted[0]]
        assert inflight() == []
        assert observed.bound() == [admitted[0]]
        ran = [("bind", admitted[0]), ("write", admitted[0]), ("finish", admitted[0]), ("unbind", None)]
        # A finish that raised is tried again as the batch ends (`_settle`), on the batch's own thread, bound to
        # nothing.
        assert observed.threads() == ([ran] if dies_in == "lease" else [ran, [("finish", admitted[0])]])
    assert starts.ids() == [admitted[0]]


def test_two_workers_of_one_batch_write_two_files(monkeypatch, signed):
    kf.scheduler_slots(4)
    starts = stub(monkeypatch, Inspects(gated=("a.lab.test", "b.lab.test")))
    observed = Observed(monkeypatch)
    with kf.running() as daemon:
        admitted = submitted(signed, [call("a.lab.test", rank=1), call("b.lab.test", rank=2)], workers=2,
                             per_target=1)["admitted"]
        wait_for(lambda: len(records()) == 2, seconds=10, what="two in-flight records")
        found = records()
        assert sorted(r["call_id"] for r in found) == sorted(admitted)
        assert {(r["engagement"], r["label"], r["pid"]) for r in found} == {(ENG, INSPECT, os.getpid())}
        assert inflight() == sorted(f"{i}.json" for i in admitted)
        starts.open()
        wait_for(finished(daemon, 2), seconds=10, what="both calls to finish")
        wait_for(lambda: daemon.pump.running is None, seconds=10, what="the batch to end")
        assert inflight() == []
    threads = observed.threads()
    # One binding a worker: neither thread ever wrote the other's file.
    assert sorted(each[0][1] or "" for each in threads) == sorted(admitted) and len(threads) == 2


def _left_behind() -> list[str]:
    """Files a knightd that died left in run/inflight: a record, a temp file and a name that is no call id."""
    folder = paths.private_dir(paths.home() / "run" / "inflight")
    names = ["0123456789abcdef0123456789abcdef.json", ".tmp-left", "notes.txt"]
    for name in names:
        (folder / name).write_bytes(b"{}")
    return sorted(names)


def test_knightd_start_removes_the_files_a_dead_knightd_left(monkeypatch):
    monkeypatch.setattr(observe, "STARTED", None)
    left = _left_behind()
    assert inflight() == left
    with kf.running():
        assert inflight() == []
        assert observe.STARTED == knightd.process_started(os.getpid()) is not None


def test_a_knightd_refused_the_lock_removes_no_file_of_the_running_one(monkeypatch):
    """The sweep comes once the lock is held, so a second knightd on the same home, which stops at the lock, leaves
    the running one's files in place."""
    monkeypatch.setattr(observe, "STARTED", None)
    with kf.running():
        left = _left_behind()
        with pytest.raises(knightd.Locked):
            knightd.start()
        assert inflight() == left


def test_a_call_refused_for_a_held_lane_is_bound_until_its_refusal_lands_and_writes_no_file(monkeypatch, signed):
    """A scout call taken while a decoy holds the scout lane is leased, bound, refused for the lane and unbound; no
    command of it ran, so it wrote no file. The web call beside it runs and writes its own."""
    kf.scheduler_slots(3)
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: ["c1"])
    starts = stub(monkeypatch, Inspects(decoys=("lure.lab.test",)))
    with kf.running() as daemon:
        _stop_scout(monkeypatch, signed, daemon, starts)
        observed = Observed(monkeypatch)
        marked(monkeypatch, observed, daemon, "finish")
        scout, web = _scout_and_web(signed, daemon, "b", 3)
        wait_for(lambda: daemon.pump.running is None, seconds=10, what="the batch to end")
        assert inflight() == []
    rows = by_id(stored())
    assert [rows[i].state for i in (scout, web)] == ["refused", "done"]
    assert observed.threads() == [[("bind", scout), ("finish", scout), ("unbind", None),
                                   ("bind", web), ("write", web), ("finish", web), ("unbind", None)]]


def test_an_injection_pause_unbinds_every_call_and_leaves_no_in_flight_file(monkeypatch, signed):
    """Three gate refusals pause the run as likely injection; the fourth call is refused for the pause and never runs.
    Every call the batch took is unbound once its result lands, the paused one included, and no file is left."""
    starts = stub(monkeypatch, Inspects(refused=("offscope.lab.test", "excluded.lab.test", "0x0a000001")))
    observed = Observed(monkeypatch)
    batch = [call(target, rank=n + 1) for n, target in enumerate(
        ["offscope.lab.test", "excluded.lab.test", "0x0a000001", "a.lab.test"])]
    with kf.running() as daemon:
        marked(monkeypatch, observed, daemon, "finish")
        admitted = submitted(signed, batch, workers=1)["admitted"]
        wait_for(lambda: daemon.holds.reason(ENG) == pump.INJECTION_SUSPECTED and daemon.pump.running is None,
                 seconds=10, what="the batch to end held injection_suspected")
        assert inflight() == []
    assert starts.ids() == admitted[:3]
    assert observed.written() == admitted[:3]
    [steps] = observed.threads()
    assert [s for s in steps if s[0] != "write"] == [
        step for i in admitted for step in (("bind", i), ("finish", i), ("unbind", None))]


def test_a_batch_that_ends_holding_an_untaken_call_never_binds_it(monkeypatch, signed):
    """Worker B is handed b1 and A's lease of a0 raises before B takes it, so the batch ends
    with b1 handed out and never taken. Neither call is bound and no file is left; after continue both run, each
    bound to its own file."""
    kf.scheduler_slots(4)
    starts = stub(monkeypatch, Inspects())
    b_picked, a_died = threading.Event(), threading.Event()
    order: list[int | None] = []
    lock = threading.Lock()

    def pick(real: Callable[[], int | None]) -> int | None:
        n = real()
        with lock:
            order.append(n)
            second = len(order) == 2
        if second:
            b_picked.set()
            assert a_died.wait(10), "A's worker never died"
        return n

    def on_died(real: Callable[[str], None], why: str) -> None:
        a_died.set()
        real(why)

    _wrapped_hooks(monkeypatch, pick, on_died)
    observed = Observed(monkeypatch)
    with kf.running() as daemon:
        real_lease = daemon.commit.lease

        def lease(call_id: str) -> bool:
            if not b_picked.is_set():
                assert b_picked.wait(10), "B never picked"
                raise commitsvc.CommitError("the drill's lease fails once")
            return real_lease(call_id)

        monkeypatch.setattr(daemon.commit, "lease", lease)
        admitted = submitted(signed, [call("a0.lab.test", rank=1), call("b1.lab.test", rank=2)], workers=2,
                             per_target=1)["admitted"]
        wait_for(lambda: daemon.holds.reason(ENG) == pump.DISPATCH_FAILED and daemon.pump.running is None,
                 seconds=10, what="the batch to end held dispatch_failed")
        assert observed.bound() == [] and inflight() == []
        assert _operator("continue", presence="terminal")["refused"] == []
        wait_for(finished(daemon, 2), seconds=10, what="both calls after continue")
        wait_for(lambda: daemon.pump.running is None, seconds=10, what="the batch to end")
        assert inflight() == []
    assert sorted(observed.bound()) == sorted(admitted)
    assert sorted(observed.written()) == sorted(admitted)
    assert sorted(starts.ids()) == sorted(observed.written())
    observed.threads()


def test_the_pump_is_alive_only_while_its_thread_runs():
    # knightd's dead man's switch pings only on a pass where the pump thread is alive.
    runner = pump.Pump(Queued([]), control.Holds(), sched.Scheduler(1))  # type: ignore[arg-type]
    assert runner.alive is False
    runner.start()
    try:
        assert runner.alive is True
    finally:
        runner.stop()
    assert runner.alive is False


# --- The pump opens each sealed document in memory only ------------------------


def test_a_document_that_does_not_open_holds_the_engagement_and_runs_nothing(monkeypatch, signed, capsys):
    """Failed before its change, as the pump read the stored document as plaintext and ran every call. The card goes
    after admission: the pump holds the engagement payload_unreadable, names the call in knightd's log, runs nothing
    and keeps every row queued and sealed; with the card back, continue takes the calls up as after any pump hold."""
    starts = stub(monkeypatch, Starts())
    card = keystore.writer_card(ENG)
    path = knight_records.keys_dir(ENG) / keystore.CARD
    with kf.running() as daemon:
        assert _operator("pause")["refused"] == []
        admitted = submitted(signed, kf.calls(3), workers=1)["admitted"]
        kept = path.read_bytes()
        path.unlink()
        assert _operator("continue", presence="terminal")["refused"] == []
        wait_for(lambda: daemon.holds.reason(ENG) == "payload_unreadable" or starts.count > 0,
                 what="the pump to hold the engagement")
        time.sleep(0.3)
        assert starts.count == 0, starts.ids()
        assert daemon.holds.reason(ENG) == pump.PAYLOAD_UNREADABLE == "payload_unreadable"
        rows = by_id(stored())
        assert [rows[i].state for i in admitted] == ["queued"] * 3
        for call_id in admitted:
            blob = rows[call_id].payload
            assert blob is not None and blob.startswith(queuestore.SEALED_PREFIX) and b"lab.test" not in blob
            assert json.loads(knight_records.open_payload(card, call_id, blob))["engagement"] == ENG
        err = capsys.readouterr().err
        assert f"({pump.PAYLOAD_UNREADABLE})" in err and admitted[0] in err and "lab.test" not in err, err
        assert audit.CALL_STARTED not in kinds()
        paths.write_private(path, kept)
        assert _operator("continue", presence="terminal")["refused"] == []
        wait_for(finished(daemon, 3), what="the three calls to run once the card is back")
    assert sorted(starts.ids()) == sorted(admitted)


@pytest.mark.parametrize("damage", ["swapped", "not_an_object"])
def test_a_document_that_does_not_open_with_the_card_in_place_holds_the_engagement_and_runs_nothing(
        monkeypatch, signed, capsys, damage):
    """The card stays in place and a stored document is damaged under a pause: two rows' sealed
    blobs swapped with a raw UPDATE, so each opens only as the other call, or one row's blob a sealed document that
    opens to JSON that is not an object. The pump holds the engagement payload_unreadable, names the call in knightd's
    log, never calls run.execute, and keeps every row queued with its blob as the UPDATE left it."""
    starts = stub(monkeypatch, Starts())
    card = keystore.writer_card(ENG)
    with kf.running() as daemon:
        assert _operator("pause")["refused"] == []
        admitted = submitted(signed, kf.calls(3), workers=1)["admitted"]
        blobs = {r.call_id: r.payload for r in stored()}
        if damage == "swapped":
            bad = admitted[0]
            changed = {admitted[0]: blobs[admitted[1]], admitted[1]: blobs[admitted[0]]}
        else:
            bad = admitted[1]
            changed = {bad: knight_records.seal_payload(card, bad, b"[1]")}
        raw = sqlite3.connect(queuestore.queue_path())
        with raw:
            for call_id, blob in changed.items():
                assert raw.execute("UPDATE calls SET payload = ? WHERE call_id = ?", (blob, call_id)).rowcount == 1
        raw.close()
        blobs.update(changed)
        assert _operator("continue", presence="terminal")["refused"] == []
        wait_for(lambda: daemon.holds.reason(ENG) == "payload_unreadable" or starts.count > 0,
                 what="the pump to hold the engagement")
        time.sleep(0.3)
        assert starts.count == 0, starts.ids()
        assert daemon.holds.reason(ENG) == pump.PAYLOAD_UNREADABLE
        rows = by_id(stored())
        assert [(rows[i].state, rows[i].payload) for i in admitted] == [("queued", blobs[i]) for i in admitted]
        err = capsys.readouterr().err
        assert f"({pump.PAYLOAD_UNREADABLE})" in err and f"call {bad} " in err and "lab.test" not in err, err
        assert audit.CALL_STARTED not in kinds()


# --- A call whose approval lapsed in the queue is withdrawn untaken ------------


def approved(target: str, expires: datetime, nonce: str) -> dict[str, Any]:
    """An unranked call carrying its own approval, unsigned, which expires at `expires`: admission reads the expiry,
    the nonce of a call's own approval for its dedup key, and a batch's plan hash and ranks, and verifies none of them,
    and the stubbed run.execute verifies nothing."""
    return {**call(target), "approval": {"nonce": nonce, "expires": expires.strftime(approval.STAMP)}}


def sched_ops(op: str) -> list[dict[str, Any]]:
    return [e["data"] for e in audit.entries(ENG) if e["kind"] == "sched" and e["data"].get("op") == op]


def approval_clock(monkeypatch) -> list[datetime]:
    """The approval clock, `approval._now`, the one approval.verify and the pump read, set a day ahead to the second
    and moved by the test through the list it returns. Admission reads the wall clock, so an expiry it takes as in time
    can have lapsed by this one."""
    at = [datetime.now(UTC).replace(microsecond=0) + timedelta(days=1)]
    monkeypatch.setattr(approval, "_now", lambda: at[0])
    return at


def test_rows_whose_approval_lapsed_before_take_up_are_withdrawn_in_one_record(monkeypatch, signed):
    """Failed before its change, as the pump handed every queued row to the scheduler and the lapsed calls ran. Two
    calls whose approvals lapsed while the engagement was paused, one past its expiry and one inside the margin, are
    withdrawn in one sched withdraw entry before the batch starts: each row refused waiting approval_expired with its
    document dropped, and no dispatch entry names either. The calls beside them run."""
    starts = stub(monkeypatch, Starts())
    now = approval_clock(monkeypatch)[0]
    batch = [approved("a.lab.test", now - timedelta(seconds=1), "n-a"), call("b.lab.test"),
             approved("c.lab.test", now + timedelta(seconds=30), "n-c"),
             approved("d.lab.test", now + timedelta(hours=1), "n-d")]
    with kf.running() as daemon:
        assert _operator("pause")["refused"] == []
        admitted = submitted(signed, batch, workers=1)["admitted"]
        assert _operator("continue", presence="terminal")["refused"] == []
        wait_for(finished(daemon, 4), what="the submission to finish")
        wait_for(lambda: daemon.pump.running is None, what="the batch to end")
    lapsed, ran = [admitted[0], admitted[2]], [admitted[1], admitted[3]]
    assert starts.ids() == ran
    rows = by_id(stored())
    assert [(rows[i].state, rows[i].wait_reason, rows[i].payload) for i in lapsed] == [
        ("refused", pump.APPROVAL_EXPIRED, None)] * 2
    assert [rows[i].state for i in ran] == ["done"] * 2
    assert [(d["reason"], d["count"]) for d in sched_ops("withdraw")] == [("approval_expired", 2)]
    assert [d["call_id"] for d in sched_ops("dispatch")] == ran


def test_an_assignment_whose_approval_lapsed_is_withdrawn_and_frees_its_slot(monkeypatch, signed):
    """Failed before its change, as a call the scheduler assigned after its approval lapsed was leased and run. One
    worker runs a first call while the approval clock passes the expiry of the two calls behind it. The scheduler then
    assigns the first of them: the pump withdraws both in one record and hands neither to a worker, the slot each
    assignment took is freed, and the last call runs. The second, withdrawn before the scheduler assigned it, is only
    freed."""
    starts = stub(monkeypatch, Starts(blocked=("first.lab.test",)))
    at = approval_clock(monkeypatch)
    now = at[0]
    batch = [call("first.lab.test"), approved("a.lab.test", now + timedelta(hours=1), "n-a"),
             approved("b.lab.test", now + timedelta(hours=1), "n-b"), call("last.lab.test")]
    with kf.running() as daemon:
        admitted = submitted(signed, batch, workers=1)["admitted"]
        wait_for(lambda: starts.in_flight() == [admitted[0]], what="the first call to start")
        # The approvals lapse while the first call runs, once the batch has handed every row to the scheduler.
        at[0] = now + timedelta(hours=2)
        starts.release.set()
        wait_for(finished(daemon, 4), what="the submission to finish")
        wait_for(lambda: daemon.pump.running is None, what="the batch to end")
        assert daemon.pump.sched.snapshot().running == ()
        assert daemon.holds.reason(ENG) is None
    assert starts.ids() == [admitted[0], admitted[3]]
    rows = by_id(stored())
    assert [(rows[i].state, rows[i].wait_reason, rows[i].payload) for i in admitted[1:3]] == [
        ("refused", pump.APPROVAL_EXPIRED, None)] * 2
    assert [rows[i].state for i in (admitted[0], admitted[3])] == ["done"] * 2
    withdraws = [e for e in audit.entries(ENG) if e["kind"] == "sched" and e["data"].get("op") == "withdraw"]
    assert [(e["data"]["reason"], e["data"]["count"]) for e in withdraws] == [("approval_expired", 2)]
    # The scheduler assigned each call in turn; the withdraw came after the first lapsed assignment and before the
    # second, which was only freed.
    dispatched = [e for e in audit.entries(ENG) if e["kind"] == "sched" and e["data"].get("op") == "dispatch"]
    assert [e["data"]["call_id"] for e in dispatched] == admitted
    assert dispatched[1]["seq"] < withdraws[0]["seq"] < dispatched[2]["seq"]


def test_a_call_with_more_than_the_margin_left_runs(monkeypatch, signed):
    """A call whose approval has a second more than admission's margin left when its batch takes it up runs as
    today, and so does one with the margin exactly; one with a second less is withdrawn (which failed before the
    change, as it ran)."""
    starts = stub(monkeypatch, Starts())
    now = approval_clock(monkeypatch)[0]
    margin = admission.APPROVAL_MARGIN_SECONDS
    batch = [approved(f"m{n}.lab.test", now + timedelta(seconds=margin + extra), f"n-{n}")
             for n, extra in enumerate((1, 0, -1))]
    with kf.running() as daemon:
        admitted = submitted(signed, batch, workers=1)["admitted"]
        wait_for(finished(daemon, 3), what="the submission to finish")
        wait_for(lambda: daemon.pump.running is None, what="the batch to end")
    assert starts.ids() == admitted[:2]
    rows = by_id(stored())
    assert [(rows[i].state, rows[i].wait_reason) for i in admitted] == [
        ("done", None), ("done", None), ("refused", pump.APPROVAL_EXPIRED)]
    assert [(d["reason"], d["count"]) for d in sched_ops("withdraw")] == [("approval_expired", 1)]


@pytest.mark.parametrize("at_stage", ["take_up", "pick"])
def test_a_withdraw_that_raises_once_runs_no_lapsed_call_and_continue_withdraws_them_in_one_entry(
        monkeypatch, signed, at_stage):
    """The commit service's withdraw raises once: before take-up the engagement is held
    setup_failed and nothing of the batch starts; from pick, once the first call ran and the approvals behind it
    lapsed, it is held dispatch_failed. Either way no lapsed call is leased or run, the lapsed rows stay queued with
    their documents, and no withdraw entry is written. The operator's continue then withdraws both in one entry, and
    the last call runs."""
    starts = stub(monkeypatch, Starts(blocked=("first.lab.test",) if at_stage == "pick" else ()))
    at = approval_clock(monkeypatch)
    now = at[0]
    expires = now + (timedelta(hours=1) if at_stage == "pick" else -timedelta(seconds=1))
    batch = [call("first.lab.test"), approved("a.lab.test", expires, "n-a"), approved("b.lab.test", expires, "n-b"),
             call("last.lab.test")]
    with kf.running() as daemon:
        real = daemon.commit.withdraw
        raised: list[list[str]] = []

        def withdraw(engagement: str, call_ids: Any, reason: str) -> list[str]:
            if not raised:
                raised.append(list(call_ids))
                raise commitsvc.CommitError("the drill's withdraw fails once")
            return real(engagement, call_ids, reason)

        monkeypatch.setattr(daemon.commit, "withdraw", withdraw)
        if at_stage == "take_up":
            assert _operator("pause")["refused"] == []
        admitted = submitted(signed, batch, workers=1)["admitted"]
        lapsed = admitted[1:3]
        blobs = {r.call_id: r.payload for r in stored()}
        if at_stage == "take_up":
            assert _operator("continue", presence="terminal")["refused"] == []
            want = pump.SETUP_FAILED
        else:
            wait_for(lambda: starts.in_flight() == [admitted[0]], what="the first call to start")
            at[0] = now + timedelta(hours=2)
            starts.release.set()
            want = pump.DISPATCH_FAILED
        wait_for(lambda: daemon.holds.reason(ENG) == want, what=f"the pump to hold the engagement {want}")
        wait_for(lambda: daemon.pump.running is None, what="the batch to end")
        time.sleep(0.3)
        assert daemon.holds.reason(ENG) == want
        assert raised == [lapsed]
        assert starts.ids() == ([admitted[0]] if at_stage == "pick" else [])
        rows = by_id(stored())
        assert [(rows[i].state, rows[i].lease_count, rows[i].payload) for i in lapsed] == [
            ("queued", 0, blobs[i]) for i in lapsed]
        assert all(blobs[i] is not None and blobs[i].startswith(queuestore.SEALED_PREFIX) for i in lapsed)
        assert sched_ops("withdraw") == []
        assert _operator("continue", presence="terminal")["refused"] == []
        wait_for(finished(daemon, 4), what="the submission to finish")
        wait_for(lambda: daemon.pump.running is None, what="the batch to end")
    assert sorted(starts.ids()) == sorted([admitted[0], admitted[3]])
    rows = by_id(stored())
    assert [(rows[i].state, rows[i].wait_reason, rows[i].payload) for i in lapsed] == [
        ("refused", pump.APPROVAL_EXPIRED, None)] * 2
    assert [(d["reason"], d["count"]) for d in sched_ops("withdraw")] == [("approval_expired", 2)]


# --- A chain lock held past its wait is no unreadable document -------------------------------------


def test_a_chain_lock_held_past_its_wait_when_the_pump_reads_the_card_holds_nothing_and_the_calls_run_later(
        monkeypatch, signed, capsys):
    """Failed before its change: the pump read every fault under the writer card as an unreadable
    document, so a chain lock another writer held past the wait (audit.LockTimeout) held the engagement
    payload_unreadable until the operator continued it. Now the pump warns, holds nothing and leaves every row queued,
    and takes the submission up again once the lock is free, with no continue."""
    starts = stub(monkeypatch, Starts())
    real = audit.entries
    locked = threading.Event()
    locked.set()
    refused: list[int] = []

    def entries(engagement, *args, **kwargs):
        caller = sys._getframe(1)
        if locked.is_set() and caller.f_globals.get("__name__") == "knight.keystore" \
                and caller.f_code.co_name == "_entries":
            refused.append(1)
            raise audit.LockTimeout("the chain's lock was held past its wait")
        return real(engagement, *args, **kwargs)

    with kf.running() as daemon:
        assert _operator("pause")["refused"] == []
        admitted = submitted(signed, kf.calls(3), workers=1)["admitted"]
        monkeypatch.setattr(audit, "entries", entries)
        assert _operator("continue", presence="terminal")["refused"] == []
        wait_for(lambda: len(refused) >= 2 or daemon.holds.reason(ENG) is not None or starts.count > 0,
                 what="the pump to read the card")
        assert daemon.holds.reason(ENG) is None and starts.count == 0
        assert [r.state for r in stored()] == ["queued"] * 3
        locked.clear()
        wait_for(finished(daemon, 3), what="the three calls to run once the lock is free")
    assert sorted(starts.ids()) == sorted(admitted)
    err = capsys.readouterr().err
    assert pump.PAYLOAD_UNREADABLE not in err and "lock was held past its wait" in err, err


# --- The pump runs at most `slots` batches of a class at once ----------------------------------


def test_the_pump_runs_at_most_slots_batches_at_once_and_every_row_runs_in_turn(monkeypatch, signed):
    """Failed before its change: the pump took up every admitted submission at once, each as a batch on threads of its
    own, so a queue of one-call submissions could reach the process's thread limit. Now `slots` + 3 one-call
    submissions run at most `slots` batches at once, the rest wait queued behind them, and every row runs in turn.
    The count is exact only while every call is blocked. Once they run, a batch whose calls
    are all answered counts in no class while it tears down, so the next submission may be taken up beside it; after
    the release the test asserts only the cap the pump keeps on one engagement's batches whatever they wait on. Before
    this, the test read the same exact count after the release, and it failed with `assert 5 == 2` once the batch's
    teardown in `observe.clear` took 0.6 seconds. knight.toml names the slots here, which
    knightd reads once for its scheduler, and 2 is well under the 32 it takes when the file names none, so this test
    shows the bound knight.toml sets; tests/test_knightd.py keeps no test of its own that the pump's `slots` equals
    the scheduler's."""
    slots = 2
    kf.scheduler_slots(slots)
    targets = [f"h{n}.lab.test" for n in range(slots + 3)]
    starts = stub(monkeypatch, Starts(blocked=tuple(targets)))
    peak: list[int] = []
    begin = pump.Pump._begin

    def counted(self: pump.Pump, *args: Any) -> None:
        begin(self, *args)
        # Only `_begin` adds a batch, so the count read just after each add is the most that ever ran at once.
        with self._lock:
            peak.append(len(self._batches))

    monkeypatch.setattr(pump.Pump, "_begin", counted)
    with kf.running() as daemon:
        admitted = [submitted(signed, [call(t)], workers=1)["admitted"][0] for t in targets]
        wait_for(lambda: starts.count == slots, what="a call in each slot")
        # Room for several polls, in which the pump took up every other submission before the change.
        time.sleep(4 * pump.POLL_SECONDS)
        assert starts.count == slots
        assert len(daemon.pump._batches) == slots and max(peak) == slots, peak
        rows = by_id(stored())
        waiting = [i for i in admitted if rows[i].state == "queued"]
        assert len(waiting) == 3
        assert all(rows[i].wait_reason == queuestore.BEHIND_SUBMISSION for i in waiting)
        starts.release.set()
        wait_for(finished(daemon, slots + 3), what="every submission to run in turn")
    assert max(peak) <= slots * len(queuestore.PRIORITY_CLASSES), peak
    assert sorted(starts.ids()) == sorted(admitted)
    rows = by_id(stored())
    assert all(rows[i].state == "done" and rows[i].lease_count == 1 for i in admitted)


def test_a_batch_thread_that_cannot_start_is_logged_and_its_submission_runs_on_a_later_poll(monkeypatch, signed,
                                                                                             capsys):
    """Failed before its change: the RuntimeError that thread.start() raises at the process's thread limit left
    `_begin` and ended the pump's thread, so `Pump.alive` turned false and no submission ran again before a restart.
    Now run/knightd.log names the submission once, it stays queued, and the pump takes it up again."""
    starts = stub(monkeypatch, Starts())
    start = threading.Thread.start
    refused = threading.Event()
    again = threading.Event()
    go = threading.Event()

    def limited(self: threading.Thread) -> None:
        # Only a batch's thread is refused, once, as the thread limit would; the pump's second try waits for the test.
        if self.name.startswith(f"{pump.THREAD}-"):
            if not refused.is_set():
                refused.set()
                raise RuntimeError("can't start new thread")
            again.set()
            go.wait(30)
        start(self)

    monkeypatch.setattr(threading.Thread, "start", limited)
    with kf.running() as daemon:
        try:
            found = submitted(signed, [call("h.lab.test")], workers=1)
            assert refused.wait(10), "the pump never tried to start the batch"
            wait_for(lambda: again.is_set() or not daemon.pump.alive, seconds=10,
                     what="the pump to try the batch again, or to die")
            assert daemon.pump.alive, "the pump's thread ended on the refused start"
            assert again.is_set()
            assert [r.state for r in stored()] == ["queued"]
        finally:
            go.set()
        wait_for(finished(daemon, 1), what="the call to run on a later poll")
    assert starts.ids() == found["admitted"]
    lines = [line for line in capsys.readouterr().err.splitlines() if found["sub_id"] in line]
    assert len(lines) == 1 and "can't start new thread" in lines[0] and "stays queued" in lines[0], lines


def test_a_better_class_is_taken_up_beside_slots_batches_of_a_worse_one(tmp_path):
    """Deviation from the plan, which bounds the batches at `slots` whatever their class: a P2 submission is taken up
    beside `slots` running P3 batches, so the scheduler still starts its calls first (decide.py), and a P3 one waits.
    The state is set up in a form the base pump also takes, so on base 55325804 the test
    fails on the bound itself, the first look taking up the older P3 `later` beside a full P3 class."""
    base = dataclasses.replace(_submission((tmp_path / "scope.yaml", tmp_path / "scope.pub")), admit_seq=1)
    urgent = dataclasses.replace(base, sub_id="u" * 32)
    later = dataclasses.replace(base, sub_id="l" * 32)
    runner = pump.Pump(Admitted([later, urgent], {urgent.sub_id: "P2"}), control.Holds(),  # type: ignore[arg-type]
                       sched.Scheduler(1))
    assert runner.sched.slots == 1
    with runner._lock:
        runner._batches["p" * 32] = threading.Thread()
        vars(runner).setdefault("_kinds", {})["p" * 32] = (ENG, "P3")
    assert runner.next() == urgent
    with runner._lock:
        runner._batches["q" * 32] = threading.Thread()
        vars(runner).setdefault("_kinds", {})["q" * 32] = (ENG, "P2")
    assert runner.next() is None


def test_batches_of_a_held_engagement_keep_no_other_engagements_submission_waiting(tmp_path):
    """Deviation from the plan: a batch of a held engagement waits for continue and runs no call, so it counts toward
    no bound, and a pause that holds `slots` batches never keeps another engagement's submission out. The
    state is set up in a form the base pump also takes, so on base 55325804 the test fails on the
    bound itself, the first look taking up `other` beside a full P3 class."""
    base = dataclasses.replace(_submission((tmp_path / "scope.yaml", tmp_path / "scope.pub")), admit_seq=1)
    other = dataclasses.replace(base, sub_id="o" * 32, engagement="lab-002")
    holds = control.Holds()
    runner = pump.Pump(Admitted([other]), holds, sched.Scheduler(1))  # type: ignore[arg-type]
    with runner._lock:
        runner._batches["p" * 32] = threading.Thread()
        vars(runner).setdefault("_kinds", {})["p" * 32] = (ENG, "P3")
    assert runner.next() is None
    holds.hold(ENG, "paused")
    assert runner.next() == other


# --- A batch counts toward the bound only while it holds or may take a slot ----------------------
# Each failed before its change: a batch counted while it lived, whatever it waited on.


def _scheduled(runner: pump.Pump, sub: queuestore.Submission, rows: list[tuple[str, str]]) -> list[str]:
    """Note `sub` in `runner` as a batch it took up, then hand the scheduler one call of `sub` for each (target, class)
    in `rows` and note them as `run_submission` notes a batch's calls once the scheduler holds them. Return the call
    ids. The rows go to the scheduler alone, so each holds its document in plaintext, as the pump hands it."""
    ids = [sub.sub_id[:8] + f"{n:024d}" for n in range(len(rows))]
    built = [queuestore.Row(call_id=i, sub_id=sub.sub_id, idx=n, engagement=sub.engagement, run_id="r1", lane="scout",
                            tool="nmap", rank=None, payload=json.dumps(_other(sub.engagement, target, n + 1)).encode(),
                            priority_class=klass, cost=0)
             for n, (i, (target, klass)) in enumerate(zip(ids, rows, strict=True))]
    with runner._lock:
        runner._batches[sub.sub_id] = threading.Thread()
        runner._kinds[sub.sub_id] = (sub.engagement, min(klass for _, klass in rows))
    runner.sched.add(sub, built)
    with runner._lock:
        vars(runner).setdefault("_calls", {})[sub.sub_id] = {r.call_id: r.priority_class for r in built}
    return ids


def test_batches_waiting_on_one_target_keep_no_other_engagements_submission_out_of_a_free_slot(monkeypatch, signed,
                                                                                              tmp_path):
    """Three one-call submissions of one engagement on one target with
    `--per-target` 1, then one of another engagement on another target, under 2 slots. The first runs and the second
    waits on the target in the scheduler; that wait takes no place, so the other engagement's submission is taken up
    before the third and runs in the free slot while the first still holds the target. Before the change the two
    batches filled the class's 2 places and it waited behind every call on the target, one at a time."""
    kf.scheduler_slots(2)
    starts = stub(monkeypatch, Gated(gated=("t.lab.test",)))
    other = _signed_for(tmp_path / "other", "lab-002")
    with kf.running() as daemon:
        first = submitted(signed, [call("t.lab.test")], workers=1, per_target=1)["admitted"]
        wait_for(lambda: starts.in_flight() == first, what="the first call to hold the target")
        second = submitted(signed, [call("t.lab.test")], workers=1, per_target=1)["admitted"]
        wait_for(deferred(second), seconds=10, what="the second submission to wait on the target")
        third = submitted(signed, [call("t.lab.test")], workers=1, per_target=1)["admitted"]
        found = kf.ask(kf.submit(other, [_other("lab-002", "u.lab.test", 1)], kf.operator_token(), workers=1))
        assert found["refused"] == []
        wait_for(lambda: daemon.commit.counts("lab-002")["done"] == 1, seconds=10,
                 what="the other engagement's call to run in the free slot")
        assert starts.in_flight() == first
        starts.open()
        wait_for(finished(daemon, 3), what="every call on the target")
    assert starts.ids() == [*first, *found["admitted"], *second, *third]
    assert starts.peak <= 2


def test_a_batch_parked_beside_a_pausing_batch_keeps_no_other_engagements_submission_out(tmp_path):
    """A batch parked beside one whose run is pausing starts nothing until that
    batch ends, so it takes no place, and another engagement's submission is taken up beside it."""
    base = dataclasses.replace(_submission((tmp_path / "scope.yaml", tmp_path / "scope.pub")), admit_seq=1)
    parked = dataclasses.replace(base, sub_id="k" * 32)
    other = dataclasses.replace(base, sub_id="o" * 32, engagement="lab-002")
    runner = pump.Pump(Admitted([other]), control.Holds(), sched.Scheduler(1))  # type: ignore[arg-type]
    with runner._lock:
        runner._pausing.add((ENG, "z" * 32))
        runner._live[parked.sub_id] = ENG
    runner.sync_held()
    _scheduled(runner, parked, [("a.lab.test", "P3")])
    assert runner.sched.snapshot().running == ()
    assert runner.next() == other


def test_an_engagement_at_its_cap_keeps_its_own_submission_waiting_and_engagements_together_fill_the_bound(tmp_path):
    """Under 2 slots, one batch of an engagement runs on a target and five more wait on it; those five take no place, so
    a submission is taken up into the free slot. Once that engagement's batches number its cap, none more of it is
    taken up, so a long queue on one target never starts a batch, with its threads, for every row. That
    cap is the slots times three, the slots below the bound across engagements, so another
    engagement's submission is still taken up beside the engagement at its cap; once the batches of the engagements
    together fill the bound, a third engagement's submission waits until one of them ends, and a look while the bound
    is reached reads no submission. Failed before the fix change at the second look: the cap was the bound
    itself, so the engagement's older submission was taken up as a seventh batch."""
    base = dataclasses.replace(_submission((tmp_path / "scope.yaml", tmp_path / "scope.pub")), admit_seq=1)
    older = dataclasses.replace(base, sub_id="a" * 32)
    other = dataclasses.replace(base, sub_id="o" * 32, engagement="lab-002")
    third = dataclasses.replace(base, sub_id="t" * 32, engagement="lab-003")
    admitted = Counted([older, other])
    runner = pump.Pump(admitted, control.Holds(), sched.Scheduler(2))  # type: ignore[arg-type]
    for n in range(6):
        _scheduled(runner, dataclasses.replace(base, sub_id=f"{n}" * 32), [("t.lab.test", "P3")])
    assert len(runner.sched.snapshot().running) == 1
    assert runner.next() == other
    # The engagement at its cap takes up nothing more of its own, whatever slots are free.
    admitted.sub_ids.remove(other.sub_id)
    assert runner.next() is None
    # The other engagement's two batches wait on the same target, so the batches under way fill the bound.
    for n in range(2):
        _scheduled(runner, dataclasses.replace(other, sub_id=f"{n + 6}" * 32), [("t.lab.test", "P3")])
    assert len(runner._batches) == runner.sched.slots * len(queuestore.PRIORITY_CLASSES)
    assert len(runner.sched.snapshot().running) == 1
    admitted.sub_ids.append(third.sub_id)
    admitted.subs[third.sub_id] = third
    reads = admitted.reads
    assert runner.next() is None
    assert admitted.reads == reads
    # One of the waiting batches ends, so the bound has room again, and the third engagement goes first.
    with runner._lock:
        for held in (runner._batches, runner._kinds, runner._calls):
            held.pop("7" * 32)
    assert runner.next() == third


def test_one_held_engagement_at_its_cap_leaves_room_in_the_bound_for_another_engagements_submission(tmp_path):
    """Under 2 slots, one engagement queues more one-call submissions on
    one busy target than the bound across engagements. The pump takes them up until a look takes up nothing more, the
    first batch's call holding the target and the others waiting on it, and then the engagement is held, as an
    injection pause a target's output brought about holds it. A submission of another engagement queued then is still
    taken up, since one engagement's cap is the slots below that bound. Failed before its change: one engagement's cap
    was the bound itself, so its held batches alone filled it, and every look returned None until continue or a
    halt."""
    base = dataclasses.replace(_submission((tmp_path / "scope.yaml", tmp_path / "scope.pub")), admit_seq=1)
    slots = 2
    bound = slots * len(queuestore.PRIORITY_CLASSES)
    queue = [dataclasses.replace(base, sub_id=f"{n:02d}" * 16) for n in range(bound + 2)]
    admitted = Admitted(queue)
    holds = control.Holds()
    runner = pump.Pump(admitted, holds, sched.Scheduler(slots))  # type: ignore[arg-type]
    taken: list[str] = []
    while (found := runner.next()) is not None:
        assert len(taken) < bound, taken
        _scheduled(runner, found, [("t.lab.test", "P3")])
        taken.append(found.sub_id)
    assert len(runner.sched.snapshot().running) == 1
    holds.hold(ENG, pump.INJECTION_SUSPECTED)
    runner.sync_held()
    other = dataclasses.replace(base, sub_id="o" * 32, engagement="lab-002")
    admitted.sub_ids.append(other.sub_id)
    admitted.subs[other.sub_id] = other
    assert runner.next() == other
    # The engagement's batches number its cap, the slots below the bound, and the other's batch is the next one.
    assert len(taken) == bound - slots, taken


def test_an_engagement_stalled_on_one_busy_target_at_its_cap_keeps_no_other_engagements_call_out_of_a_free_slot(
        monkeypatch, signed, tmp_path):
    """Under 2 slots, seven one-call submissions of one engagement on one target with `--per-target` 1. The first holds
    the target and five wait on it, so that engagement's batches number its cap, the slots times three, and its
    seventh submission stays queued. The cap is the slots below the bound across engagements, so one call of another
    engagement, on another target, still runs in the free slot while the first holds the target. That the seventh
    stays queued is read after two looks of the pump that took up nothing, once the other engagement's call is done,
    so no assertion rests on a sleep. Failed before the fix change: the cap was the bound itself, so the
    seventh submission was taken up as a seventh batch."""
    kf.scheduler_slots(2)
    starts = stub(monkeypatch, Gated(gated=("t.lab.test",)))
    other = _signed_for(tmp_path / "other", "lab-002")
    taken: list[str] = []
    looks: list[bool] = []
    begin = pump.Pump._begin
    look = pump.Pump._next

    def noted(self: pump.Pump, sub: queuestore.Submission, *args: Any) -> None:
        begin(self, sub, *args)
        taken.append(sub.sub_id)

    def counted(self: pump.Pump) -> tuple[queuestore.Submission, str] | None:
        found = look(self)
        looks.append(found is None)
        return found

    monkeypatch.setattr(pump.Pump, "_begin", noted)
    monkeypatch.setattr(pump.Pump, "_next", counted)
    with kf.running() as daemon:
        try:
            first = submitted(signed, [call("t.lab.test")], workers=1, per_target=1)["admitted"]
            wait_for(lambda: starts.in_flight() == first, what="the first call to hold the target")
            for _ in range(5):
                waiting = submitted(signed, [call("t.lab.test")], workers=1, per_target=1)["admitted"]
                wait_for(deferred(waiting), seconds=10, what="the submission to wait on the target")
            last = submitted(signed, [call("t.lab.test")], workers=1, per_target=1)
            found = kf.ask(kf.submit(other, [_other("lab-002", "u.lab.test", 1)], kf.operator_token(), workers=1))
            assert found["refused"] == []
            wait_for(lambda: daemon.commit.counts("lab-002")["done"] == 1, seconds=10,
                     what="the other engagement's call to run in the free slot")
            mark = len(looks)
            wait_for(lambda: looks[mark:].count(True) >= 2, seconds=10, what="two looks that take up nothing")
            with daemon.pump._lock:
                mine = [e for e, _ in daemon.pump._kinds.values() if e == ENG]
            assert len(mine) == 2 * (len(queuestore.PRIORITY_CLASSES) - 1)
            row = by_id(stored())[last["admitted"][0]]
            assert row.state == "queued" and row.wait_reason == queuestore.BEHIND_SUBMISSION, row
            assert last["sub_id"] not in taken
            assert starts.in_flight() == first
        finally:
            starts.open()
        wait_for(finished(daemon, 7), seconds=60, what="every call on the target")
    assert taken.index(found["sub_id"]) < taken.index(last["sub_id"]), taken
    assert starts.ids()[:2] == [*first, *found["admitted"]]
    assert starts.peak <= 2


def test_the_engagements_are_taken_up_in_turn_the_oldest_of_each_first(monkeypatch, tmp_path):
    """Two submissions of one engagement are queued before one of another. Once the first is
    taken up, the other engagement's turn comes before the first engagement's second submission, and that second one
    comes next, so no engagement waits for another's queue to drain under the bound across engagements. Failed before
    its change: the pump took the oldest submission whatever its engagement, so the second of the first engagement
    went before the other engagement's."""
    base = dataclasses.replace(_submission((tmp_path / "scope.yaml", tmp_path / "scope.pub")), admit_seq=1)
    one, two = (dataclasses.replace(base, sub_id=c * 32) for c in "ab")
    another = dataclasses.replace(base, sub_id="c" * 32, engagement="lab-002")
    runner = pump.Pump(Admitted([one, two, another]), control.Holds(), sched.Scheduler(4))  # type: ignore[arg-type]
    go = threading.Event()
    # Each batch waits for the test, so it stays under way, starting up, while the next look is made.
    monkeypatch.setattr(runner, "_batch", lambda sub: go.wait(30))
    order: list[str] = []
    try:
        for _ in range(3):
            found = runner._next()
            assert found is not None
            runner._begin(*found)
            order.append(found[0].sub_id)
    finally:
        go.set()
        with runner._lock:
            threads = list(runner._batches.values())
        for thread in threads:
            thread.join(10)
    assert order == [one.sub_id, another.sub_id, two.sub_id]


def test_batches_under_way_are_bounded_across_engagements_and_taken_round_robin(monkeypatch, signed, tmp_path):
    """Under 2 slots, two engagements each submit ten one-call submissions on one busy target
    with `--per-target` 1, more than the slots times the four classes. The batches under way across both never number
    more than that, and neither engagement waits for the other's queue to drain: the other engagement's first batch
    is taken up before the first engagement's last, and the first engagement's last before the other's last. Every
    count is read just after the one place a batch is added, so no assertion rests on a sleep. Failed before its
    change: the cap was each engagement's own, so the other engagement took up eight batches of its own beside the
    first's eight, sixteen under way at once. The first engagement's batches fill
    its cap, the slots below the bound, before the other engagement submits."""
    kf.scheduler_slots(2)
    bound = 2 * len(queuestore.PRIORITY_CLASSES)
    starts = stub(monkeypatch, Gated(gated=("t.lab.test",)))
    other = _signed_for(tmp_path / "other", "lab-002")
    peak: list[int] = []
    taken: list[str] = []
    begin = pump.Pump._begin

    def counted(self: pump.Pump, sub: queuestore.Submission, *args: Any) -> None:
        begin(self, sub, *args)
        # Only `_begin` adds a batch, so the count read just after each add is the most ever under way at once.
        with self._lock:
            peak.append(len(self._batches))
        taken.append(sub.engagement)

    monkeypatch.setattr(pump.Pump, "_begin", counted)
    with kf.running() as daemon:
        try:
            first = submitted(signed, [call("t.lab.test")], workers=1, per_target=1)["admitted"]
            wait_for(lambda: starts.in_flight() == first, what="the first call to hold the target")
            for _ in range(9):
                submitted(signed, [call("t.lab.test")], workers=1, per_target=1)
            wait_for(lambda: taken.count(ENG) == bound - 2, what="the first engagement's batches to fill its cap")
            for n in range(10):
                found = kf.ask(kf.submit(other, [_other("lab-002", "t.lab.test", n + 1)], kf.operator_token(),
                                         workers=1, per_target=1))
                assert found["refused"] == [], found["refused"]
            assert starts.in_flight() == first
        finally:
            starts.open()
        wait_for(lambda: finished(daemon, 10)() and sum(daemon.commit.counts("lab-002")[s]
                                                        for s in queuestore.FINAL) == 10,
                 seconds=60, what="every call of both engagements")
    assert max(peak) <= bound, peak
    assert len(taken) == 20, taken
    last = {engagement: len(taken) - 1 - taken[::-1].index(engagement) for engagement in (ENG, "lab-002")}
    assert taken.index("lab-002") < last[ENG] < last["lab-002"], taken
    assert starts.peak <= 2


def test_a_batch_is_counted_in_the_best_class_of_its_calls_not_yet_answered(tmp_path):
    """Under 1 slot, a batch holds one P1 call and one P4 call; once its P1
    call has run, its P4 call holds the slot, so the batch counts in P4 and a P1 submission is taken up beside it.
    Before the change the batch kept the P1 it was taken up with, and the P1 submission waited behind a P4 call."""
    base = dataclasses.replace(_submission((tmp_path / "scope.yaml", tmp_path / "scope.pub")), admit_seq=1)
    mixed = dataclasses.replace(base, sub_id="m" * 32)
    urgent = dataclasses.replace(base, sub_id="u" * 32)
    runner = pump.Pump(Admitted([urgent], {urgent.sub_id: "P1"}), control.Holds(),  # type: ignore[arg-type]
                       sched.Scheduler(1))
    best, worst = _scheduled(runner, mixed, [("a.lab.test", "P1"), ("b.lab.test", "P4")])
    assert runner.next() is None
    assert runner.sched.pick_for(mixed.sub_id, lambda: False) == 0
    runner.sched.took(best)
    runner.sched.finished(best)
    assert [r.call_id for r in runner.sched.snapshot().running] == [worst]
    assert runner.next() == urgent


class Counted(Admitted):
    """Admitted, counting the submissions read by id and the queued rows read for a class."""

    def __init__(self, subs: list[queuestore.Submission], classes: dict[str, str] | None = None) -> None:
        super().__init__(subs, classes)
        self.reads = 0
        self.class_reads = 0

    def submission(self, sub_id: str) -> queuestore.Submission | None:  # type: ignore[override]
        self.reads += 1
        return super().submission(sub_id)

    def queued(self, sub_id: str, limit: int) -> list[queuestore.Row]:
        self.class_reads += 1
        return super().queued(sub_id, limit)


def test_a_submission_whose_known_class_is_full_is_passed_over_without_reading_it(tmp_path):
    """Under 1 slot with a P3 batch starting, two P3 submissions are read once
    each to learn their class; at the next look their class is known and full, so neither is read again. Before the
    change each look read every queued submission before it checked its class."""
    base = dataclasses.replace(_submission((tmp_path / "scope.yaml", tmp_path / "scope.pub")), admit_seq=1)
    first, second = (dataclasses.replace(base, sub_id=c * 32) for c in "ab")
    counted = Counted([first, second])
    runner = pump.Pump(counted, control.Holds(), sched.Scheduler(1))  # type: ignore[arg-type]
    with runner._lock:
        runner._batches["p" * 32] = threading.Thread()
        runner._kinds["p" * 32] = (ENG, "P3")
    assert runner.next() is None
    assert (counted.reads, counted.class_reads) == (2, 2)
    assert runner.next() is None
    assert (counted.reads, counted.class_reads) == (2, 2)


def test_a_look_while_every_class_is_full_reads_no_queued_submission(tmp_path):
    """With a batch of each class under 1 slot, every class is full, so a look
    reads the queued ids and shows them to the scheduler, and reads no submission and no class. Before the change it
    read each queued submission first."""
    base = dataclasses.replace(_submission((tmp_path / "scope.yaml", tmp_path / "scope.pub")), admit_seq=1)
    waiting = dataclasses.replace(base, sub_id="w" * 32)
    counted = Counted([waiting])
    runner = pump.Pump(counted, control.Holds(), sched.Scheduler(1))  # type: ignore[arg-type]
    with runner._lock:
        for n, klass in enumerate(queuestore.PRIORITY_CLASSES):
            runner._batches[f"{n}" * 32] = threading.Thread()
            runner._kinds[f"{n}" * 32] = (ENG, klass)
    assert runner.next() is None
    assert (counted.reads, counted.class_reads) == (0, 0)


# --- A pump that stops on an exception leaves a record for knight status -------------------------


class Unreadable(Queued):
    """A commit service whose list of queued submissions raises `raised`, with text the pump's record must not hold, so
    the pump's loop stops through the read it makes on each poll."""

    def __init__(self, raised: type[BaseException]) -> None:
        super().__init__([])
        self.raised = raised

    def queued_submissions(self) -> list[str]:
        raise self.raised("the queue named canary.lab.test")


@pytest.mark.parametrize(("raised", "reason"), [(RuntimeError, "runtime_error"), (MemoryError, "memory_error"),
                                                (OSError, "os_error"), (KeyError, "exception")])
def test_a_pump_whose_loop_raises_writes_one_stopped_record_naming_its_reason_and_no_text_of_the_error(
        monkeypatch, capsys, raised, reason):
    """Failed before its change: a pump whose `_serve` left by an exception ended its thread and wrote nothing, so
    knight status, which reads only files, still read knightd as running. Now it writes run/pump.json, owner-only,
    with a reason from observe.PUMP_REASONS and this process's pid and start time, and never the error's own text."""
    monkeypatch.setattr(observe, "STARTED", 1234.25)
    died: list[BaseException | None] = []
    monkeypatch.setattr(threading, "excepthook", lambda hooked: died.append(hooked.exc_value))
    runner = pump.Pump(Unreadable(raised), control.Holds(), sched.Scheduler(1))  # type: ignore[arg-type]
    path = paths.home() / "run" / "pump.json"
    runner.start()
    wait_for(lambda: not runner.alive, seconds=10, what="the pump's thread to end")
    runner.stop()
    assert len(died) == 1 and isinstance(died[0], raised)
    raw = path.read_bytes()
    assert json.loads(raw) == {"v": 1, "reason": reason, "pid": os.getpid(), "started": 1234.25}
    assert path.stat().st_mode & 0o777 == 0o600
    assert b"canary" not in raw and b"queue" not in raw
    lines = [line for line in capsys.readouterr().err.splitlines() if "pump" in line]
    assert lines == [f"knightd: warning: the pump stopped ({reason}); knightd takes up no more submissions until it is "
                     "restarted, and knight status says so"], lines


def test_a_pump_that_is_stopped_writes_no_stopped_record():
    runner = pump.Pump(Queued([]), control.Holds(), sched.Scheduler(1))  # type: ignore[arg-type]
    runner.start()
    try:
        assert runner.alive
    finally:
        runner.stop()
    assert not runner.alive
    assert not (paths.home() / "run" / "pump.json").exists()


# --- The pump's notice and error events ---------------------------------------------------


# The lab's target names, none of which an event may hold.
LAB_NAMES = ("juice-shop.lab.test", "lure.lab.test", "decoy.lab.test", "offscope.lab.test", "excluded.lab.test",
             "flip.lab.test", "counter.lab.test")


def _events_of(path: Path) -> list[dict[str, Any]]:
    """The events in the log file at `path`, each checked against the schema and its kind's row."""
    found = [json.loads(line) for line in path.read_bytes().splitlines()] if path.exists() else []
    for event in found:
        events.validate(event)
    return found


def engagement_events(engagement: str = ENG) -> list[dict[str, Any]]:
    return _events_of(paths.home() / "events" / "engagements" / engagement / "events.jsonl")


def mirrored_events(engagement: str = ENG) -> list[dict[str, Any]]:
    """The chain_entry events of the mirror of `engagement`'s chain, a file of its own beside its events."""
    return _events_of(paths.home() / "events" / "engagements" / engagement / "audit.jsonl")


def daemon_events() -> list[dict[str, Any]]:
    return _events_of(paths.home() / "events" / "knightd.jsonl")


def logged_bytes() -> bytes:
    """Every byte of every file of the event log."""
    folder = paths.home() / "events"
    return b"".join(path.read_bytes() for path in sorted(folder.rglob("*")) if path.is_file()) if folder.exists() else b""


def ended(engagement: str = ENG) -> Callable[[], bool]:
    return lambda: any(e["kind"] == "run_ended" for e in engagement_events(engagement))


def test_a_submission_logs_run_started_and_run_ended_to_its_engagement_file(monkeypatch, signed):
    """Failed before its change: the pump logged no event. A batch now logs `run_started` with the calls it runs as it
    hands them to the dispatcher, and `run_ended` with the calls it answered once it has ended, both notice events in
    the engagement's own file with no call id, and nothing of either in knightd's own file."""
    stub(monkeypatch, Starts())
    with kf.running() as daemon:
        submitted(signed, kf.calls(3), workers=1)
        wait_for(finished(daemon, 3), what="the submission to finish")
        wait_for(ended(), what="the run_ended event")
    found = engagement_events()
    assert [(e["kind"], e["category"], e["severity"], e["engagement"], e["call_id"], e["data"]) for e in found] == [
        ("run_started", "notice", events.INFORMATIONAL, ENG, None, {"calls": 3}),
        ("run_ended", "notice", events.INFORMATIONAL, ENG, None, {"calls": 3}),
    ]
    assert not [e for e in daemon_events() if e["kind"] in ("run_started", "run_ended")]


def test_a_live_engagements_event_log_names_no_lab_target(monkeypatch, signed):
    """An event carries ids, kinds, classes and counts, and never a target. A run over every
    lab name, a decoy and two gate refusals among them, leaves no lab name and no `.lab.test` in any file of the event
    log, while its events are there. The engagement's chain is exported before the scan, so the
    chain_entry events of its entries, which name each target, are among what is scanned."""
    stub(monkeypatch, Starts(decoys=("decoy.lab.test",), refused=("offscope.lab.test", "excluded.lab.test")))
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: ["c1"])
    monkeypatch.setattr(eventlog, "SETTLE_SECONDS", 0)
    batch = [call(name, rank=n + 1, lane="web" if name == "decoy.lab.test" else "scout")
             for n, name in enumerate(LAB_NAMES)]
    with kf.running() as daemon:
        submitted(signed, batch, workers=1)
        wait_for(finished(daemon, len(batch)), what="the submission to finish")
        wait_for(ended(), what="the run_ended event")
        chain = audit.entries(ENG)
        while eventlog.export_chain(ENG).more:
            pass
    kinds = [e["kind"] for e in engagement_events()]
    assert set(kinds) == {"run_started", "run_ended"}
    assert kinds.count("run_started") == kinds.count("run_ended") == 1
    assert {e["kind"] for e in mirrored_events()} == {"chain_entry"}
    assert {e["seq"] for e in chain} <= {e["data"]["seq"] for e in mirrored_events()}
    assert any(e["kind"] == "lane_stopped" for e in chain)
    assert any(name in json.dumps(chain) for name in LAB_NAMES)
    raw = logged_bytes()
    assert raw
    for name in LAB_NAMES:
        assert name.encode() not in raw
    assert b".lab.test" not in raw


def _held_events(engagement: str = ENG) -> list[tuple[str, int, Any]]:
    return [(e["category"], e["severity"], e["data"]) for e in engagement_events(engagement)
            if e["kind"] == "engagement_held"]


def test_a_hold_logs_an_error_event_with_the_failure_class_and_reason_code(tmp_path, capsys):
    """Failed before its change: a hold of the pump's own was named in run/knightd.log alone. Each hold the pump places
    now logs one `engagement_held` error event to the engagement's file, with the hold's reason code and its failure
    class from pump.ERROR_CODES: a scope that needs a write, and a decision the scheduler could not record. A hold the
    scheduler's report finds in place already logs nothing more."""
    signed = kf.unpinned_passkey_scope(tmp_path)
    holds = control.Holds()
    runner = pump.Pump(None, holds)  # type: ignore[arg-type]  # _setup never asks the commit service
    assert runner._setup(_submission(signed)) is None
    assert holds.reason(ENG) == pump.SCOPE_UNRECORDED
    assert _held_events() == [("error", events.FAILURE, {"reason_code": "scope_unrecorded", "failure_class": "operator"})]
    runner._unwritten(ENG, "the drill's record was not written")
    runner._log_unwritten()
    assert len(_held_events()) == 1
    holds.release(ENG)
    runner._unwritten(ENG, "the drill's record was not written")
    assert holds.reason(ENG) == pump.SCHED_UNWRITTEN
    runner._log_unwritten()
    assert _held_events()[1:] == [("error", events.FAILURE,
                                   {"reason_code": "sched_unwritten", "failure_class": "infra_transient"})]
    assert not [e for e in daemon_events() if e["kind"] == "engagement_held"]


def test_a_hold_for_a_decision_the_scheduler_could_not_record_is_logged_outside_its_lock(monkeypatch, tmp_path):
    """Failed before its change: the scheduler calls the pump's hook for a decision it could not
    record under its own lock, and the hook wrote the engagement_held event there, a file write that held up every
    thread waiting on the scheduler. The hook now notes the engagement, and the event is written once the scheduler's
    call has returned: by the batch's thread after it, or by the pump's loop on its next pass."""
    holds = control.Holds()
    runner = pump.Pump(RecordsAfterOneFailure(), holds, sched.Scheduler(1))  # type: ignore[arg-type]
    sub = dataclasses.replace(_submission((tmp_path / "scope.yaml", tmp_path / "scope.pub")), sub_id="a" * 32)
    # The row is built sealed, as admission stores it, and opened as the pump hands the scheduler its rows.
    rows = queue_rows.in_memory([queuestore.Row(
        call_id="c" * 32, sub_id=sub.sub_id, idx=0, engagement=ENG, run_id="r1", lane="scout", tool="nmap", rank=None,
        payload=queue_rows.document(ENG, "c" * 32, call("a.lab.test")), priority_class="P3", cost=0)])
    locked: list[tuple[str, bool]] = []
    real = pump.eventlog.emit

    def emit(kind: str, *args: Any, **kwargs: Any) -> bool:
        locked.append((kind, runner.sched._lock.locked()))
        return real(kind, *args, **kwargs)

    monkeypatch.setattr(pump.eventlog, "emit", emit)
    runner.sched.add(sub, rows)
    assert holds.reason(ENG) == pump.SCHED_UNWRITTEN
    assert locked == []
    monkeypatch.setattr(runner, "_next", lambda: None)
    monkeypatch.setattr(runner._stop, "wait", lambda seconds: runner._stop.set())
    runner._serve()
    assert locked == [("engagement_held", False)]
    assert _held_events() == [("error", events.FAILURE,
                               {"reason_code": "sched_unwritten", "failure_class": "infra_transient"})]
    runner._log_unwritten()
    assert len(locked) == 1


def test_an_engagement_held_for_another_reason_keeps_its_first_reason_when_a_record_is_refused_under_a_halt(tmp_path):
    """ The engagement is already held by an operator's pause,
    which the scheduler has not been told of yet, its halt file is on disk, and the scheduler's record of its next
    dispatch is refused. The pause stays its hold's reason, and no sched_unwritten event is noted or logged: the pump
    puts `halted` in place of no other hold. A test owed, which passes on the code it was written for. It fails when
    `placed and` is dropped from the halt branch of pump `_unwritten`, which then puts `halted` in place of the pause."""
    holds = control.Holds()
    recorder = RecordsAfterOneFailure()
    runner = pump.Pump(recorder, holds, sched.Scheduler(1))  # type: ignore[arg-type]
    sub = dataclasses.replace(_submission((tmp_path / "scope.yaml", tmp_path / "scope.pub")), sub_id="a" * 32)
    rows = queue_rows.in_memory([queuestore.Row(
        call_id="c" * 32, sub_id=sub.sub_id, idx=0, engagement=ENG, run_id="r1", lane="scout", tool="nmap", rank=None,
        payload=queue_rows.document(ENG, "c" * 32, call("a.lab.test")), priority_class="P3", cost=0)])
    holds.hold(ENG, control.DEFAULT_REASON)
    _halt(ENG)
    assert audit.halted(ENG)
    runner.sched.add(sub, rows)
    # The scheduler did try to record the dispatch, and that record was refused, so `_unwritten` ran.
    assert recorder.dispatched == [""]
    assert holds.reason(ENG) == control.DEFAULT_REASON
    assert runner._unlogged == []
    runner._log_unwritten()
    assert _held_events() == []
    assert audit.halt_path(ENG).is_file()


def test_an_error_events_reason_code_is_one_of_the_closed_lists_of_pump_error_codes():
    """Failed before its change: an error event's reason_code took any lowercase name, so the rule
    that it is one of pump.ERROR_CODES rested on the emitter alone. events.HOLD_REASONS and events.STOP_REASONS are
    the closed lists engagement_held and pump_stopped take, together the keys of pump.ERROR_CODES, the stop reasons
    observe.PUMP_REASONS; a code of the other kind's list, or of neither, is refused."""
    assert set(pump.ERROR_CODES) == set(events.HOLD_REASONS) | set(events.STOP_REASONS)
    assert not set(events.HOLD_REASONS) & set(events.STOP_REASONS)
    assert tuple(observe.PUMP_REASONS) == events.STOP_REASONS
    assert events.KINDS["engagement_held"].data["reason_code"] == events.Enum(events.HOLD_REASONS)
    assert events.KINDS["pump_stopped"].data["reason_code"] == events.Enum(events.STOP_REASONS)
    for code in events.HOLD_REASONS:
        events.make("engagement_held", "error", events.FAILURE, ENG, None,
                    {"reason_code": code, "failure_class": pump.ERROR_CODES[code]})
    for code in (*events.STOP_REASONS, "made_up_reason"):
        with pytest.raises(events.EventError, match="reason_code"):
            events.make("engagement_held", "error", events.FAILURE, ENG, None,
                        {"reason_code": code, "failure_class": "infra_fatal"})
    for code in (*events.HOLD_REASONS, "made_up_reason"):
        with pytest.raises(events.EventError, match="reason_code"):
            events.make("pump_stopped", "error", events.CRITICAL, None, None,
                        {"reason_code": code, "failure_class": "infra_fatal"})


def test_an_error_event_carries_the_failure_class_and_reason_code():
    """pump.ERROR_CODES is the one map from an error event's reason code to its failure class,
    built from the pump's and observe's constants, each class one of failure.NAMES. Every row logs as its kind:
    a hold reason as `engagement_held` in the engagement's file, a reason of observe.PUMP_REASONS as `pump_stopped` in
    knightd's own."""
    assert pump.ERROR_CODES == {
        pump.SCOPE_INVALID: failure.POLICY, pump.SCOPE_UNRECORDED: failure.OPERATOR, pump.FILE_REFUSED: failure.POLICY,
        pump.SETUP_FAILED: failure.INFRA_FATAL, pump.DISPATCH_FAILED: failure.INFRA_FATAL,
        pump.PAYLOAD_UNREADABLE: failure.INFRA_FATAL, pump.SCHED_UNWRITTEN: failure.INFRA_TRANSIENT,
        **{reason: failure.INFRA_FATAL for reason in observe.PUMP_REASONS}}
    assert len(pump.ERROR_CODES) == 7 + len(observe.PUMP_REASONS)
    for code, klass in pump.ERROR_CODES.items():
        assert klass in failure.NAMES
        if code in observe.PUMP_REASONS:
            assert pump.log_error(code) is True
            assert daemon_events()[-1]["data"] == {"reason_code": code, "failure_class": klass}
        else:
            assert pump.log_error(code, ENG) is True
            assert engagement_events()[-1]["data"] == {"reason_code": code, "failure_class": klass}
    assert len(daemon_events()) == len(observe.PUMP_REASONS) and len(engagement_events()) == 7
    # A hold of no fault of the pump's, the operator's halt and an injection pause among them, logs no error event.
    for code in (pump.HALTED, pump.INJECTION_SUSPECTED, "no_such_reason"):
        assert pump.log_error(code, ENG) is False
    assert len(engagement_events()) == 7


@pytest.mark.parametrize(("raised", "reason"), [(RuntimeError, "runtime_error"), (MemoryError, "memory_error"),
                                                (OSError, "os_error"), (KeyError, "exception")])
def test_a_stopped_pump_logs_pump_stopped_with_a_vocabulary_reason(monkeypatch, raised, reason):
    """Failed before its change: a pump whose loop stopped wrote run/pump.json and logged no event. It now logs one
    `pump_stopped` error event to knightd's own file, critical, with the reason of observe.PUMP_REASONS as its code and
    the class pump.ERROR_CODES gives it, and never the error's text."""
    monkeypatch.setattr(threading, "excepthook", lambda hooked: None)
    runner = pump.Pump(Unreadable(raised), control.Holds(), sched.Scheduler(1))  # type: ignore[arg-type]
    runner.start()
    wait_for(lambda: not runner.alive, seconds=10, what="the pump's thread to end")
    runner.stop()
    found = [e for e in daemon_events() if e["kind"] == "pump_stopped"]
    assert [(e["category"], e["severity"], e["engagement"], e["call_id"], e["data"]) for e in found] == [
        ("error", events.CRITICAL, None, None, {"reason_code": reason, "failure_class": "infra_fatal"})]
    assert b"canary" not in logged_bytes() and b"queue" not in logged_bytes()


def test_the_error_events_hold_no_exception_text_or_target(monkeypatch, signed):
    """A dispatcher that raises with a target and a canary in its text holds the engagement `dispatch_failed`, and the
    error event says the code and class alone: no word of the exception, its type or any target is in the log."""

    def failing(*args: Any, **kwargs: Any) -> dispatch.Results:
        raise RuntimeError("canary-7f3a: juice-shop.lab.test answered lure.lab.test")

    monkeypatch.setattr(dispatch, "execute_many", failing)
    with kf.running() as daemon:
        submitted(signed, [call("juice-shop.lab.test"), call("lure.lab.test")], workers=1)
        wait_for(lambda: daemon.holds.reason(ENG) == pump.DISPATCH_FAILED, what="the pump to hold the engagement")
        wait_for(ended(), what="the run_ended event")
    found = engagement_events()
    assert [e["kind"] for e in found] == ["run_started", "engagement_held", "run_ended"]
    assert found[1]["data"] == {"reason_code": "dispatch_failed", "failure_class": "infra_fatal"}
    assert found[2]["data"] == {"calls": 0}
    raw = logged_bytes()
    for word in (b"canary", b"7f3a", b"RuntimeError", b"answered", b".lab.test"):
        assert word not in raw


def test_a_failed_log_write_does_not_change_a_batch_result(monkeypatch, signed, capsys):
    """A log that cannot be written, here a file where its folder goes, leaves every call to run and land as it
    would, and a hold to be placed as it would, while the run's and the hold's events each fail to be written; knightd
    says once that events could not be written."""
    monkeypatch.setattr(eventlog, "_warned", set())
    tried: list[tuple[str, bool]] = []
    real = eventlog.emit

    def emit(kind: str, *args: Any, **kwargs: Any) -> bool:
        written = real(kind, *args, **kwargs)
        tried.append((kind, written))
        return written

    monkeypatch.setattr(eventlog, "emit", emit)
    starts = stub(monkeypatch, Starts())
    (paths.home() / "events").write_bytes(b"")
    with kf.running() as daemon:
        admitted = submitted(signed, kf.calls(3), workers=1)["admitted"]
        wait_for(finished(daemon, 3), what="the submission to finish")
        wait_for(settled(daemon), what="every call to land")
        wait_for(lambda: ("run_ended", False) in tried, what="the batch to end")
        rows = by_id(stored())
        assert [rows[i].state for i in admitted] == ["done", "done", "done"]
        holds = daemon.holds
        runner = daemon.pump
        runner._hold(_submission(signed), pump.SETUP_FAILED, "the drill holds it")
        assert holds.reason(ENG) == pump.SETUP_FAILED
    assert sorted(starts.ids()) == sorted(admitted)
    assert (paths.home() / "events").read_bytes() == b""
    pumped = [pair for pair in tried if pair[0] in ("run_started", "run_ended", "engagement_held")]
    assert pumped == [("run_started", False), ("run_ended", False), ("engagement_held", False)], tried
    warned = [line for line in capsys.readouterr().err.splitlines() if "event log" in line]
    assert len(warned) == 1 and warned[0].startswith("knightd: warning: an event could not be written"), warned


def _logged_by_thread(monkeypatch) -> list[tuple[str, str]]:
    """Each event the pump logs from here on, with the name of the thread that logged it."""
    logged: list[tuple[str, str]] = []
    emit = pump.eventlog.emit

    def named(kind: str, *args: Any, **kwargs: Any) -> bool:
        logged.append((kind, threading.current_thread().name))
        return emit(kind, *args, **kwargs)

    monkeypatch.setattr(pump.eventlog, "emit", named)
    return logged


@pytest.mark.parametrize("failing", [1, 2], ids=["batch-thread-add", "worker-finished"])
def test_a_sched_unwritten_hold_is_logged_by_the_batch_thread_and_before_run_ended(monkeypatch, signed, failing):
    """Failed before its change: the worker whose `finished` or `pick_for` placed a
    sched_unwritten hold logged its engagement_held event itself, a file write on a dispatch worker. The pump's loop
    is kept from logging here, as it waits in its next read of the queue, so the batch's own drains alone are left:
    the one after `sched.add` logs a hold the first dispatch places while the batch waits on it, and the one before
    run_ended logs a hold a worker's call placed, so it comes before run_ended in the engagement's log."""
    stub(monkeypatch, Starts(seconds=0.2))
    real = audit.append
    dispatched: list[str] = []

    def append(engagement: str, kind: str, data: Any, *args: Any, **kwargs: Any) -> dict[str, Any]:
        if engagement == ENG and kind == commitsvc.SCHED and data.get("op") == "dispatch":
            dispatched.append(data["call_id"])
            if len(dispatched) == failing:
                raise audit.AuditError("the drill's dispatch record fails")
        return real(engagement, kind, data, *args, **kwargs)

    monkeypatch.setattr(audit, "append", append)
    logged = _logged_by_thread(monkeypatch)
    with kf.running() as daemon:
        gate = threading.Event()
        real_next = daemon.pump._next
        taken: list[Any] = []

        def next_one() -> Any:
            if taken:
                assert gate.wait(60), "the test never let the pump's loop go on"
            found = real_next()
            if found is not None:
                taken.append(found)
            return found

        monkeypatch.setattr(daemon.pump, "_next", next_one)
        try:
            submitted(signed, kf.calls(2), workers=1)
            wait_for(lambda: daemon.holds.reason(ENG) == pump.SCHED_UNWRITTEN, what="the hold")
            if failing == 1:
                wait_for(lambda: any(kind == "engagement_held" for kind, _ in logged), seconds=10,
                         what="the hold's event while the batch waits on it")
            # The batch waits on the hold, and the operator's continue lets the rest of it run.
            assert _operator("continue", presence="terminal")["refused"] == []
            wait_for(ended(), what="the run_ended event")
        finally:
            gate.set()
    held = [name for kind, name in logged if kind == "engagement_held"]
    assert len(held) == 1 and held[0].startswith(f"{pump.THREAD}-"), logged
    kinds_logged = [e["kind"] for e in engagement_events() if e["kind"] in ("engagement_held", "run_ended")]
    assert kinds_logged == ["engagement_held", "run_ended"]


# --- A detached brokered lookup keeps its key out of the queue, the journal and the logs -------

# A censys API key: printable ASCII that records.check_key takes, and a word no other byte Knight writes holds, as
# tests/test_osint.py KEY_CANARY is, so finding it anywhere but the broker's standard input is a leak.
KEY_CANARY = b"KNIGHTPUMPCANARY*2f9a/c41e=7db05"
CENSYS_ADDRESS = "198.51.100.7"
OSINT_FIXTURES = Path(__file__).resolve().parent / "fixtures" / "osint"


def _censys_scope(folder: Path) -> tuple[Path, Path]:
    """The lab scope with censys among its osint sources and 198.51.100.0/24 among its
    osint subjects, signed with a throwaway key made in `folder`, and the engagement's
    evidence key made under it, as kf.signed_scope does for the lab scope as it is."""
    path = folder / "lab.yaml"
    doc = yaml.safe_load(kf.EXAMPLE.read_text(encoding="utf-8"))
    doc["scope"]["osint"]["sources"] = [*doc["scope"]["osint"]["sources"], "censys"]
    doc["scope"]["osint"]["subjects"]["ip_ranges"] = ["198.51.100.0/24"]
    path.write_text(yaml.safe_dump(doc), encoding="utf-8")
    private, public = folder / "op.key", folder / "op.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    kf.evidence_key(path, public)
    return path, public


def _censys_reply(run: Any) -> bytes:
    """The fetcher's one JSON line for the host record, as tests/test_osint.py
    `envelope` writes it."""
    body = (OSINT_FIXTURES / "censys_host_example.json").read_bytes()
    line = {
        "question": f"host {CENSYS_ADDRESS}",
        "method": "GET",
        "path": "/",
        "started": "2026-10-16T00:00:00.000000Z",
        "status": 200,
        "request_bytes": 120,
        "response_bytes": len(body),
        "body_b64": base64.b64encode(body).decode(),
    }
    return (json.dumps(line) + "\n").encode()


class _PipedCredential(kbroker.Credential):
    """A launch's credential whose first zero, which the fake makes once its broker
    holds the key, first writes the frame broker.start writes (broker.write_frame)
    into a pipe, and keeps what came out of it: the broker's standard input."""

    __slots__ = ("stdin",)

    def __init__(self, credential: kbroker.Credential, stdin: list[bytes]) -> None:
        super().__init__(credential.key_id, credential.key)
        self.stdin = stdin

    def zero(self) -> None:
        if not self.stdin and any(self.key):
            reader, writer = os.pipe()
            with os.fdopen(reader, "rb") as out, os.fdopen(writer, "wb", 0) as into:
                kbroker.write_frame(into, self.key)
                into.close()
                self.stdin.append(out.read())
        super().zero()


def _broker_stdin(monkeypatch, fake: Any) -> list[bytes]:
    """What each broker the fake starts reads on its standard input."""
    stdin: list[bytes] = []
    real = fake.run

    def run(*args: Any, **kwargs: Any) -> Any:
        launch = kwargs.get("broker")
        if isinstance(launch, kbroker.Launch):
            piped = _PipedCredential(launch.credential, stdin)
            kwargs["broker"] = dataclasses.replace(launch, credential=piped)
        return real(*args, **kwargs)

    monkeypatch.setattr(fake, "run", run)
    return stdin


def _queue_held(when: str) -> list[tuple[str, bytes]]:
    """Every byte queue.db holds now: its files as they lie on the drive, the log and
    its index included, every column of every row of every table, and each call
    document a row still holds, opened as the pump opens it, since a document is
    sealed under the engagement's payload key and no plaintext scan can read it."""
    held = []
    db_path = queuestore.queue_path()
    for path in sorted(db_path.parent.glob(db_path.name + "*")):
        held.append((f"{when}: {path.name}", path.read_bytes()))
    db = sqlite3.connect(db_path.absolute().as_uri() + "?mode=ro", uri=True)
    try:
        names = "SELECT name FROM sqlite_master WHERE type = 'table'"
        for (table,) in db.execute(names).fetchall():
            for n, row in enumerate(db.execute(f'SELECT * FROM "{table}"')):
                for value in row:
                    text = value if isinstance(value, bytes) else str(value).encode()
                    held.append((f"{when}: {table} row {n}", text))
    finally:
        db.close()
    for row in stored():
        if row.payload is not None:
            doc = queue_rows.opened(ENG, row.call_id, row.payload)
            where = f"{when}: the document of {row.call_id}"
            held.append((where, json.dumps(doc).encode()))
    return held


def _journal_held() -> list[tuple[str, bytes]]:
    """Each block and frame of the scheduler's journal, uncompressed, since each is
    written compressed and no plaintext scan can read it."""
    folder = schedjournal.folder()
    return [(p.name, zlib.decompress(p.read_bytes())) for p in sorted(folder.iterdir())]


def test_a_detached_censys_lookup_keeps_its_key_out_of_queue_db_and_the_journal(
    monkeypatch, tmp_path, capfd, caplog
):
    """A censys lookup queued the detached way, through knightd's
    admission, its pump and the dispatcher, on the fake daemon with the gate saying
    yes, ends done with the key added through `knight osint key add` on its broker's
    standard input alone. It is in no queue.db row or file, while the lookup is leased,
    while its fetcher runs and once it is done; in no block or frame of the scheduler's
    journal; in no event log, no plaintext file under the home, no output and no
    logging record. The broker's standard input holding it is what makes each absence
    mean something."""
    caplog.set_level(logging.NOTSET)
    signed = _censys_scope(tmp_path)
    doc = scope.verify(signed[0], signed[1], read_only=True)
    key_id = osint.add_key(ENG, "censys", KEY_CANARY, doc)
    fake = _real_lanes(monkeypatch)
    fake.answers["censys.host"] = _censys_reply
    fake.broker_report = kbroker.Report(
        requests=1, refused={}, complete=True, unstopped=False
    )
    monkeypatch.setattr(
        "knight.images.ensure", lambda name, root=None, **_: f"knight-{name}:test"
    )
    stdin = _broker_stdin(monkeypatch, fake)
    held: list[tuple[str, bytes]] = []
    lookup = {
        "engagement": ENG,
        "run_id": "r1",
        "lane": "osint",
        "tool": "censys",
        "subject_kind": "ip_range",
        "subject": CENSYS_ADDRESS,
    }
    with kf.running() as daemon:
        real_lease = daemon.commit.lease

        def lease(call_id: str) -> bool:
            took = real_lease(call_id)
            held.extend(_queue_held("leased"))
            return took

        monkeypatch.setattr(daemon.commit, "lease", lease)
        fake.on_tool = lambda r: held.extend(_queue_held("fetching"))
        (call_id,) = submitted(signed, [lookup], workers=1)["admitted"]
        wait_for(
            lambda: by_id(stored())[call_id].state in queuestore.FINAL,
            what="the lookup to end",
        )
    held.extend(_queue_held("done"))
    canary = KEY_CANARY.decode()
    # The key is in none of the queue's bytes, its rows or the lookup's document, which
    # the queue held while the lookup was leased and while it fetched.
    for where, data in held:
        assert KEY_CANARY not in data, where
    documents = [where for where, _ in held if "the document of" in where]
    assert any(w.startswith("leased") for w in documents), documents
    assert any(w.startswith("fetching") for w in documents), documents
    # The scheduler journal recorded the lookup's ticks, and the key in none of them.
    journal = _journal_held()
    names = [name for name, _ in journal]
    assert any(n.endswith(schedjournal.FRAME) for n in names), names
    assert any(n.endswith(schedjournal.BLOCK) for n in names), names
    for name, data in journal:
        assert KEY_CANARY not in data, name
    row = by_id(stored())[call_id]
    assert row.state == "done" and row.payload is None, row.state
    # The key reached the broker, in the one frame broker.start writes, and the chain
    # names its id and the broker's count.
    assert stdin == [struct.pack(">I", len(KEY_CANARY)) + KEY_CANARY]
    ((ran,),) = [[r for r in fake.tools if r.broker_spec is not None]]
    assert ran.broker_key == KEY_CANARY and ran.broker_spec.key_id == key_id
    chain = audit.entries(ENG)
    (start,) = [e["data"] for e in chain if e["kind"] == audit.CALL_STARTED]
    assert start["key_id"] == key_id and start["call_id"] == call_id
    queries = [e["data"] for e in chain if e["kind"] == osint.QUERY]
    assert [q["broker_requests"] for q in queries] == [1], queries
    # No event log, and no file under the home in plaintext, holds it.
    logs = [p for p in (paths.home() / "events").rglob("*") if p.is_file()]
    assert logs
    for path in logs:
        assert KEY_CANARY not in path.read_bytes(), path
    for path in paths.home().rglob("*"):
        if path.is_file() and not path.is_symlink():
            assert KEY_CANARY not in path.read_bytes(), path
    out, err = capfd.readouterr()
    assert canary not in out + err
    # No logging record holds it, in its message, its arguments or its traceback, as
    # tests/test_osint.py reads them.
    for rec in caplog.records:
        assert canary not in rec.getMessage() and canary not in repr(rec.args), rec
        assert canary not in repr(rec.msg) and canary not in str(rec.exc_text), rec
        assert canary not in repr(rec.exc_info), rec
    assert canary not in caplog.text


def test_a_death_told_after_the_batch_ended_marks_no_later_batch(monkeypatch, signed):
    # A worker settle gave up on can die after its batch's finally ran; the pump's dead hook then
    # added the batch to _pausing after the finally had cleared it, holding every later batch of the engagement. Failed
    # before the fix: _pausing kept the late mark.
    kf.scheduler_slots(4)
    stub(monkeypatch, Starts())
    hooks: list = []
    real = dispatch.execute_many

    def execute_many(*args: Any, **kwargs: Any) -> Any:
        hooks.append(kwargs["on_died"])
        return real(*args, **kwargs)

    monkeypatch.setattr(dispatch, "execute_many", execute_many)
    with kf.running() as daemon:
        submitted(signed, [call("a0.lab.test", rank=1)], workers=1, per_target=1)
        wait_for(lambda: bool(hooks) and daemon.pump.running is None and not daemon.pump._live, seconds=10, what="the batch to end")
        hooks[0]("a worker raised SchedError")
        assert daemon.pump._pausing == set()
