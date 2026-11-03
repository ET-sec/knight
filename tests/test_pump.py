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

import dataclasses
import json
import shutil
import threading
import time
from collections.abc import Callable
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

import knightd_fixtures as kf
from knight import admission, audit, commitsvc, control, credential, dispatch, passkey, paths, pump, queuestore, run, scope
from knightd_fixtures import short_home  # noqa: F401 - a fixture

pytestmark = pytest.mark.usefixtures("threads_end_with_their_test", "short_home")

ENG = kf.ENGAGEMENT


class Starts:
    """Stands in for run.execute: notes when each call starts, in this process's monotonic clock, under which call id,
    and answers each as the gate would. `decoys` are refused with the gate's stop_lane, `refused` as out of scope by
    the gate, and a call whose target is in `blocked` waits for `release` first."""

    def __init__(self, seconds: float = 0.0, decoys: tuple[str, ...] = (), refused: tuple[str, ...] = (),
                 blocked: tuple[str, ...] = ()) -> None:
        self.seconds = seconds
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


def test_pause_stops_new_starts_within_one_second_during_a_5000_call_submission(monkeypatch, signed):
    """Exit clause 3. The bound is measured in this process's monotonic clock from the moment knightd sets the
    engagement's hold, which the pause does before it answers, to the last call the stub sees start. A worker that took
    its call before the hold may still start it; each worker takes at most one, so at most `workers` calls start after
    the hold, and none more than the exit clause's one second after it. No margin is added to that second: what may
    fall inside it is one lease through the commit thread per worker."""
    paths.private_dir(paths.home())
    (paths.home() / "knight.toml").write_text("[queue]\ncap = 10000\n", encoding="utf-8")
    starts = stub(monkeypatch, Starts(seconds=0.002))
    held_at: list[float] = []
    hold = control.Holds.hold

    def stamped(self, engagement: str, reason: str) -> None:
        if engagement == ENG:
            held_at.append(time.monotonic())
        hold(self, engagement, reason)

    monkeypatch.setattr(control.Holds, "hold", stamped)
    workers = 4
    with kf.running() as daemon:
        admitted = submitted(signed, kf.calls(5000), workers=workers)["admitted"]
        wait_for(lambda: starts.count >= 20, what="the submission to be dispatching")
        found = kf.ask({"verb": "pause", "token": kf.operator_token(), "engagement": ENG}, kf.control_path(), 10)
        answered = time.monotonic()
        assert found["refused"] == [] and found["paused"] is True
        assert held_at, "the pause never held the engagement"
        paused_at = held_at[0]
        assert paused_at <= answered
        wait_for(settled(daemon), what="the calls taken before the pause to finish")
        # Watch past the bound, so a start late by more than a second would be seen.
        time.sleep(max(0.0, paused_at + 1.5 - time.monotonic()))
        seen = starts.count
        with starts.lock:
            after = [at - paused_at for at, _, _ in starts.seen if at > paused_at]
        assert all(late <= 1.0 for late in after), f"calls started {sorted(after)} seconds after the pause"
        assert len(after) <= workers, f"{len(after)} calls started after the pause, with {workers} workers"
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
    # A call a worker took and that waited for its target's slot past the pause went back with its one lease.
    assert all(r.lease_count <= 1 for r in queued) and sum(r.lease_count for r in queued) <= workers
    assert set(starts.ids()) == {r.call_id for r in rows if r.state == "done"}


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


def test_submissions_run_one_at_a_time(monkeypatch, signed):
    starts = stub(monkeypatch, Starts(seconds=0.01, blocked=("a0.lab.test",)))
    first = [call(f"a{n}.lab.test", rank=n + 1) for n in range(4)]
    second = [call(f"b{n}.lab.test", rank=n + 1) for n in range(4)]
    with kf.running() as daemon:
        older = submitted(signed, first, workers=2, per_target=1)["admitted"]
        wait_for(lambda: "a0.lab.test" in starts.targets(), what="the first submission to start")
        newer = submitted(signed, second, workers=2, per_target=1)["admitted"]
        # The first submission still runs, so every row of the second waits behind it.
        rows = by_id(stored())
        assert [(rows[i].state, rows[i].wait_reason) for i in newer] == [("queued", "behind_submission")] * 4
        assert all(rows[i].wait_reason is None for i in older)
        # Nothing of the second starts while the first holds a call open.
        time.sleep(0.3)
        assert not any(t.startswith("b") for t in starts.targets())
        starts.release.set()
        wait_for(finished(daemon, 8), what="both submissions to finish")
    ids = starts.ids()
    assert set(ids) == set(older) | set(newer)
    # Every call of the older submission starts before any call of the newer one.
    assert max(ids.index(i) for i in older) < min(ids.index(i) for i in newer)
    rows = by_id(stored())
    assert all(rows[i].state == "done" and rows[i].wait_reason is None for i in older + newer)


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


# --- A call taken and still waiting to start goes back to queued when its engagement is held ---------
# Each failed before its change: the waiting call started once its slot freed, or ran into the halt and was refused.


def test_a_pause_stops_a_call_waiting_for_its_targets_slot_and_puts_it_back_queued(monkeypatch, signed):
    starts = stub(monkeypatch, Starts(blocked=("x.lab.test",)))
    # Two calls to one target, one slot per target, two workers: the second is leased and waits on the slot.
    batch = [call("x.lab.test", rank=1), call("x.lab.test", rank=2)]
    with kf.running() as daemon:
        admitted = submitted(signed, batch, workers=2, per_target=1)["admitted"]
        wait_for(lambda: starts.count == 1 and daemon.commit.counts(ENG)["leased"] == 2, what="both calls leased")
        time.sleep(0.2)
        found = kf.ask({"verb": "pause", "token": kf.operator_token(), "engagement": ENG}, kf.control_path(), 10)
        assert found["refused"] == []
        starts.release.set()
        wait_for(settled(daemon), what="the first call to finish and the second to go back")
        time.sleep(0.5)
        assert starts.ids() == [admitted[0]]
        rows = by_id(stored())
        assert rows[admitted[0]].state == "done"
        second = rows[admitted[1]]
        # Queued again with its call document, never finished as refused; its one lease is counted.
        assert (second.state, second.lease_count, second.epoch) == ("queued", 1, None)
        assert second.payload is not None
        assert daemon.holds.held(ENG)
        # Continue runs it.
        answer = kf.ask({"verb": "continue", "token": kf.operator_token(), "engagement": ENG, "presence": "terminal"},
                        kf.control_path())
        assert answer["refused"] == []
        wait_for(finished(daemon, 2), what="the second call to run after continue")
    assert starts.ids() == admitted


def test_a_stopping_knightd_puts_a_call_waiting_for_its_slot_back_queued(monkeypatch, signed):
    starts = stub(monkeypatch, Starts(blocked=("x.lab.test",)))
    batch = [call("x.lab.test", rank=1), call("x.lab.test", rank=2)]
    with kf.running() as daemon:
        admitted = submitted(signed, batch, workers=2, per_target=1)["admitted"]
        wait_for(lambda: starts.count == 1 and daemon.commit.counts(ENG)["leased"] == 2, what="both calls leased")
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
    """The lab scope for `engagement`, signed with a throwaway key made in `folder`."""
    folder.mkdir()
    path = folder / "lab.yaml"
    path.write_text(kf.EXAMPLE.read_text(encoding="utf-8").replace(f"engagement: {ENG}", f"engagement: {engagement}"),
                    encoding="utf-8")
    private, public = folder / "op.key", folder / "op.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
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
    second = [call("b.lab.test", rank=1, run_id="r2"), call("c.lab.test", rank=2, run_id="r2")]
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


def _halt(engagement: str) -> None:
    path = audit.halt_path(engagement)
    paths.private_dir(path.parent)
    path.write_text(json.dumps({"engagement": engagement, "halted": True}))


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
        _halt("lab-002")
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
        _halt(ENG)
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
