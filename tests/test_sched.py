"""The scheduler: it holds every admitted call's scheduling fields, asks decide() on each event and hands each batch
worker the call it may start.

Nothing here runs a call or opens the queue. Rows are built as admission builds them, with each call document as its
payload, and the scheduler's clock is a number the test moves. A worker is a thread that asks `pick_for`; no test
waits more than one second for one.
"""

from __future__ import annotations

import dataclasses
import json
import secrets
import threading
import time
from collections.abc import Callable
from typing import Any

import pytest

from knight import admission, dispatch, sched
from knight.decide import Credits
from knight.queuestore import Row, Submission

WAIT = 1.0


class Clock:
    def __init__(self) -> None:
        self.now = 1_000.0

    def __call__(self) -> float:
        return self.now


def submission(engagement: str = "eng-a", workers: int = 4, per_target: int = 1) -> Submission:
    return Submission(sub_id=secrets.token_hex(8), engagement=engagement, run_ids=("r1",), scope_path="/scope.yaml",
                      pub_path="/scope.pub", batch_path=None, workers=workers, per_target=per_target,
                      client_kind="operator", payload_sha256="0" * 64, admitted_at="2026-11-03T00:00:00+00:00")


def call(target: str, rank: Any = None, lane: str = "recon", tool: str = "nmap") -> dict[str, Any]:
    doc: dict[str, Any] = {"lane": lane, "tool": tool, "target": target, "run_id": "r1"}
    if rank is not None:
        doc["rank"] = rank
    return doc


def rows(sub: Submission, calls: list[dict[str, Any]], cls: str | list[str] = "P3",
         cost: int | list[int] = 0) -> list[Row]:
    classes = cls if isinstance(cls, list) else [cls] * len(calls)
    costs = cost if isinstance(cost, list) else [cost] * len(calls)
    return [Row(call_id=secrets.token_hex(16), sub_id=sub.sub_id, idx=i, engagement=sub.engagement, run_id="r1",
                lane=str(c.get("lane", "")), tool=str(c.get("tool", "")), rank=None,
                payload=json.dumps(c).encode(), priority_class=classes[i], cost=costs[i])
            for i, c in enumerate(calls)]


def now(scheduler: sched.Scheduler, sub: Submission) -> int | None:
    """The call the scheduler has for `sub` at once, or None: a pick that gives up at its first poll."""
    return scheduler.pick_for(sub.sub_id, lambda: True)


class Worker(threading.Thread):
    """One batch worker asking for its submission's next call until it gets one or is told to give up."""

    def __init__(self, scheduler: sched.Scheduler, sub: Submission) -> None:
        super().__init__(daemon=True)
        self.scheduler, self.sub = scheduler, sub
        self.stop = threading.Event()
        self.polls = 0
        self.got: int | None = None

    def give_up(self) -> bool:
        self.polls += 1
        return self.stop.is_set()

    def run(self) -> None:
        self.got = self.scheduler.pick_for(self.sub.sub_id, self.give_up)


def blocked(worker: Worker) -> bool:
    worker.join(0.3)
    return worker.is_alive()


def answered(worker: Worker) -> int | None:
    worker.join(WAIT)
    assert not worker.is_alive(), "the worker was never answered"
    return worker.got


@pytest.fixture
def clock() -> Clock:
    return Clock()


def test_two_submissions_share_the_slots_in_decide_order(clock):
    scheduler = sched.Scheduler(3, clock)
    planned = submission("eng-a")
    planned_rows = rows(planned, [call("h1.test", 1), call("h2.test", 2), call("h3.test", 3)], cls="P3")
    interactive = submission("eng-b")
    interactive_rows = rows(interactive, [call("h4.test"), call("h5.test")], cls="P2")
    scheduler.add(planned, planned_rows)
    # Admitted first, the planned calls take the free slots before the interactive submission is known.
    scheduler.add(interactive, interactive_rows)
    assert [now(scheduler, planned), now(scheduler, planned), now(scheduler, planned)] == [0, 1, 2]
    assert now(scheduler, interactive) is None
    scheduler.finished(planned_rows[2].call_id)
    scheduler.finished(planned_rows[1].call_id)
    # The freed slots go to the class decide() puts first, in its order, and no more calls run than the slots.
    assert [now(scheduler, interactive), now(scheduler, interactive)] == [0, 1]
    assert len(scheduler.snapshot().running) == 3

    shared = sched.Scheduler(3, clock)
    shared.set_held({"eng-a", "eng-b"})
    shared.add(planned, planned_rows)
    shared.add(interactive, interactive_rows)
    shared.set_held(())
    # Known together, decide() starts the P2 calls first and the best ranked P3 call after them.
    assert [now(shared, interactive), now(shared, interactive), now(shared, planned)] == [0, 1, 0]
    assert now(shared, planned) is None
    assert [d.reason for d in shared.decision().defers] == ["capacity", "capacity"]


def test_a_worker_blocks_until_its_submission_has_a_call_decide_would_start(clock):
    scheduler = sched.Scheduler(4, clock)
    first, second = submission("eng-a"), submission("eng-b")
    first_rows = rows(first, [call("host-a.test", 1)])
    # The same target under another name form: one key, so one slot at per_target 1, across both submissions.
    second_rows = rows(second, [call("HOST-A.test.", 1), call("host-b.test", 2)])
    scheduler.add(first, first_rows)
    scheduler.add(second, second_rows)
    assert now(scheduler, first) == 0
    assert now(scheduler, second) == 1
    worker = Worker(scheduler, second)
    worker.start()
    try:
        assert blocked(worker)
        assert [(d.call_id, d.reason) for d in scheduler.decision().defers] == [(second_rows[0].call_id,
                                                                                  "target_slot_busy")]
        scheduler.took(first_rows[0].call_id)
        assert blocked(worker)
        scheduler.finished(first_rows[0].call_id)
        assert answered(worker) == 0
    finally:
        worker.stop.set()


def test_pick_returns_none_when_the_submission_has_no_waiting_call_left_or_give_up_is_true(clock):
    scheduler = sched.Scheduler(1, clock)
    busy, waiting = submission("eng-a"), submission("eng-b")
    busy_rows = rows(busy, [call("h1.test", 1)])
    waiting_rows = rows(waiting, [call("h2.test", 1)])
    scheduler.add(busy, busy_rows)
    scheduler.add(waiting, waiting_rows)
    assert now(scheduler, busy) == 0
    # Its one call runs, so the submission has no waiting call left: its next worker takes no more, and never waits.
    lone = Worker(scheduler, busy)
    lone.start()
    assert answered(lone) is None
    assert lone.polls == 0
    # A submission the scheduler does not hold has nothing to give.
    assert scheduler.pick_for("0" * 16, lambda: False) is None
    worker = Worker(scheduler, waiting)
    worker.start()
    assert blocked(worker)
    worker.stop.set()
    assert answered(worker) is None
    assert worker.polls >= 2
    # The call it gave up on is still waiting in its place, and is started once a slot is free.
    assert [i.call_id for i in scheduler.snapshot().items] == [waiting_rows[0].call_id]
    scheduler.finished(busy_rows[0].call_id)
    assert now(scheduler, waiting) == 0


def test_a_held_engagement_gets_no_assignment_and_another_engagement_does(clock):
    scheduler = sched.Scheduler(4, clock)
    paused, other = submission("eng-a"), submission("eng-b")
    scheduler.set_held({"eng-a"})
    scheduler.add(paused, rows(paused, [call("h1.test", 1), call("h2.test", 2)]))
    scheduler.add(other, rows(other, [call("h3.test", 1)]))
    assert now(scheduler, paused) is None
    assert now(scheduler, other) == 0
    assert [d.reason for d in scheduler.decision().defers] == ["held", "held"]
    worker = Worker(scheduler, paused)
    worker.start()
    try:
        assert blocked(worker)
        scheduler.set_held(set())
        assert answered(worker) == 0
        # An assignment not yet handed to a worker goes back when its engagement is held, and keeps its place.
        scheduler.set_held(["eng-a"])
        assert now(scheduler, paused) is None
        assert len(scheduler.snapshot().items) == 1
        assert len(scheduler.snapshot().running) == 2
        scheduler.set_held([])
        assert now(scheduler, paused) == 1
    finally:
        worker.stop.set()


def test_an_assignment_given_back_keeps_its_place_and_is_offered_again(clock):
    scheduler = sched.Scheduler(1, clock)
    sub = submission()
    # Unranked, so only their enqueue order puts them in order.
    sub_rows = rows(sub, [call("h1.test"), call("h2.test"), call("h3.test")])
    scheduler.add(sub, sub_rows)
    assert now(scheduler, sub) == 0
    scheduler.gave_back(sub_rows[0].call_id)
    (start,) = scheduler.decision().starts
    assert (start.call_id, start.runner_up) == (sub_rows[0].call_id, sub_rows[1].call_id)
    assert now(scheduler, sub) == 0
    # A taken call handed back, as a call the dispatcher hands back not run, goes back to its place too.
    scheduler.took(sub_rows[0].call_id)
    scheduler.gave_back(sub_rows[0].call_id)
    assert now(scheduler, sub) == 0
    scheduler.took(sub_rows[0].call_id)
    scheduler.finished(sub_rows[0].call_id)
    assert now(scheduler, sub) == 1
    assert scheduler.snapshot().running[0].call_id == sub_rows[1].call_id


def test_slots_default_toml_range_and_unknown_key(tmp_path):
    path = tmp_path / "knight.toml"
    assert sched.configured_slots(path) == dispatch.MAX_WORKERS
    path.write_text("[queue]\ncap = 10\n")
    assert sched.configured_slots(path) == dispatch.MAX_WORKERS
    path.write_text("[scheduler]\n")
    assert sched.configured_slots(path) == dispatch.MAX_WORKERS
    for value in (1, 7, dispatch.MAX_WORKERS):
        path.write_text(f"[scheduler]\nslots = {value}\n")
        assert sched.configured_slots(path) == value
    for value in ("0", str(dispatch.MAX_WORKERS + 1), "-1", '"4"', "true", "4.0"):
        path.write_text(f"[scheduler]\nslots = {value}\n")
        with pytest.raises(sched.SchedError, match=f"{path}.*whole number from 1 to {dispatch.MAX_WORKERS}"):
            sched.configured_slots(path)
    path.write_text("[scheduler]\nslots = 4\nslot = 4\n")
    with pytest.raises(sched.SchedError, match=f"{path}.*unknown keys \\['slot'\\]"):
        sched.configured_slots(path)
    path.write_text("scheduler = 4\n")
    with pytest.raises(sched.SchedError, match=str(path)):
        sched.configured_slots(path)
    path.write_text("[scheduler\n")
    with pytest.raises(sched.SchedError, match=str(path)):
        sched.configured_slots(path)
    for slots in (0, dispatch.MAX_WORKERS + 1, True):
        with pytest.raises(sched.SchedError):
            sched.Scheduler(slots)


def test_the_scheduler_builds_keys_and_ranks_through_dispatch(clock, monkeypatch):
    scheduler = sched.Scheduler(4, clock)
    sub = submission(workers=6, per_target=2)
    # Held, so every call stays waiting and the snapshot lists them all.
    scheduler.set_held({sub.engagement})
    docs = [call("Host-A.test."), call("host-a.test", 0), call("host-b.test", 3),
            call("", 2, lane="osint", tool="crtsh"), call("", dispatch.MAX_RANK + 1, lane="osint", tool="crtsh")]
    scheduler.add(sub, rows(sub, docs, cost=[30, 60, 90, 120, 150]))
    items = {i.enq: i for i in scheduler.snapshot().items}
    assert [items[n].key for n in range(5)] == [0, 0, 1, 2, 2]
    assert [items[n].rank for n in range(5)] == [dispatch.UNRANKED, dispatch.UNRANKED, 3, 2, dispatch.UNRANKED]
    assert [(i.cost, i.per_target, i.workers) for i in (items[n] for n in range(5))] == [
        (30, 2, 6), (60, 2, 6), (90, 2, 6), (120, 2, 6), (150, 2, 6)]

    seen: list[dict[str, Any]] = []

    def key(doc: dict[str, Any]) -> str:
        seen.append(doc)
        return "one key"

    monkeypatch.setattr(dispatch, "_key", key)
    monkeypatch.setattr(dispatch, "_rank", lambda doc: 7 if doc.get("target") == "host-b.test" else 9)
    again = sched.Scheduler(4, clock)
    other = submission()
    again.set_held({other.engagement})
    again.add(other, rows(other, docs))
    assert seen == docs
    built = sorted(again.snapshot().items, key=lambda i: i.enq)
    assert {i.key for i in built} == {0}
    assert [i.rank for i in built] == [9, 9, 7, 9, 9]


def test_credits_carry_between_ticks(clock):
    scheduler = sched.Scheduler(1, clock)
    sub = submission()
    sub_rows = rows(sub, [call("h1.test"), call("h2.test"), call("h3.test"), call("h4.test")],
                    cls=["P3", "P3", "P4", "P4"], cost=[300, 30, 30, 60])
    scheduler.add(sub, sub_rows)
    # One round pays P3 270 and P4 30 slot-seconds, enough for P4's head alone; P4 is still waiting, so it keeps 0.
    assert now(scheduler, sub) == 2
    assert scheduler.snapshot().credits == Credits(p3=270, p4=0)
    scheduler.took(sub_rows[2].call_id)
    scheduler.finished(sub_rows[2].call_id)
    # Carried, P3's 270 needs one more round for its head of 300 where P4 needs two for its 60, so P3 starts and
    # keeps 240. A tick that started from nothing would run two rounds and start P4's head first.
    assert now(scheduler, sub) == 0
    assert scheduler.snapshot().credits == Credits(p3=240, p4=30)


def test_a_rank_a_client_that_is_not_the_operator_sent_is_treated_as_absent(clock):
    # Failed before its change, as the loop's ranks were the items' ranks and
    # its rank 1 started before the operator's earlier calls.
    scheduler = sched.Scheduler(1, clock)
    operator = submission("eng-a")
    loop = dataclasses.replace(submission("eng-b"), client_kind="loop")
    operator_rows = rows(operator, [call("h1.test"), call("h2.test", 9)])
    loop_rows = rows(loop, [call("h3.test", 5), call("h4.test", 1), call("h5.test", dispatch.MAX_RANK)])
    scheduler.set_held({"eng-a", "eng-b"})
    scheduler.add(operator, operator_rows)
    scheduler.add(loop, loop_rows)
    ranks = {i.call_id: i.rank for i in scheduler.snapshot().items}
    assert [ranks[r.call_id] for r in operator_rows] == [dispatch.UNRANKED, 9]
    assert [ranks[r.call_id] for r in loop_rows] == [dispatch.UNRANKED] * 3
    scheduler.set_held(())
    # One slot: the operator's calls, queued first, start before any loop call, whatever rank the loop sent; the
    # loop's own calls start in the order it gave them.
    order = []
    for _ in range(5):
        for sub, sub_rows in ((operator, operator_rows), (loop, loop_rows)):
            n = now(scheduler, sub)
            if n is not None:
                order.append(sub_rows[n].call_id)
                scheduler.took(sub_rows[n].call_id)
                scheduler.finished(sub_rows[n].call_id)
                break
    assert order == [operator_rows[1].call_id, operator_rows[0].call_id, *(r.call_id for r in loop_rows)]


def test_a_parked_submission_starts_nothing_and_the_rest_of_its_engagement_goes_on(clock):
    # The pump parks the batches beside a pausing one, by what this scheduler offers.
    scheduler = sched.Scheduler(2, clock)
    pausing, beside = submission("eng-a", workers=1), submission("eng-a")
    pausing_rows = rows(pausing, [call("h1.test"), call("h2.test")])
    beside_rows = rows(beside, [call("h3.test"), call("h4.test")])
    scheduler.add(pausing, pausing_rows)
    scheduler.add(beside, beside_rows)
    # One slot each: the pausing submission runs one call at a time, and the beside one has the other slot.
    assert {r.call_id for r in scheduler.snapshot().running} == {pausing_rows[0].call_id, beside_rows[0].call_id}
    scheduler.set_held((), {beside.sub_id})
    # Its assignment went back and its calls are out of the snapshot, so it starts nothing.
    assert now(scheduler, beside) is None
    snapshot = scheduler.snapshot()
    assert {r.call_id for r in snapshot.running} == {pausing_rows[0].call_id}
    assert [i.call_id for i in snapshot.items] == [pausing_rows[1].call_id]
    # The pausing submission goes on: its next call starts once its first ends.
    assert now(scheduler, pausing) == 0
    scheduler.took(pausing_rows[0].call_id)
    scheduler.finished(pausing_rows[0].call_id)
    assert now(scheduler, pausing) == 1
    assert now(scheduler, beside) is None
    scheduler.set_held(())
    assert now(scheduler, beside) == 0


class FailsOnce:
    """A recorder whose first dispatch raises, as a full disk would."""

    def __init__(self) -> None:
        self.failed = False

    def dispatch(self, engagement: str, start: Any, frame: Any, tick: int) -> None:
        if not self.failed:
            self.failed = True
            raise OSError("the drill's first dispatch record fails")

    def defer(self, engagement: str, deferral: Any, frame: Any) -> None:
        return None


def test_a_start_given_back_or_not_recorded_is_paid_for_once(clock):
    # Failed before its change, as the class paid a second time when the call
    # started again.
    sub = submission("eng-a", workers=1)
    once = sched.Scheduler(1, clock)
    batch = rows(sub, [call("h1.test"), call("h2.test")], cost=30)
    once.add(sub, batch)
    paid = once.credits
    # Started once: P3 earned a round of 270 and paid 30, and h2 still waits, so the class keeps the rest.
    assert paid == Credits(p3=240, p4=0)
    # Handed out and given back: the class gets its 30 back, and pays it again as the call starts again.
    assert now(once, sub) == 0
    once.gave_back(batch[0].call_id)
    assert once.credits == paid
    assert {r.call_id for r in once.snapshot().running} == {batch[0].call_id}
    # Assigned and sent back by a hold, then started again.
    once.set_held({"eng-a"})
    assert once.credits == Credits(p3=270, p4=0)
    once.set_held(())
    assert once.credits == paid
    # A start whose record could not be written is not acted on, and is not paid for.
    unwritten = sched.Scheduler(1, clock)
    unwritten.record(FailsOnce(), lambda engagement, why: None)
    sub = submission("eng-a", workers=1)
    batch = rows(sub, [call("h1.test"), call("h2.test")], cost=30)
    unwritten.add(sub, batch)
    assert unwritten.snapshot().running == ()
    assert unwritten.credits == Credits(p3=270, p4=0)
    unwritten.set_held(())
    assert {r.call_id for r in unwritten.snapshot().running} == {batch[0].call_id}
    assert unwritten.credits == paid


def test_a_submission_taken_up_again_keeps_its_place_by_admission_order(clock):
    # Failed before its change, as the submission added again took new
    # enqueue numbers behind every call added meanwhile, and b0 started first.
    scheduler = sched.Scheduler(1, clock)
    blocker, a, b = submission("eng-c"), submission("eng-a"), submission("eng-b")
    blocker_rows = rows(blocker, [call("h0.test")])
    a_rows = rows(a, [call("h1.test")])
    b_rows = rows(b, [call("h2.test")])
    scheduler.add(blocker, blocker_rows)
    assert now(scheduler, blocker) == 0
    scheduler.took(blocker_rows[0].call_id)
    scheduler.add(a, a_rows)
    # a's batch ends before its call starts; b is added; a is taken up again.
    scheduler.ended(a.sub_id)
    scheduler.add(b, b_rows)
    scheduler.add(a, a_rows)
    scheduler.finished(blocker_rows[0].call_id)
    assert now(scheduler, a) == 0
    assert now(scheduler, b) is None
    # A call's enqueue number is its submission's place times STRIDE plus its index in the submission.
    assert [i.enq for i in scheduler.snapshot().items] == [2 * sched.STRIDE]


def test_the_places_follow_the_admission_order_the_scheduler_was_shown(clock):
    scheduler = sched.Scheduler(1, clock)
    a, b = submission("eng-a"), submission("eng-b")
    scheduler.seen([a.sub_id, b.sub_id])
    scheduler.set_held({"eng-a", "eng-b"})
    # Added in the other order: a was admitted first, so its call starts first.
    scheduler.add(b, rows(b, [call("h2.test"), call("h3.test")]))
    scheduler.add(a, rows(a, [call("h1.test")]))
    assert [i.enq for i in scheduler.snapshot().items] == [0, sched.STRIDE, sched.STRIDE + 1]
    scheduler.set_held(())
    assert now(scheduler, a) == 0 and now(scheduler, b) is None
    # Every index admission allows fits under the stride.
    assert sched.STRIDE >= admission.MAX_CALLS


# --- One test for each guard of the scheduler that none pinned -------------------------
# Each fails with its guarded line taken out.


class Noting:
    """A recorder that notes each dispatch and deferral it is asked to write, and raises for those `fails` names."""

    def __init__(self, fails: Callable[[str, str], bool] = lambda op, engagement: False) -> None:
        self.fails = fails
        self.dispatched: list[str] = []
        self.deferred: list[tuple[str, str]] = []

    def dispatch(self, engagement: str, start: Any, frame: Any, tick: int) -> None:
        if self.fails("dispatch", engagement):
            raise OSError("the drill's dispatch record fails")
        self.dispatched.append(start.call_id)

    def defer(self, engagement: str, deferral: Any, frame: Any) -> None:
        if self.fails("defer", engagement):
            raise OSError("the drill's deferral record fails")
        self.deferred.append((deferral.call_id, deferral.reason))


def test_a_start_recorded_before_a_deferral_of_its_engagement_fails_on_the_same_tick_is_not_acted_on(clock):
    scheduler = sched.Scheduler(1, clock)
    told: list[str] = []
    noting = Noting(lambda op, engagement: op == "defer")
    scheduler.record(noting, lambda engagement, why: told.append(engagement))
    sub = submission("eng-a")
    batch = rows(sub, [call("h1.test"), call("h2.test")])
    scheduler.add(sub, batch)
    # h1's dispatch was written, then h2's deferral failed and held the engagement: h1 is not handed to a worker.
    assert noting.dispatched == [batch[0].call_id] and told == ["eng-a"]
    assert now(scheduler, sub) is None
    assert scheduler.snapshot().running == ()


def test_the_scheduler_refuses_word_of_a_call_it_did_not_hand_to_a_worker(clock):
    scheduler = sched.Scheduler(1, clock)
    sub = submission("eng-a")
    batch = rows(sub, [call("h1.test"), call("h2.test")])
    scheduler.add(sub, batch)
    # h1 is assigned and not handed out, h2 waits, and the third id is unknown.
    for word in (scheduler.took, scheduler.finished, scheduler.gave_back):
        for call_id in (batch[0].call_id, batch[1].call_id, "0" * 32):
            with pytest.raises(sched.SchedError, match="is not one the scheduler handed to a worker"):
                word(call_id)
    assert now(scheduler, sub) == 0
    scheduler.took(batch[0].call_id)
    scheduler.finished(batch[0].call_id)
    with pytest.raises(sched.SchedError):
        scheduler.finished(batch[0].call_id)


def test_a_worker_that_gives_up_hands_back_a_call_assigned_while_it_asked(clock):
    scheduler = sched.Scheduler(1, clock)
    running, planned, urgent = submission("eng-a"), submission("eng-b"), submission("eng-c")
    running_rows = rows(running, [call("h1.test")])
    planned_rows = rows(planned, [call("h2.test")])
    urgent_rows = rows(urgent, [call("h3.test")], cls="P2")
    scheduler.add(running, running_rows)
    assert now(scheduler, running) == 0
    scheduler.took(running_rows[0].call_id)
    scheduler.add(planned, planned_rows)

    def give_up() -> bool:
        # While the worker asks, the slot frees and goes to its call, and then a P2 call arrives and waits.
        scheduler.finished(running_rows[0].call_id)
        scheduler.add(urgent, urgent_rows)
        return True

    assert scheduler.pick_for(planned.sub_id, give_up) is None
    # The call it gave up on went back to its place, so the free slot went to the P2 call.
    assert now(scheduler, urgent) == 0
    assert [i.call_id for i in scheduler.snapshot().items] == [planned_rows[0].call_id]


def test_a_call_that_started_and_waits_again_has_its_reason_written_again(clock):
    scheduler = sched.Scheduler(1, clock)
    noting = Noting()
    scheduler.record(noting, lambda engagement, why: None)
    planned, urgent = submission("eng-a"), submission("eng-b")
    planned_rows = rows(planned, [call("h1.test"), call("h2.test")])
    second = planned_rows[1].call_id
    scheduler.add(planned, planned_rows)
    assert noting.deferred == [(second, "capacity")]
    assert now(scheduler, planned) == 0
    scheduler.took(planned_rows[0].call_id)
    scheduler.finished(planned_rows[0].call_id)
    # h2 started, so the recorder cleared its row's reason. Handed back as a P2 call takes the slot, it waits for
    # capacity again, and that is written again.
    assert now(scheduler, planned) == 1
    scheduler.add(urgent, rows(urgent, [call("h3.test")], cls="P2"))
    scheduler.gave_back(second)
    assert [d for d in noting.deferred if d[0] == second] == [(second, "capacity"), (second, "capacity")]


def test_a_waiting_worker_runs_a_tick_once_the_clock_moves_on(clock, monkeypatch):
    scheduler = sched.Scheduler(1, clock)
    busy, waiting = submission("eng-a"), submission("eng-b")
    busy_rows = rows(busy, [call("h1.test")])
    scheduler.add(busy, busy_rows)
    scheduler.add(waiting, rows(waiting, [call("h2.test")]))
    assert now(scheduler, busy) == 0
    ticks: list[float] = []
    real = sched.decide.decide

    def counted(snapshot: Any, at: float) -> Any:
        ticks.append(at)
        return real(snapshot, at)

    monkeypatch.setattr(sched.decide, "decide", counted)
    worker = Worker(scheduler, waiting)
    worker.start()
    try:
        assert blocked(worker)
        assert ticks == []
        clock.now += sched.CLOCK_SECONDS
        deadline = time.monotonic() + WAIT
        while not ticks and time.monotonic() < deadline:
            time.sleep(0.01)
        assert ticks == [clock.now]
    finally:
        worker.stop.set()
        answered(worker)


def test_the_scheduler_refuses_a_submission_or_a_call_it_already_holds(clock):
    scheduler = sched.Scheduler(1, clock)
    sub, other = submission("eng-a"), submission("eng-a")
    batch = rows(sub, [call("h1.test"), call("h2.test")])
    scheduler.add(sub, batch)
    with pytest.raises(sched.SchedError, match="is already held"):
        scheduler.add(sub, rows(sub, [call("h3.test")]))
    taken = [dataclasses.replace(batch[1], sub_id=other.sub_id, idx=0)]
    with pytest.raises(sched.SchedError, match="already holds"):
        scheduler.add(other, taken)
    twice = rows(other, [call("h4.test")])
    with pytest.raises(sched.SchedError, match="already holds"):
        scheduler.add(other, [twice[0], dataclasses.replace(twice[0], idx=1)])
    assert len(scheduler.snapshot().items) == 1 and len(scheduler.snapshot().running) == 1


def test_no_deferral_is_written_for_an_engagement_held_for_an_unwritten_start(clock):
    scheduler = sched.Scheduler(1, clock)
    noting = Noting(lambda op, engagement: op == "dispatch" and engagement == "eng-a")
    told: list[str] = []
    scheduler.record(noting, lambda engagement, why: told.append(engagement))
    held, other = submission("eng-a"), submission("eng-b")
    scheduler.add(held, rows(held, [call("h1.test"), call("h2.test")]))
    # h1's start could not be written, so nothing more of eng-a is written: neither h2's deferral on that tick nor
    # any later one, while eng-b goes on.
    assert told == ["eng-a"]
    other_rows = rows(other, [call("h3.test"), call("h4.test")])
    scheduler.add(other, other_rows)
    assert noting.deferred == [(other_rows[1].call_id, "capacity")]
    assert noting.dispatched == [other_rows[0].call_id]
