"""decide()'s properties over generated snapshots.

Each case is a snapshot of up to four submissions in up to three engagements,
with waiting and running calls on a handful of target keys, a slot count and a
held set, all as the ordinal numbers the scheduler builds. The properties are
the ones the scheduler leans on: decide() is a function of its snapshot, it
never puts more calls on a key than the key's limit or more calls in flight
than the slots, it leaves no slot idle while some call could take it, and a
call starts past a waiting P1 or P2 call only when that call is blocked.

The share's properties run decide() tick after tick on a simulated clock: the
head of P4 starts within bound A, the credits are a function of the
snapshot, and a call starts in the class it was admitted in.
"""

from __future__ import annotations

import copy
from collections import Counter
from typing import Any

from hypothesis import given, settings
from hypothesis import strategies as st

from knight import decide, dispatch
from knight.decide import Decision, Item, Running, Snapshot

NOW = 5_000.0
STRICT = ("P1", "P2")
RANKS = st.one_of(st.integers(min_value=1, max_value=6), st.sampled_from([dispatch.MAX_RANK, dispatch.UNRANKED]))


@st.composite
def snapshots(draw: Any) -> Snapshot:
    engagements = draw(st.integers(min_value=1, max_value=3))
    submissions = draw(st.integers(min_value=1, max_value=4))
    keys = draw(st.integers(min_value=1, max_value=5))
    # Each submission belongs to one engagement and has one worker count and one per_target, as a batch does.
    owner = [draw(st.integers(min_value=0, max_value=engagements - 1)) for _ in range(submissions)]
    workers = [draw(st.integers(min_value=0, max_value=4)) for _ in range(submissions)]
    per_target = [draw(st.integers(min_value=0, max_value=3)) for _ in range(submissions)]
    items = []
    for n in range(draw(st.integers(min_value=0, max_value=14))):
        sub = draw(st.integers(min_value=0, max_value=submissions - 1))
        items.append(Item(call_id=f"w{n}", engagement=owner[sub], submission=sub,
                          priority_class=draw(st.sampled_from(decide.CLASSES)), rank=draw(RANKS), enq=n,
                          key=draw(st.integers(min_value=0, max_value=keys - 1)),
                          cost=draw(st.integers(min_value=0, max_value=3_600)), per_target=per_target[sub],
                          workers=workers[sub]))
    run = []
    for n in range(draw(st.integers(min_value=0, max_value=6))):
        sub = draw(st.integers(min_value=0, max_value=submissions - 1))
        run.append(Running(call_id=f"r{n}", submission=sub, key=draw(st.integers(min_value=0, max_value=keys - 1)),
                           per_target=per_target[sub], ends_at=NOW + draw(st.integers(min_value=0, max_value=600))))
    held = frozenset(draw(st.sets(st.integers(min_value=0, max_value=engagements - 1))))
    return Snapshot(slots=draw(st.integers(min_value=0, max_value=6)), items=tuple(draw(st.permutations(items))),
                    running=tuple(run), held=held, credits=decide.Credits())


def class_number(priority_class: str) -> int:
    return decide.CLASSES.index(priority_class)


def limits(snapshot: Snapshot) -> tuple[dict[int, int], dict[int, int]]:
    """Each key's limit (the smallest per_target among its rows) and each submission's worker count."""
    keys: dict[int, int] = {}
    for row in (*snapshot.items, *snapshot.running):
        keys[row.key] = min(keys.get(row.key, row.per_target), row.per_target)
    subs: dict[int, int] = {}
    for it in snapshot.items:
        subs[it.submission] = min(subs.get(it.submission, it.workers), it.workers)
    return keys, subs


def blocked(it: Item, snapshot: Snapshot, on_key: Counter[int], on_sub: Counter[int], in_flight: int) -> str | None:
    """Why `it` cannot start against the given occupancy, the first reason in decide()'s order, or None."""
    keys, subs = limits(snapshot)
    if it.engagement in snapshot.held:
        return "held"
    if on_sub[it.submission] >= subs[it.submission]:
        return "submission_workers"
    if on_key[it.key] >= keys[it.key]:
        return "target_slot_busy"
    if in_flight >= snapshot.slots:
        return "capacity"
    return None


def occupancy(snapshot: Snapshot, decision: Decision | None) -> tuple[Counter[int], Counter[int], int]:
    by_id = {it.call_id: it for it in snapshot.items}
    starts = [by_id[s.call_id] for s in decision.starts] if decision else []
    on_key = Counter(r.key for r in (*snapshot.running, *starts))
    on_sub = Counter(r.submission for r in (*snapshot.running, *starts))
    return on_key, on_sub, len(snapshot.running) + len(starts)


@settings(max_examples=400)
@given(snapshots())
def test_decide_is_pure_and_total(snapshot):
    before = copy.deepcopy(snapshot)
    first = decide.decide(snapshot, NOW)
    second = decide.decide(snapshot, NOW)
    assert first == second
    assert snapshot == before
    # Every waiting call is answered exactly once: started or deferred with a reason.
    answered = [s.call_id for s in first.starts] + [d.call_id for d in first.defers]
    assert sorted(answered) == sorted(it.call_id for it in snapshot.items)
    assert {d.reason for d in first.defers} <= set(decide.REASONS)
    # The answer does not hang on the order the snapshot listed its rows in.
    shuffled = Snapshot(slots=snapshot.slots, items=tuple(reversed(snapshot.items)),
                        running=tuple(reversed(snapshot.running)), held=snapshot.held, credits=snapshot.credits)
    assert decide.decide(shuffled, NOW) == first


@settings(max_examples=400)
@given(snapshots())
def test_never_more_calls_on_a_key_than_its_limit_and_never_more_than_the_slots(snapshot):
    decision = decide.decide(snapshot, NOW)
    keys, subs = limits(snapshot)
    before_key, before_sub, before = occupancy(snapshot, None)
    on_key, on_sub, in_flight = occupancy(snapshot, decision)
    for key, count in on_key.items():
        # A key already past its limit (a stricter row joined it) takes no new call.
        assert count == before_key[key] or count <= keys[key]
    for sub, count in on_sub.items():
        assert count == before_sub[sub] or count <= subs[sub]
    assert in_flight == before or in_flight <= snapshot.slots
    by_id = {it.call_id: it for it in snapshot.items}
    assert not {by_id[s.call_id].engagement for s in decision.starts} & snapshot.held


@settings(max_examples=400)
@given(snapshots())
def test_a_free_slot_and_an_unblocked_call_always_start_something(snapshot):
    decision = decide.decide(snapshot, NOW)
    on_key, on_sub, in_flight = occupancy(snapshot, None)
    if any(blocked(it, snapshot, on_key, on_sub, in_flight) is None for it in snapshot.items):
        assert decision.starts
    # Work conserving: after the tick every deferred call is still blocked, and for the reason it was given.
    on_key, on_sub, in_flight = occupancy(snapshot, decision)
    by_id = {it.call_id: it for it in snapshot.items}
    for d in decision.defers:
        assert blocked(by_id[d.call_id], snapshot, on_key, on_sub, in_flight) == d.reason


@settings(max_examples=400)
@given(snapshots())
def test_a_lower_class_call_starts_only_when_every_higher_class_call_is_blocked_or_the_slots_are_full(snapshot):
    decision = decide.decide(snapshot, NOW)
    reason = {d.call_id: d.reason for d in decision.defers}
    by_id = {it.call_id: it for it in snapshot.items}
    for s in decision.starts:
        lower = class_number(by_id[s.call_id].priority_class)
        for it in snapshot.items:
            # P1 and P2 are strict; P3 and P4 share by credit, so a P4 call may take a slot a P3 call waits for.
            if it.priority_class in STRICT and class_number(it.priority_class) < lower and it.call_id in reason:
                # A higher class call that waits is blocked on its own engagement, submission or target, never on
                # a slot a lower class call then took.
                assert reason[it.call_id] in ("held", "submission_workers", "target_slot_busy")
    # And once the slots are full, nothing of any class starts past them.
    starts = [by_id[s.call_id] for s in decision.starts]
    assert len(snapshot.running) + len(starts) <= max(snapshot.slots, len(snapshot.running))


# --- the share ---------------------------------------------------------------------------------------------------------

# P4's share of the slot time P1 and P2 leave, as the design states it (section 9.5): 10%.
P4_SHARE = 0.1


def price(it: Item) -> int:
    return max(it.cost, 1)


@st.composite
def backlogs(draw: Any) -> tuple[int, list[Item], list[Running]]:
    """A slot count, a P3 backlog and some P4 calls arriving together with nothing banked, and the calls already
    running then. Every call has a target key and a submission of its own, so only slots and credit hold one back."""
    slots = draw(st.integers(min_value=1, max_value=6))
    items = [Item(call_id=f"p3-{n}", engagement=0, submission=0, priority_class="P3", rank=dispatch.UNRANKED, enq=n,
                  key=n, cost=draw(st.integers(min_value=0, max_value=900)), per_target=1, workers=dispatch.MAX_WORKERS)
             for n in range(draw(st.integers(min_value=0, max_value=30)))]
    items += [Item(call_id=f"p4-{n}", engagement=0, submission=0, priority_class="P4", rank=dispatch.UNRANKED,
                   enq=100 + n, key=100 + n, cost=draw(st.integers(min_value=0, max_value=900)), per_target=1,
                   workers=dispatch.MAX_WORKERS)
              for n in range(draw(st.integers(min_value=1, max_value=4)))]
    run = [Running(call_id=f"r{n}", submission=1, key=200 + n, per_target=1,
                   ends_at=float(draw(st.integers(min_value=1, max_value=900))))
           for n in range(draw(st.integers(min_value=0, max_value=slots)))]
    return slots, items, run


def simulate(slots: int, items: list[Item], run: list[Running], until: str) -> tuple[float, list[Decision]]:
    """decide() on every event of a simulated clock from 0, each started call running its cost (a cost of 0 runs one
    second), until the call `until` starts. Its start time, and every decision on the way."""
    now = 0.0
    credits = decide.Credits()
    waiting = {it.call_id: it for it in items}
    running = list(run)
    seen: list[Decision] = []
    while True:
        decision = decide.decide(Snapshot(slots=slots, items=tuple(waiting.values()), running=tuple(running),
                                          credits=credits), now)
        seen.append(decision)
        credits = decision.credits
        for s in decision.starts:
            it = waiting.pop(s.call_id)
            running.append(Running(call_id=it.call_id, submission=it.submission, key=it.key,
                                   per_target=it.per_target, ends_at=now + price(it)))
        if until not in waiting:
            return now, seen
        assert running, "a free slot and a startable call, and nothing started"
        now = min(r.ends_at for r in running)
        running = [r for r in running if r.ends_at > now]


@settings(max_examples=300)
@given(backlogs())
def test_the_head_of_p4_starts_within_its_cost_over_its_share_plus_one_full_turn_of_the_busy_slots(case):
    slots, items, run = case
    head = next(it for it in items if it.priority_class == "P4")
    began, _ = simulate(slots, items, run, head.call_id)
    # Bound A, set by the owner in a dated note of 2026-11-03 to section 9.5 of the system design: the head's expected
    # slot-seconds over P4's share of the slots, plus one full turn of the busy slots, the time until every slot busy
    # when the P4 calls arrive has freed once. decide() counts whole calls, and under deficit round robin P4 may have
    # no credit ready when the first slot frees, so the design's first bound, the next free slot, is not met.
    busy = max((r.ends_at for r in run), default=0.0)
    assert began <= price(head) / (P4_SHARE * slots) + busy


def unblocked(case: tuple[int, list[Item], list[Running]]) -> Snapshot:
    slots, items, run = case
    return Snapshot(slots=slots, items=tuple(items), running=tuple(run))


# The general snapshots, and backlogs where every call can start, so a class's last waiting call often starts.
@settings(max_examples=400)
@given(st.one_of(snapshots(), backlogs().map(unblocked)), st.integers(min_value=0, max_value=5_000),
       st.integers(min_value=0, max_value=5_000))
def test_credits_come_out_the_same_for_the_same_snapshot(snapshot, p3, p4):
    snapshot = Snapshot(slots=snapshot.slots, items=snapshot.items, running=snapshot.running, held=snapshot.held,
                        credits=decide.Credits(p3=p3, p4=p4))
    first = decide.decide(snapshot, NOW)
    assert decide.decide(snapshot, NOW).credits == first.credits
    shuffled = Snapshot(slots=snapshot.slots, items=tuple(reversed(snapshot.items)),
                        running=tuple(reversed(snapshot.running)), held=snapshot.held, credits=snapshot.credits)
    assert decide.decide(shuffled, NOW).credits == first.credits
    assert first.credits.p3 >= 0 and first.credits.p4 >= 0
    # A class with nothing left waiting after the tick carries no credit to the next one.
    started = {s.call_id for s in first.starts}
    for name, credit in (("P3", first.credits.p3), ("P4", first.credits.p4)):
        if not any(it.priority_class == name and it.call_id not in started for it in snapshot.items):
            assert credit == 0, name


@settings(max_examples=200)
@given(backlogs(), st.lists(st.sampled_from(decide.CLASSES), min_size=1, max_size=40))
def test_a_call_never_changes_class(case, classes):
    slots, items, run = case
    # The same backlog with each call given a class of its own, run until the last call starts.
    items = [Item(call_id=it.call_id, engagement=it.engagement, submission=it.submission,
                  priority_class=classes[n % len(classes)], rank=it.rank, enq=it.enq, key=it.key, cost=it.cost,
                  per_target=it.per_target, workers=it.workers) for n, it in enumerate(items)]
    admitted = {it.call_id: it.priority_class for it in items}
    _, seen = simulate(slots, items, run, max(items, key=lambda it: (it.enq, it.call_id)).call_id)
    for decision in seen:
        for s in decision.starts:
            assert s.priority_class == admitted[s.call_id]
            # P1 and P2 start on class and rank; P3 and P4 on the share.
            assert s.why == ("class_rank" if s.priority_class in STRICT else "share")
