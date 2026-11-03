"""decide()'s properties over generated snapshots.

Each case is a snapshot of up to four submissions in up to three engagements,
with waiting and running calls on a handful of target keys, a slot count and a
held set, all as the ordinal numbers the scheduler builds. The properties are
the ones the scheduler leans on: decide() is a function of its snapshot, it
never puts more calls on a key than the key's limit or more calls in flight
than the slots, it leaves no slot idle while some call could take it, and a
call of a lower class starts only past every higher class call that is blocked.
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
            if class_number(it.priority_class) < lower and it.call_id in reason:
                # A higher class call that waits is blocked on its own engagement, submission or target, never on
                # a slot a lower class call then took.
                assert reason[it.call_id] in ("held", "submission_workers", "target_slot_busy")
    # And once the slots are full, nothing of any class starts past them.
    starts = [by_id[s.call_id] for s in decision.starts]
    assert len(snapshot.running) + len(starts) <= max(snapshot.slots, len(snapshot.running))
