"""decide(): which waiting calls start on one tick, and why each other call waits.

Every snapshot here is built by hand with ordinal numbers for engagements,
submissions and target keys, as the scheduler builds them; nothing here runs a
call. The properties over generated snapshots are in
tests/property/test_decide_properties.py.
"""

from __future__ import annotations

import ast
from collections import Counter
from pathlib import Path

from knight import decide, dispatch, queuestore
from knight.decide import Credits, Item, Running, Snapshot

UNRANKED = dispatch.UNRANKED
NOW = 1_000.0


def item(call_id: str, *, cls: str = "P3", rank: int = UNRANKED, enq: int = 0, key: int = 0, eng: int = 0,
         sub: int = 0, cost: int = 0, per_target: int = 1, workers: int = 16) -> Item:
    return Item(call_id=call_id, engagement=eng, submission=sub, priority_class=cls, rank=rank, enq=enq, key=key,
                cost=cost, per_target=per_target, workers=workers)


def running(call_id: str, *, sub: int = 0, key: int = 0, per_target: int = 1, ends_at: float = NOW + 60) -> Running:
    return Running(call_id=call_id, submission=sub, key=key, per_target=per_target, ends_at=ends_at)


def started(snapshot: Snapshot) -> list[str]:
    return [s.call_id for s in decide.decide(snapshot, NOW).starts]


def reasons(snapshot: Snapshot) -> dict[str, str]:
    return {d.call_id: d.reason for d in decide.decide(snapshot, NOW).defers}


def test_decide_orders_by_class_then_rank_then_enqueue():
    items = (
        item("p4-rank-1", cls="P4", rank=1, enq=0, key=0),
        item("p3-rank-2", cls="P3", rank=2, enq=1, key=1),
        item("p3-rank-1-later", cls="P3", rank=1, enq=3, key=2),
        item("p3-rank-1-sooner", cls="P3", rank=1, enq=2, key=3),
        item("p2-unranked", cls="P2", enq=4, key=4),
        # Nothing in this release makes a P1 call; one sorts first by its number alone.
        item("p1-unranked", cls="P1", enq=5, key=5),
    )
    # The classes are the queue's, highest first.
    assert decide.CLASSES == queuestore.PRIORITY_CLASSES
    assert started(Snapshot(slots=6, items=items)) == [
        "p1-unranked", "p2-unranked", "p3-rank-1-sooner", "p3-rank-1-later", "p3-rank-2", "p4-rank-1"]
    # The order is the snapshot's, whatever order its items were listed in.
    assert started(Snapshot(slots=6, items=tuple(reversed(items)))) == started(Snapshot(slots=6, items=items))
    # With two slots the first two in that order start, and every other call waits for a slot.
    decision = decide.decide(Snapshot(slots=2, items=items), NOW)
    assert [s.call_id for s in decision.starts] == ["p1-unranked", "p2-unranked"]
    assert [(d.call_id, d.reason) for d in decision.defers] == [
        ("p3-rank-1-sooner", "capacity"), ("p3-rank-1-later", "capacity"), ("p3-rank-2", "capacity"),
        ("p4-rank-1", "capacity")]


def test_within_a_class_an_earlier_submission_goes_first_and_rank_orders_only_inside_its_submission():
    # The case: a later submission's rank 1 jumped an earlier one's
    # rank 2. Failed before its change, starting "new".
    old = item("old", rank=2, enq=0, sub=0, key=0)
    new = item("new", rank=1, enq=5, sub=1, key=1)
    assert started(Snapshot(slots=1, items=(old, new))) == ["old"]
    items = (
        item("a-rank-3", rank=3, enq=0, sub=0, key=0),
        item("a-rank-1", rank=1, enq=1, sub=0, key=1),
        item("b-rank-1", rank=1, enq=2, sub=1, key=2),
        item("b-unranked", enq=3, sub=1, key=3),
        item("c-p2", cls="P2", rank=9, enq=4, sub=2, key=4),
    )
    # The class still goes first; within it the submission enqueued first, and rank orders only its own calls.
    assert started(Snapshot(slots=5, items=items)) == ["c-p2", "a-rank-1", "a-rank-3", "b-rank-1", "b-unranked"]


def test_the_runner_up_is_a_call_of_the_same_engagement_or_none():
    # Failed before its change, as a start's runner-up named the next waiting
    # call whatever its engagement, so one engagement's chain named another's call.
    items = (
        item("a-start", rank=1, enq=0, key=0, eng=0, sub=0),
        item("b-waits", rank=1, enq=1, key=1, eng=1, sub=1),
        item("a-waits", rank=2, enq=2, key=2, eng=0, sub=0),
        item("c-start", cls="P2", enq=3, key=3, eng=2, sub=2),
    )
    decision = decide.decide(Snapshot(slots=2, items=items), NOW)
    assert [(s.call_id, s.runner_up) for s in decision.starts] == [("c-start", None), ("a-start", "a-waits")]
    assert decide.DECIDE_RULES == "3"


def test_unranked_calls_start_after_ranked_calls_in_one_class():
    items = (
        item("unranked", enq=0, key=0),
        item("last-rank", rank=dispatch.MAX_RANK, enq=1, key=1),
        item("rank-5", rank=5, enq=2, key=2),
    )
    decision = decide.decide(Snapshot(slots=1, items=items), NOW)
    assert [s.call_id for s in decision.starts] == ["rank-5"]
    assert [d.call_id for d in decision.defers] == ["last-rank", "unranked"]
    assert started(Snapshot(slots=3, items=items)) == ["rank-5", "last-rank", "unranked"]


def test_a_call_blocked_on_its_targets_slot_keeps_its_place_and_lower_calls_start():
    # The design's example: four slots, one call per target, ranks 1 to 4 on host A (key 0) and ranks 5 to 12 on
    # eight other hosts (keys 1 to 8).
    items = tuple(item(f"rank-{r}", rank=r, enq=r, key=0) for r in range(1, 5)) + tuple(
        item(f"rank-{r}", rank=r, enq=r, key=r - 4) for r in range(5, 13))
    snapshot = Snapshot(slots=4, items=items)
    assert started(snapshot) == ["rank-1", "rank-5", "rank-6", "rank-7"]
    assert reasons(snapshot) == {
        "rank-2": "target_slot_busy", "rank-3": "target_slot_busy", "rank-4": "target_slot_busy",
        **{f"rank-{r}": "capacity" for r in range(8, 13)}}
    # Ranks 2 to 4 kept their place: once rank 1 ends, rank 2 takes A's slot before rank 8 takes a free slot.
    after = Snapshot(slots=4, items=items[1:4] + items[7:],
                     running=(running("rank-5", key=1), running("rank-6", key=2), running("rank-7", key=3)))
    assert started(after) == ["rank-2"]


def test_a_held_engagement_starts_nothing_and_another_engagement_still_does():
    items = (
        item("held-1", rank=1, enq=0, key=0, eng=0, sub=0),
        item("held-2", rank=2, enq=1, key=1, eng=0, sub=0),
        item("free-3", rank=3, enq=2, key=2, eng=1, sub=1),
    )
    snapshot = Snapshot(slots=4, items=items, held=frozenset({0}))
    assert started(snapshot) == ["free-3"]
    assert reasons(snapshot) == {"held-1": "held", "held-2": "held"}
    # Held comes first: a held call waiting on a busy target still reads held.
    busy = Snapshot(slots=4, items=items, running=(running("on-key-0", sub=1, key=0),), held=frozenset({0}))
    assert reasons(busy)["held-1"] == "held"


def test_a_submission_never_runs_more_calls_than_its_workers():
    items = tuple(item(f"a-{n}", rank=n, enq=n, key=n, sub=0, workers=2) for n in range(1, 6)) + (
        item("b-1", rank=9, enq=9, key=9, sub=1, workers=2),)
    snapshot = Snapshot(slots=8, items=items, running=(running("a-0", sub=0, key=0),))
    assert started(snapshot) == ["a-1", "b-1"]
    assert reasons(snapshot) == {f"a-{n}": "submission_workers" for n in range(2, 6)}
    # A submission with no call running takes up to its workers.
    assert started(Snapshot(slots=8, items=items)) == ["a-1", "a-2", "b-1"]


def test_the_smallest_per_target_wins_on_one_key():
    # Submission 0 would allow three calls on key 0; submission 1 has one waiting call there and allows one.
    items = (
        item("a-1", rank=1, enq=0, key=0, sub=0, per_target=3),
        item("a-2", rank=2, enq=1, key=0, sub=0, per_target=3),
        item("a-3", rank=3, enq=2, key=0, sub=0, per_target=3),
        item("b-1", rank=4, enq=3, key=0, sub=1, per_target=1),
    )
    snapshot = Snapshot(slots=8, items=items)
    assert started(snapshot) == ["a-1"]
    assert set(reasons(snapshot).values()) == {"target_slot_busy"}
    # A running call's own limit counts too: one running under per_target 1 leaves no room for a per_target 2 row.
    lone = Snapshot(slots=8, items=(item("c-1", key=5, sub=2, per_target=2),),
                    running=(running("r-1", sub=3, key=5, per_target=1),))
    assert started(lone) == [] and reasons(lone) == {"c-1": "target_slot_busy"}
    # With every row on the key at per_target 3, three start.
    loose = Snapshot(slots=8, items=items[:3])
    assert started(loose) == ["a-1", "a-2", "a-3"]


def test_decide_names_the_runner_up_and_each_deferral_reason():
    items = (
        item("start-1", cls="P2", rank=1, enq=0, key=0, eng=0, sub=0),
        item("busy", cls="P2", rank=2, enq=1, key=0, eng=0, sub=0),
        item("start-2", cls="P3", rank=1, enq=2, key=1, eng=0, sub=0),
        item("held", cls="P3", rank=2, enq=3, key=2, eng=1, sub=1),
        item("workers", cls="P3", rank=3, enq=4, key=3, eng=2, sub=2, workers=1),
        item("start-3", cls="P3", rank=4, enq=5, key=4, eng=0, sub=0),
        # P4 needs two rounds for its 60 seconds; the first round already pays for P3's calls, so P4 waits.
        item("slots", cls="P4", rank=1, enq=6, key=5, eng=0, sub=0, cost=60),
    )
    snapshot = Snapshot(slots=4, items=items, running=(running("r-1", sub=2, key=9),), held=frozenset({1}))
    decision = decide.decide(snapshot, NOW)
    assert [(s.call_id, s.priority_class, s.why, s.runner_up) for s in decision.starts] == [
        ("start-1", "P2", "class_rank", "busy"),
        # The runner-up is the next call of the start's own engagement that did not start: the P4 call.
        ("start-2", "P3", "share", "slots"),
        ("start-3", "P3", "share", "slots"),
    ]
    assert [(d.call_id, d.reason) for d in decision.defers] == [
        ("busy", "target_slot_busy"), ("held", "held"), ("workers", "submission_workers"), ("slots", "capacity")]
    # One round was run: P3 earned 270 and paid one slot-second for each start, and P4 earned 30.
    assert decision.credits == Credits(p3=268, p4=30)
    # The last call in order to start has no runner-up.
    assert [s.runner_up for s in decide.decide(Snapshot(slots=4, items=items[:1]), NOW).starts] == [None]


# What decide.py may import: nothing that reads a clock, a file, a thread, randomness, or a module that runs calls.
ALLOWED_IMPORTS = {"__future__", "dataclasses", "typing", "collections", "collections.abc"}
FORBIDDEN_IMPORTS = {"time", "datetime", "random", "os", "pathlib", "threading", "dispatch", "run", "osint", "audit",
                     "sqlite3"}
FORBIDDEN_NAMES = {"open", "__import__", "eval", "exec", "compile", "globals", "input"}


def test_decide_imports_nothing_that_reads_a_clock_a_file_or_a_thread():
    source = Path(decide.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            # `from knight import x` or `from . import x` names x; a relative import counts by what it brings in.
            base = node.module or ""
            if base in ("knight", "") or node.level:
                imported.update(alias.name for alias in node.names)
            else:
                imported.add(base)
    assert imported, "decide.py's imports were not found"
    assert imported <= ALLOWED_IMPORTS, f"decide.py imports {sorted(imported - ALLOWED_IMPORTS)}"
    assert not {name.split(".")[-1] for name in imported} & FORBIDDEN_IMPORTS
    called = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    assert not called & FORBIDDEN_NAMES, f"decide.py names {sorted(called & FORBIDDEN_NAMES)}"


# --- the share: P3 and P4 split what P1 and P2 leave by deficit round robin at 9 to 1 in slot-seconds -----------------


def test_p3_and_p4_earn_credit_at_nine_to_one():
    # One slot, and neither head can be paid for from nothing, so whole rounds run until one can: ten rounds give P3
    # 2,700 slot-seconds, enough for its head, and P4 300.
    snapshot = Snapshot(slots=1, items=(item("p3", cls="P3", cost=2_700, key=0),
                                        item("p4", cls="P4", cost=3_000, enq=1, key=1)))
    decision = decide.decide(snapshot, NOW)
    assert started(snapshot) == ["p3"] and decision.credits == Credits(p3=0, p4=300)
    # Twenty slots, P3 calls of 270 seconds and P4 calls of 30: each round pays for one call of each class, so the
    # slot-seconds split 2,700 to 300.
    items = tuple(item(f"p3-{n}", cls="P3", cost=270, enq=n, key=n, workers=20) for n in range(20)) + tuple(
        item(f"p4-{n}", cls="P4", cost=30, enq=20 + n, key=20 + n, workers=20) for n in range(20))
    decision = decide.decide(Snapshot(slots=20, items=items), NOW)
    cost = {it.call_id: it.cost for it in items}
    spent = Counter()
    for start in decision.starts:
        spent[start.priority_class] += cost[start.call_id]
    assert spent == {"P3": 2_700, "P4": 300} and decision.credits == Credits(p3=0, p4=0)
    assert (decide.P3_QUANTUM, decide.P4_QUANTUM, decide.QUANTUM_SECONDS) == (9, 1, 30)


def test_an_idle_class_banks_no_credit():
    # Credit carried in for a class with nothing waiting is dropped; the class that waits pays from what it had.
    two_p3 = (item("p3-a", key=0), item("p3-b", enq=1, key=1))
    decision = decide.decide(Snapshot(slots=1, items=two_p3, credits=Credits(p3=500, p4=500)), NOW)
    assert [s.call_id for s in decision.starts] == ["p3-a"] and decision.credits == Credits(p3=499, p4=0)
    # P3 running alone for many rounds earns P4 nothing.
    long_p3 = tuple(item(f"p3-{n}", cost=3_000, enq=n, key=n) for n in range(5))
    decision = decide.decide(Snapshot(slots=4, items=long_p3), NOW)
    assert len(decision.starts) == 4 and decision.credits.p4 == 0
    # A class whose last waiting call starts carries nothing to the next tick.
    decision = decide.decide(Snapshot(slots=4, items=two_p3, credits=Credits(p3=500)), NOW)
    assert len(decision.starts) == 2 and decision.credits == Credits(p3=0, p4=0)


def test_a_class_that_cannot_yet_pay_for_its_head_waits_while_the_other_starts():
    # One slot that frees after each call. P3's head costs 3,600 slot-seconds, fourteen rounds of P3's 270; each of
    # those rounds pays for one 30-second P4 call, so P4 starts fourteen calls before P3's head, which keeps its place.
    waiting = [item("p3-long", cls="P3", rank=1, cost=3_600, key=0), item("p3-next", cls="P3", rank=2, cost=3_600,
                                                                          enq=99, key=99)] + [
        item(f"p4-{n}", cls="P4", cost=30, enq=n + 1, key=n + 1) for n in range(20)]
    credits = Credits()
    order: list[str] = []
    while "p3-long" not in order:
        decision = decide.decide(Snapshot(slots=1, items=tuple(waiting), credits=credits), NOW)
        assert len(decision.starts) == 1
        if not order:
            assert {d.call_id: d.reason for d in decision.defers}["p3-long"] == "capacity"
        order.append(decision.starts[0].call_id)
        credits = decision.credits
        waiting = [it for it in waiting if it.call_id != order[-1]]
    assert order == [f"p4-{n}" for n in range(14)] + ["p3-long"]
    # P3, with a call still waiting, kept what its fourteen rounds earned past its head's cost.
    assert credits == Credits(p3=14 * 270 - 3_600, p4=0)


def test_p2_goes_before_both_classes_and_pays_nothing():
    items = (item("p3", cls="P3", rank=1, key=0), item("p3-b", cls="P3", rank=2, enq=1, key=1),
             item("p3-c", cls="P3", rank=3, enq=4, key=4), item("p4", cls="P4", rank=1, enq=2, key=2),
             item("p2", cls="P2", cost=3_600, enq=3, key=3))
    banked = Credits(p3=100, p4=0)
    decision = decide.decide(Snapshot(slots=1, items=items, credits=banked), NOW)
    assert [(s.call_id, s.why) for s in decision.starts] == [("p2", "class_rank")] and decision.credits == banked
    # With three slots two P3 calls start after it, each paying one slot-second (a cost of 0 counts as one), and P4,
    # which has no credit and is not yet owed a round, waits with the third.
    decision = decide.decide(Snapshot(slots=3, items=items, credits=banked), NOW)
    assert [(s.call_id, s.why) for s in decision.starts] == [("p2", "class_rank"), ("p3", "share"), ("p3-b", "share")]
    assert decision.credits == Credits(p3=98, p4=0)
    assert reasons(Snapshot(slots=3, items=items, credits=banked)) == {"p3-c": "capacity", "p4": "capacity"}
    assert decide.SHARE == "share"


def test_a_lone_class_uses_every_free_slot():
    # Only P4 waits: it takes every free slot and pays for each call, running rounds of its own quantum as it goes.
    # Four calls of 290 slot-seconds take thirty-nine rounds of 30, and 10 is left.
    p4 = tuple(item(f"p4-{n}", cls="P4", cost=290, enq=n, key=n) for n in range(5))
    decision = decide.decide(Snapshot(slots=4, items=p4), NOW)
    assert [s.call_id for s in decision.starts] == [f"p4-{n}" for n in range(4)]
    assert decision.credits == Credits(p3=0, p4=39 * 30 - 4 * 290)
    # P3 waits too, held: P4 still takes every free slot, and the held class neither earns nor loses its credit.
    held = item("p3-held", cls="P3", rank=1, enq=9, key=9, eng=1, sub=1)
    decision = decide.decide(Snapshot(slots=4, items=(*p4, held), held=frozenset({1}), credits=Credits(p3=50)), NOW)
    assert [s.call_id for s in decision.starts] == [f"p4-{n}" for n in range(4)]
    assert {d.call_id: d.reason for d in decision.defers} == {"p3-held": "held", "p4-4": "capacity"}
    assert decision.credits == Credits(p3=50, p4=10)


def test_a_blocked_p4_head_does_not_stall_p3():
    # P4's head waits on its target's slot, which a running call holds. P3 takes every free slot, and P4 earns nothing
    # while it has no call that could start, so it cannot bank credit and burst once its target frees.
    p4_head = item("p4-head", cls="P4", rank=1, cost=30, enq=0, key=0)
    p3 = tuple(item(f"p3-{n}", cls="P3", rank=n + 1, cost=600, enq=n + 1, key=n + 1) for n in range(4))
    on_key_0 = (running("on-key-0", sub=1, key=0),)
    snapshot = Snapshot(slots=4, items=(p4_head, *p3), running=on_key_0, credits=Credits(p3=0, p4=30))
    decision = decide.decide(snapshot, NOW)
    assert [s.call_id for s in decision.starts] == ["p3-0", "p3-1", "p3-2"]
    assert {d.call_id: d.reason for d in decision.defers} == {"p4-head": "target_slot_busy", "p3-3": "capacity"}
    assert decision.credits.p4 == 30
    # A P4 call behind the blocked head is P4's head for this tick: P4 can pay for it and P3 cannot yet pay for its
    # 600-second head, so it takes the one free slot, and the blocked head keeps its place.
    behind = item("p4-behind", cls="P4", rank=2, cost=30, enq=9, key=9)
    snapshot = Snapshot(slots=2, items=(p4_head, behind, *p3), running=on_key_0, credits=Credits(p3=0, p4=30))
    decision = decide.decide(snapshot, NOW)
    assert [s.call_id for s in decision.starts] == ["p4-behind"]
    assert {d.call_id: d.reason for d in decision.defers}["p4-head"] == "target_slot_busy"
