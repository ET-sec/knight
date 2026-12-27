"""The scheduler's rule: which waiting calls start on one tick, and why each other call waits.

`decide(snapshot, now)` is a pure function. It reads only the `Snapshot` it is given and returns a `Decision`; it
keeps nothing between calls, changes nothing it is given, and imports nothing that reads a clock, a file, a thread
or randomness (tests/test_decide.py reads its import list). The same snapshot and `now` give the same decision,
which is what lets a recorded decision be replayed.

A snapshot holds no target, engagement id or call document. Engagements, submissions and target keys are ordinal
numbers the caller assigned in a fixed row order, since the rule needs only to tell them apart. The caller also
computes each call's rank with `dispatch._rank`, so a rank is 1 to `dispatch.MAX_RANK`, or `dispatch.UNRANKED` for a
call with none, and unranked calls sort last by their number alone.

The order of the waiting calls is their class (P1 first, then P2, P3 and P4), then their submission, the one with
the earliest enqueued waiting call first, then plan rank, then enqueue order. A rank orders calls only inside their
own submission, so no submission's rank moves its calls ahead of another submission's in the same class; the
scheduler gives a rank only to a submission the operator sent (sched.py).
A call can start when all of these hold, and a call that does not start gets the first that fails as its reason,
read once the tick's starts are counted:

1. its engagement is not held (`held`);
2. its submission runs fewer calls than its worker count (`submission_workers`);
3. its target key runs fewer calls than the key's limit, the smallest `per_target` among the waiting and running rows
   on that key, so the stricter submission wins (`target_slot_busy`);
4. the calls running plus those started on this tick are fewer than the slots (`capacity`).

P1 and P2 are strict: the walk takes their calls first, in order, starts each that can start (`class_rank`) and
charges no credit. P3 and P4 share the slots left by deficit round robin in expected slot-seconds (`share`), at
`P3_QUANTUM` to `P4_QUANTUM` units of `QUANTUM_SECONDS` (design section 9.5). Each class keeps its calls in order,
and its head is its first call that can start, so a call blocked on its engagement, submission or target keeps its
place and stalls neither class. While a slot is free the walk starts the head of a class whose credit pays for it and
takes the head's cost from that credit, a cost of 0 counting as 1. When both can pay, P4 goes first: P4 holds only
what its rounds earned, and serving it first keeps bound A, which the owner set in a dated note of 2026-11-03 to
section 9.5 of the system design: the head of P4 starts within its expected slot-seconds over P4's share of the slots,
plus one full turn of the busy slots, the time until every slot busy when it became the head has freed once
(tests/property/test_decide_properties.py). The design's first bound, which added only the time for the next slot to
free, is not met: P4 may have no credit ready when that slot frees (docs/engineering/known-gaps.md). When neither can pay,
whole rounds run until one can, and each round pays its quantum to each class that has a head; a class whose every
waiting call is blocked earns nothing, so it banks no credit to burst with once it is free. A class with no waiting
call, at the start of a tick or once its last call starts, carries no credit. The new credits come back in
`Decision.credits` for the caller to carry to the next tick, so the rule keeps no state of its own.

The starts and the deferrals are listed in that order; a call the walk skips keeps its place, and a call after it may
start. Each start names as its runner-up the first later call in that order of the same engagement that did not start
on this tick, or none, so an engagement's record never names another's call. Nothing in this release makes a P1 call,
and no call changes class.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

# The version of the rule below. Each recorded dispatch carries it (commitsvc.py), and knight sched replay refuses a
# record made under a version this module does not hold. Any change to what decide() returns for some snapshot takes
# a new version.
DECIDE_RULES = "3"

# The priority classes, highest first. queuestore.PRIORITY_CLASSES holds the same four.
CLASSES = ("P1", "P2", "P3", "P4")
_CLASS_NUMBER = {name: number for number, name in enumerate(CLASSES)}

# Why a waiting call did not start, in the order the walk checks them.
HELD = "held"
SUBMISSION_WORKERS = "submission_workers"
TARGET_SLOT_BUSY = "target_slot_busy"
CAPACITY = "capacity"
REASONS = (HELD, SUBMISSION_WORKERS, TARGET_SLOT_BUSY, CAPACITY)

# Why a call started: a P1 or P2 call by its class, rank and enqueue order, or a P3 or P4 call by the share.
CLASS_RANK = "class_rank"
SHARE = "share"

# The classes taken first, in order, with no credit; the two that share what they leave, in the order a tie between
# them is served.
STRICT = ("P1", "P2")
SHARED = ("P4", "P3")
# Deficit round robin: one round pays P3 `P3_QUANTUM` and P4 `P4_QUANTUM` units of `QUANTUM_SECONDS` slot-seconds.
P3_QUANTUM = 9
P4_QUANTUM = 1
QUANTUM_SECONDS = 30
_EARNS = {"P3": P3_QUANTUM * QUANTUM_SECONDS, "P4": P4_QUANTUM * QUANTUM_SECONDS}


@dataclass(frozen=True)
class Credits:
    """The share credit of classes P3 and P4, in slot-seconds."""

    p3: int = 0
    p4: int = 0


@dataclass(frozen=True)
class Item:
    """One waiting call. `engagement`, `submission` and `key` are ordinals; `rank` is `dispatch._rank`'s number;
    `enq` is its enqueue order; `cost` its expected seconds; `per_target` and `workers` its submission's limits."""

    call_id: str
    engagement: int
    submission: int
    priority_class: str
    rank: int
    enq: int
    key: int
    cost: int
    per_target: int
    workers: int

    def __post_init__(self) -> None:
        if self.priority_class not in _CLASS_NUMBER:
            raise ValueError(f"class {self.priority_class!r} is not one of {', '.join(CLASSES)}")


@dataclass(frozen=True)
class Running:
    """One running call: its submission and key ordinals, its submission's `per_target`, and when it is expected to
    end on the scheduler's clock."""

    call_id: str
    submission: int
    key: int
    per_target: int
    ends_at: float


@dataclass(frozen=True)
class Snapshot:
    """What one tick reads: the slot count, the waiting and running calls, the held engagement ordinals and the
    credits."""

    slots: int
    items: tuple[Item, ...]
    running: tuple[Running, ...] = ()
    held: frozenset[int] = frozenset()
    credits: Credits = field(default_factory=Credits)


@dataclass(frozen=True)
class Start:
    """A call to start, its class, the rule that chose it, and the first later call in order that did not start."""

    call_id: str
    priority_class: str
    why: str
    runner_up: str | None


@dataclass(frozen=True)
class Defer:
    """A waiting call that keeps its place, and the first reason it could not start."""

    call_id: str
    reason: str


@dataclass(frozen=True)
class Decision:
    """The starts and the deferrals in walk order, and the credits to carry to the next tick."""

    starts: tuple[Start, ...]
    defers: tuple[Defer, ...]
    credits: Credits


def _ordered(items: tuple[Item, ...]) -> list[Item]:
    # Class, then the submission by its earliest waiting call, then rank and enqueue order inside it. The submission's
    # ordinal breaks a tie between two submissions and the call id one on enqueue order, so the order never depends on
    # how the snapshot listed its rows.
    first: dict[int, int] = {}
    for item in items:
        first[item.submission] = min(first.get(item.submission, item.enq), item.enq)
    return sorted(items, key=lambda item: (_CLASS_NUMBER[item.priority_class], first[item.submission],
                                           item.submission, item.rank, item.enq, item.call_id))


def _price(item: Item) -> int:
    # What a call takes from its class's credit: its expected seconds, and a call with none still pays one.
    return max(item.cost, 1)


def _rounds(owed: int, earns: int) -> int:
    # The whole rounds a class needs to earn `owed` more slot-seconds.
    return -(-owed // earns)


def decide(snapshot: Snapshot, now: float) -> Decision:
    """The calls to start on this tick and the reason each other waiting call waits, with the credits to carry. `now`
    is the caller's clock reading, carried so a replay passes the same value; this release's rule does not use it."""
    limit: dict[int, int] = {}
    for key, per_target in [(i.key, i.per_target) for i in snapshot.items] + [
            (r.key, r.per_target) for r in snapshot.running]:
        limit[key] = min(limit.get(key, per_target), per_target)
    workers: dict[int, int] = {}
    for item in snapshot.items:
        workers[item.submission] = min(workers.get(item.submission, item.workers), item.workers)
    on_key = Counter(run.key for run in snapshot.running)
    on_submission = Counter(run.submission for run in snapshot.running)
    in_flight = len(snapshot.running)

    def blocked(item: Item) -> str | None:
        if item.engagement in snapshot.held:
            return HELD
        if on_submission[item.submission] >= workers[item.submission]:
            return SUBMISSION_WORKERS
        if on_key[item.key] >= limit[item.key]:
            return TARGET_SLOT_BUSY
        return None

    why: dict[str, str] = {}

    def take(item: Item, reason: str) -> None:
        nonlocal in_flight
        why[item.call_id] = reason
        on_submission[item.submission] += 1
        on_key[item.key] += 1
        in_flight += 1

    ordered = _ordered(snapshot.items)
    for item in ordered:
        if item.priority_class in STRICT and in_flight < snapshot.slots and blocked(item) is None:
            take(item, CLASS_RANK)

    lists = {name: [item for item in ordered if item.priority_class == name] for name in SHARED}
    credit = {"P3": snapshot.credits.p3, "P4": snapshot.credits.p4}
    # Each class's walk position. A call passed over is started or blocked, and a blocked call stays blocked for the
    # rest of the tick, since the tick only adds starts.
    at = dict.fromkeys(SHARED, 0)
    while in_flight < snapshot.slots:
        heads: dict[str, Item] = {}
        for name in SHARED:
            calls = lists[name]
            while at[name] < len(calls) and (calls[at[name]].call_id in why or blocked(calls[at[name]]) is not None):
                at[name] += 1
            if at[name] < len(calls):
                heads[name] = calls[at[name]]
        if not heads:
            break
        payer = next((name for name in SHARED if name in heads and credit[name] >= _price(heads[name])), None)
        if payer is None:
            rounds = min(_rounds(_price(head) - credit[name], _EARNS[name]) for name, head in heads.items())
            for name in heads:
                credit[name] += rounds * _EARNS[name]
            continue
        credit[payer] -= _price(heads[payer])
        take(heads[payer], SHARE)
    # A class with no call left waiting carries nothing: one that had none at the start of the tick, which earned and
    # paid nothing on it, and one whose last call started.
    for name in SHARED:
        if all(item.call_id in why for item in lists[name]):
            credit[name] = 0

    starts: list[Start] = []
    defers: list[Defer] = []
    for n, item in enumerate(ordered):
        if item.call_id not in why:
            defers.append(Defer(item.call_id, blocked(item) or CAPACITY))
            continue
        runner_up = next((later.call_id for later in ordered[n + 1:]
                          if later.call_id not in why and later.engagement == item.engagement), None)
        starts.append(Start(item.call_id, item.priority_class, why[item.call_id], runner_up))
    return Decision(starts=tuple(starts), defers=tuple(defers), credits=Credits(p3=credit["P3"], p4=credit["P4"]))
