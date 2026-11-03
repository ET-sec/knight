"""The scheduler's rule: which waiting calls start on one tick, and why each other call waits.

`decide(snapshot, now)` is a pure function. It reads only the `Snapshot` it is given and returns a `Decision`; it
keeps nothing between calls, changes nothing it is given, and imports nothing that reads a clock, a file, a thread
or randomness (tests/test_decide.py reads its import list). The same snapshot and `now` give the same decision,
which is what lets a recorded decision be replayed.

A snapshot holds no target, engagement id or call document. Engagements, submissions and target keys are ordinal
numbers the caller assigned in a fixed row order, since the rule needs only to tell them apart. The caller also
computes each call's rank with `dispatch._rank`, so a rank is 1 to `dispatch.MAX_RANK`, or `dispatch.UNRANKED` for a
call with none, and unranked calls sort last by their number alone.

The order of the waiting calls is their class (P1 first, then P2, P3 and P4), then plan rank, then enqueue order.
The walk takes each call in that order and starts it when all of these hold, and otherwise gives it the first that
fails as its reason:

1. its engagement is not held (`held`);
2. its submission runs fewer calls than its worker count (`submission_workers`);
3. its target key runs fewer calls than the key's limit, the smallest `per_target` among the waiting and running rows
   on that key, so the stricter submission wins (`target_slot_busy`);
4. the calls running plus those started on this tick are fewer than the slots (`capacity`).

A call the walk skips keeps its place, and a call after it may start. Each start names the first later call in the
order that did not start on this tick as its runner-up. In this release P3 and P4 are ordered by their class number
alone, and the credits come back as they were given. Nothing in this release makes a P1 call.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

# The priority classes, highest first. queuestore.PRIORITY_CLASSES holds the same four.
CLASSES = ("P1", "P2", "P3", "P4")
_CLASS_NUMBER = {name: number for number, name in enumerate(CLASSES)}

# Why a waiting call did not start, in the order the walk checks them.
HELD = "held"
SUBMISSION_WORKERS = "submission_workers"
TARGET_SLOT_BUSY = "target_slot_busy"
CAPACITY = "capacity"
REASONS = (HELD, SUBMISSION_WORKERS, TARGET_SLOT_BUSY, CAPACITY)

# Why a call started: it was the first startable call in class, rank and enqueue order.
CLASS_RANK = "class_rank"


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


def _order(item: Item) -> tuple[int, int, int, str]:
    # The call id last breaks a tie on enqueue order, so the order never depends on how the snapshot listed its rows.
    return _CLASS_NUMBER[item.priority_class], item.rank, item.enq, item.call_id


def decide(snapshot: Snapshot, now: float) -> Decision:
    """The calls to start on this tick and the reason each other waiting call waits. `now` is the caller's clock
    reading, carried so a replay passes the same value; this release's rule does not use it."""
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

    ordered = sorted(snapshot.items, key=_order)
    reasons: list[str | None] = []
    for item in ordered:
        if item.engagement in snapshot.held:
            reasons.append(HELD)
        elif on_submission[item.submission] >= workers[item.submission]:
            reasons.append(SUBMISSION_WORKERS)
        elif on_key[item.key] >= limit[item.key]:
            reasons.append(TARGET_SLOT_BUSY)
        elif in_flight >= snapshot.slots:
            reasons.append(CAPACITY)
        else:
            reasons.append(None)
            on_submission[item.submission] += 1
            on_key[item.key] += 1
            in_flight += 1

    starts: list[Start] = []
    defers: list[Defer] = []
    for n, (item, reason) in enumerate(zip(ordered, reasons, strict=True)):
        if reason is not None:
            defers.append(Defer(item.call_id, reason))
            continue
        runner_up = next((later.call_id for later, why in zip(ordered[n + 1:], reasons[n + 1:], strict=True)
                          if why is not None), None)
        starts.append(Start(item.call_id, item.priority_class, CLASS_RANK, runner_up))
    return Decision(starts=tuple(starts), defers=tuple(defers), credits=snapshot.credits)
