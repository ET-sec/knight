"""A simulated clock and an in-memory queue that drive decide(), for scenarios S4, S5 and S6 (system-design.md
section 16.4) in tests/test_sched_scenarios.py.

`Sim` holds submissions and their calls as knightd's scheduler (src/knight/sched.py `Scheduler`) holds them, and asks
`decide.decide`, the function the scheduler asks, after every event of an event heap: a submission arrives, or a
running call ends. It builds each snapshot by the scheduler's rules. An engagement, a submission and a target key are
each numbered the first time they are seen, in the order submissions arrive and then in row order, and each call's
enqueue number is its submission's number times `sched.STRIDE` plus its index, as the scheduler gives it to
submissions in admission order. A call's key and rank come from `dispatch._key` and `dispatch._rank` on its call
document. The waiting calls are listed in enqueue order, and the credits each decision returns are carried to the next
tick. A started call counts as running from the tick that starts it, expected to end at that tick plus its cost, as
`Scheduler._tick` counts it. It ends when its duration has passed, which is its cost unless the scenario says
otherwise.

The scheduler also ticks once a second while a call waits. A tick on an unchanged snapshot starts nothing and leaves
the credits as they are, so the simulation ticks on events alone.

Nothing here sleeps or reads a clock: time is a number the event heap moves. After every tick the simulation checks
that no more calls run than the slots and that no target key runs more calls than its limit, and it keeps what ran,
when, and which calls were running and waiting after each tick, for the scenarios to measure.
"""

from __future__ import annotations

import heapq
import itertools
import json
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

from knight import decide, dispatch, sched
from knight.decide import Item, Running, Snapshot


@dataclass(frozen=True)
class Call:
    """One call of a submission: its target, class, plan rank (None for unranked), cost in expected seconds, and its
    duration, the seconds it really runs (its cost when None)."""

    target: str
    priority_class: str = "P3"
    rank: int | None = None
    cost: int = 60
    duration: float | None = None
    lane: str = "recon"
    tool: str = "nmap"

    def document(self) -> dict[str, Any]:
        doc: dict[str, Any] = {"lane": self.lane, "tool": self.tool, "target": self.target, "run_id": "r1"}
        if self.rank is not None:
            doc["rank"] = self.rank
        return doc

    def payload(self) -> bytes:
        """Its call document as a queue row holds it."""
        return json.dumps(self.document()).encode()


@dataclass
class Ran:
    """What happened to one call: its item, when its submission arrived, when it started and when it ended (None
    while it has not)."""

    item: Item
    arrived: float
    began: float | None = None
    ended: float | None = None


@dataclass(frozen=True)
class Moment:
    """The calls running and waiting just after the tick at `at`, which hold until the next moment."""

    at: float
    running: tuple[Running, ...]
    waiting: tuple[Item, ...]


@dataclass(order=True)
class _Event:
    at: float
    seq: int
    act: Callable[[], None] = field(compare=False)


class Sim:
    """decide() on a simulated clock from 0, with `slots` slots (module docstring)."""

    def __init__(self, slots: int) -> None:
        self.slots = slots
        self.now = 0.0
        self.credits = decide.Credits()
        self.ran: dict[str, Ran] = {}
        self.moments: list[Moment] = []
        self.decisions = 0
        self._events: list[_Event] = []
        self._seq = itertools.count()
        self._engagements: dict[str, int] = {}
        self._keys: dict[str, int] = {}
        self._subs = itertools.count()
        self._ids = itertools.count()
        self._waiting: dict[str, Item] = {}
        self._running: dict[str, Running] = {}
        self._duration: dict[str, float] = {}

    def submit(self, at: float, calls: Sequence[Call], engagement: str = "eng-a",
               workers: int = dispatch.DEFAULT_WORKERS, per_target: int = dispatch.DEFAULT_PER_TARGET) -> list[str]:
        """A submission of `calls` that arrives at `at`; the call ids it will hold, in row order."""
        ids = [f"c{next(self._ids)}" for _ in calls]

        def arrive() -> None:
            # The scheduler's `add`: the engagement, submission and keys numbered when first seen, then row order.
            number = self._engagements.setdefault(engagement, len(self._engagements))
            sub = next(self._subs)
            for index, (call_id, call) in enumerate(zip(ids, calls, strict=True)):
                doc = call.document()
                key = self._keys.setdefault(dispatch._key(doc), len(self._keys))
                item = Item(call_id=call_id, engagement=number, submission=sub, priority_class=call.priority_class,
                            rank=dispatch._rank(doc), enq=sub * sched.STRIDE + index, key=key, cost=call.cost,
                            per_target=per_target, workers=workers)
                self._waiting[call_id] = item
                self._duration[call_id] = float(call.cost if call.duration is None else call.duration)
                self.ran[call_id] = Ran(item=item, arrived=self.now)

        self._at(at, arrive)
        return ids

    def run(self, until: float) -> None:
        """Every event up to `until`, each followed by a tick; the clock then reads `until`."""
        while self._events and self._events[0].at <= until:
            event = heapq.heappop(self._events)
            self.now = event.at
            event.act()
            self._tick()
        self.now = until

    def _at(self, at: float, act: Callable[[], None]) -> None:
        heapq.heappush(self._events, _Event(at, next(self._seq), act))

    def _tick(self) -> None:
        snapshot = Snapshot(slots=self.slots, items=tuple(sorted(self._waiting.values(), key=lambda item: item.enq)),
                            running=tuple(self._running.values()), credits=self.credits)
        decision = decide.decide(snapshot, self.now)
        self.decisions += 1
        self.credits = decision.credits
        for start in decision.starts:
            item = self._waiting.pop(start.call_id)
            self._running[item.call_id] = Running(call_id=item.call_id, submission=item.submission, key=item.key,
                                                  per_target=item.per_target, ends_at=self.now + item.cost)
            self.ran[item.call_id].began = self.now
            self._at(self.now + self._duration[item.call_id], self._end(item.call_id))
        self._check(snapshot)
        self.moments.append(Moment(self.now, tuple(self._running.values()), tuple(self._waiting.values())))

    def _end(self, call_id: str) -> Callable[[], None]:
        def end() -> None:
            del self._running[call_id]
            self.ran[call_id].ended = self.now
        return end

    def _check(self, snapshot: Snapshot) -> None:
        assert len(self._running) <= self.slots, f"{len(self._running)} calls run on {self.slots} slots"
        limit: dict[int, int] = {}
        for row in (*snapshot.items, *snapshot.running):
            limit[row.key] = min(limit.get(row.key, row.per_target), row.per_target)
        for key, count in Counter(r.key for r in self._running.values()).items():
            assert count <= limit[key], f"{count} calls run on key {key}, whose limit is {limit[key]}"


def spans(sim: Sim, start: float, end: float) -> list[tuple[float, float, Moment]]:
    """Each moment's stretch of the simulated clock inside [start, end), with the moment."""
    out = []
    for moment, after in itertools.zip_longest(sim.moments, sim.moments[1:]):
        lo = max(moment.at, start)
        hi = min(after.at if after is not None else sim.now, end)
        if hi > lo:
            out.append((lo, hi, moment))
    return out


def slot_seconds(ran: Ran, start: float, end: float) -> float:
    """The slot-seconds `ran` used inside [start, end)."""
    if ran.began is None:
        return 0.0
    finish = ran.ended if ran.ended is not None else end
    return max(0.0, min(finish, end) - max(ran.began, start))
