"""knightd's scheduler: it holds every admitted call's scheduling fields, asks decide() on each event and hands each
batch worker the call it may start.

`Scheduler` keeps, in memory, each waiting call of every submission handed to it (`add`), the calls it has started
and not yet seen end, the engagements that may start nothing (`set_held`) and the share credits `decide()` returns.
On each event it builds a `decide.Snapshot` and asks `decide.decide` which calls start: when a submission is added,
when a call is taken, finished or given back, when the held set changes, and every `CLOCK_SECONDS` on its clock while
a worker waits and any call waits. Each start is an assignment to the call's submission, counted as running from
then on, so the next tick never gives its slot away. A batch worker asks `pick_for` for its submission's next call
and is handed the place of an assigned call in the rows given to `add`, the place `dispatch.execute_many` takes from
its `pick` hook.

The snapshot holds no target, engagement id or call document. Each engagement, submission and target key is an
ordinal number given the first time `add` sees it, in the order submissions are added and then in row order, and each
call's enqueue number is given the same way. A call's key and rank come from `dispatch._key` and `dispatch._rank`,
read from its call document, which are the dispatcher's own and the only definitions of either; a call's class and
cost are its row's, set at admission. A call handed back keeps its enqueue number, so it keeps its place.

An assignment not yet handed to a worker goes back to its place when its engagement is held, when a worker of its
submission gives up (`pick_for`'s `give_up`), and when the submission's batch is over (`ended`), which also forgets
the submission's waiting calls: they stay queued in queue.db for the next time the submission is added. A call
handed out is counted as running until `finished` or `gave_back` names it.

The scheduler has one lock and one condition, starts no thread of its own (the workers that ask it drive it) and
writes nothing: not the chain, not queue.db, not a file. `slots` is `[scheduler] slots` in knight.toml
(`configured_slots`).
"""

from __future__ import annotations

import json
import threading
import time
import tomllib
from collections import deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from knight import decide, dispatch, paths
from knight.queuestore import Row, Submission

# How often a worker waiting in `pick_for` asks its `give_up` again.
HOLD_SECONDS: float = 0.1
# How often, on the scheduler's clock, a waiting worker runs a tick while any call waits.
CLOCK_SECONDS: float = 1
SCHEDULER_KEYS = ("slots",)


class SchedError(Exception):
    pass


def config_path() -> Path:
    return paths.home() / "knight.toml"


def configured_slots(path: Path | None = None) -> int:
    """The slots one knightd runs calls in: `[scheduler] slots` in knight.toml, else `dispatch.MAX_WORKERS`. Raise
    SchedError naming the file for an unknown key or a value that is not a whole number from 1 to MAX_WORKERS."""
    path = path or config_path()
    if not path.exists():
        return dispatch.MAX_WORKERS
    try:
        doc = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise SchedError(f"cannot read {path}: {exc}") from exc
    if "scheduler" not in doc:
        return dispatch.MAX_WORKERS
    table = doc["scheduler"]
    if not isinstance(table, dict):
        raise SchedError(f"{path} [scheduler] must be a table holding slots, not {table!r}")
    unknown = sorted(set(table) - set(SCHEDULER_KEYS))
    if unknown:
        raise SchedError(f"{path} [scheduler] holds unknown keys {unknown}; it takes {list(SCHEDULER_KEYS)}")
    if "slots" not in table:
        return dispatch.MAX_WORKERS
    value = table["slots"]
    if not _whole_slots(value):
        raise SchedError(f"{path} [scheduler] slots must be a whole number from 1 to {dispatch.MAX_WORKERS}, "
                         f"not {value!r}")
    return int(value)


def _whole_slots(value: object) -> bool:
    return type(value) is int and 1 <= value <= dispatch.MAX_WORKERS


@dataclass(frozen=True)
class _Place:
    """Where a call came from: its submission and its place in the rows given to `add`."""

    sub_id: str
    index: int


class _Sub:
    """One added submission: its engagement, its ordinal, its calls still held, and its assignments not yet handed
    out, in the order decide() started them."""

    def __init__(self, sub: Submission, ordinal: int) -> None:
        self.engagement = sub.engagement
        self.ordinal = ordinal
        self.calls: set[str] = set()
        self.waiting: set[str] = set()
        self.assigned: deque[str] = deque()


class Scheduler:
    """The calls of every submission knightd runs, and which of them may start now (module docstring)."""

    def __init__(self, slots: int, clock: Callable[[], float] = time.monotonic) -> None:
        if not _whole_slots(slots):
            raise SchedError(f"slots must be a whole number from 1 to {dispatch.MAX_WORKERS}, not {slots!r}")
        self.slots = slots
        self.clock = clock
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._subs: dict[str, _Sub] = {}
        self._engagements: dict[str, int] = {}
        self._keys: dict[str, int] = {}
        self._sub_ordinals = 0
        self._enq = 0
        # Every call held, waiting or started, with the item `add` built for it and its place.
        self._items: dict[str, decide.Item] = {}
        self._places: dict[str, _Place] = {}
        # The calls started and not yet finished or given back: assigned, handed out or taken.
        self._running: dict[str, decide.Running] = {}
        self._held: frozenset[str] = frozenset()
        self._credits = decide.Credits()
        self._last: decide.Decision | None = None
        self._ticked = clock()

    def add(self, sub: Submission, rows: Iterable[Row]) -> None:
        """Hold `sub`'s waiting `rows`, in the order its batch is given them, and tick."""
        rows = list(rows)
        with self._cond:
            if sub.sub_id in self._subs:
                raise SchedError(f"submission {sub.sub_id} is already held")
            if any(r.call_id in self._items for r in rows) or len({r.call_id for r in rows}) != len(rows):
                raise SchedError(f"submission {sub.sub_id} holds a call the scheduler already holds")
            docs = [_document(row) for row in rows]
            engagement = self._engagements.setdefault(sub.engagement, len(self._engagements))
            held = _Sub(sub, self._sub_ordinals)
            self._sub_ordinals += 1
            self._subs[sub.sub_id] = held
            for index, (row, doc) in enumerate(zip(rows, docs, strict=True)):
                key = self._keys.setdefault(dispatch._key(doc), len(self._keys))
                self._items[row.call_id] = decide.Item(
                    call_id=row.call_id, engagement=engagement, submission=held.ordinal,
                    priority_class=row.priority_class, rank=dispatch._rank(doc), enq=self._enq, key=key,
                    cost=row.cost, per_target=sub.per_target, workers=sub.workers)
                self._enq += 1
                self._places[row.call_id] = _Place(sub.sub_id, index)
                held.calls.add(row.call_id)
                held.waiting.add(row.call_id)
            self._tick()

    def ended(self, sub_id: str) -> None:
        """The batch of `sub_id` is over: forget its calls still waiting, or assigned and not handed out, which stay
        queued for the next time the submission is added, and tick. A call handed out stays until it is finished or
        given back."""
        with self._cond:
            held = self._subs.get(sub_id)
            if held is None:
                return
            while held.assigned:
                self._unassign(held.assigned.popleft())
            for call_id in list(held.waiting):
                self._drop(call_id)
            self._tick()

    def pick_for(self, sub_id: str, give_up: Callable[[], bool]) -> int | None:
        """The place of the next call of `sub_id` that decide() has started, waiting until it starts one. None when
        the submission has no call waiting or assigned, or once `give_up()` is true, asked every HOLD_SECONDS outside
        the lock; a give-up hands the submission's assignments not yet handed out back to their places."""
        while True:
            with self._cond:
                found, more = self._hand_out(sub_id)
                if found is not None or not more:
                    return found
            if give_up():
                with self._cond:
                    self._give_back_assigned(sub_id)
                return None
            with self._cond:
                found, more = self._hand_out(sub_id)
                if found is not None or not more:
                    return found
                if self.clock() - self._ticked >= CLOCK_SECONDS:
                    self._tick()
                else:
                    self._cond.wait(HOLD_SECONDS)

    def took(self, call_id: str) -> None:
        """A worker took `call_id`, handed to it by `pick_for`."""
        with self._cond:
            self._handed(call_id)
            self._tick()

    def finished(self, call_id: str) -> None:
        """`call_id` ended, run or refused: its slot is free and the scheduler forgets it."""
        with self._cond:
            self._handed(call_id)
            del self._running[call_id]
            self._drop(call_id)
            self._tick()

    def gave_back(self, call_id: str) -> None:
        """`call_id` was handed out and not run: its slot is free, and it waits again in its place."""
        with self._cond:
            self._handed(call_id)
            self._unassign(call_id)
            self._tick()

    def set_held(self, engagements: Iterable[str]) -> None:
        """The engagements that may start nothing. Their assignments not yet handed out go back to their places."""
        held = frozenset(engagements)
        with self._cond:
            if held == self._held:
                return
            self._held = held
            for sub in self._subs.values():
                if sub.engagement in held:
                    while sub.assigned:
                        self._unassign(sub.assigned.popleft())
            self._tick()

    @property
    def credits(self) -> decide.Credits:
        with self._cond:
            return self._credits

    def snapshot(self) -> decide.Snapshot:
        """What the next tick reads."""
        with self._cond:
            return self._snapshot()

    def decision(self) -> decide.Decision | None:
        """The last tick's decision, or None before the first."""
        with self._cond:
            return self._last

    # Everything below runs under the lock.

    def _snapshot(self) -> decide.Snapshot:
        held = frozenset(self._engagements[e] for e in self._held if e in self._engagements)
        waiting = [self._items[c] for sub in self._subs.values() for c in sub.waiting]
        return decide.Snapshot(slots=self.slots, items=tuple(sorted(waiting, key=lambda item: item.enq)),
                               running=tuple(self._running.values()), held=held, credits=self._credits)

    def _tick(self) -> None:
        now = self.clock()
        self._ticked = now
        decision = decide.decide(self._snapshot(), now)
        self._last = decision
        self._credits = decision.credits
        for start in decision.starts:
            item = self._items[start.call_id]
            sub = self._subs[self._places[start.call_id].sub_id]
            sub.waiting.remove(start.call_id)
            sub.assigned.append(start.call_id)
            self._running[start.call_id] = decide.Running(
                call_id=item.call_id, submission=item.submission, key=item.key, per_target=item.per_target,
                ends_at=now + item.cost)
        if decision.starts:
            self._cond.notify_all()

    def _hand_out(self, sub_id: str) -> tuple[int | None, bool]:
        """The place of `sub_id`'s next assignment, taken off its list, and whether it has a call waiting."""
        sub = self._subs.get(sub_id)
        if sub is None:
            return None, False
        if sub.assigned:
            return self._places[sub.assigned.popleft()].index, True
        return None, bool(sub.waiting)

    def _give_back_assigned(self, sub_id: str) -> None:
        sub = self._subs.get(sub_id)
        if sub is None or not sub.assigned:
            return
        while sub.assigned:
            self._unassign(sub.assigned.popleft())
        self._tick()

    def _unassign(self, call_id: str) -> None:
        """A started call waits again, under the item `add` built for it, so in its place."""
        del self._running[call_id]
        self._subs[self._places[call_id].sub_id].waiting.add(call_id)

    def _drop(self, call_id: str) -> None:
        """Forget a call that is not running, and its submission once it holds no call."""
        sub_id = self._places.pop(call_id).sub_id
        del self._items[call_id]
        sub = self._subs[sub_id]
        sub.calls.discard(call_id)
        sub.waiting.discard(call_id)
        if not sub.calls:
            del self._subs[sub_id]

    def _handed(self, call_id: str) -> None:
        """Refuse a call that is not one `pick_for` handed out and nothing has finished or given back."""
        place = self._places.get(call_id)
        if call_id not in self._running or place is None or call_id in self._subs[place.sub_id].assigned:
            raise SchedError(f"call {call_id} is not one the scheduler handed to a worker")


def _document(row: Row) -> dict[str, Any]:
    try:
        doc = json.loads(row.payload or b"null")
    except ValueError as exc:
        raise SchedError(f"call {row.call_id} holds no call document: {exc}") from exc
    if not isinstance(doc, dict):
        raise SchedError(f"call {row.call_id} holds no call document")
    return doc
