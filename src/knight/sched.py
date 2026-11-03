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
ordinal number given the first time `add` sees it, in the order submissions are added and then in row order. A call's
enqueue number is its submission's place times `STRIDE`, plus its index in the submission. Each submission's place
is given the first time the scheduler sees it: in admission order, as `seen` is shown the queued submissions on each
poll of the pump (pump.py), or when `add` is given one it has not seen. The place is kept, so a submission taken up
again after its batch ended keeps its place among those admitted after it; the scheduler keeps one number for each
submission it has seen. A call's key and rank come from `dispatch._key` and `dispatch._rank`,
read from its call document, which are the dispatcher's own and the only definitions of either; a call's class and
cost are its row's, set at admission. A call handed back keeps its enqueue number, so it keeps its place.

`set_held` also takes the submissions parked: their waiting calls are left out of the snapshot, so nothing of
them starts or is recorded, while the other submissions of their engagement go on (pump.py parks the batches beside
one whose run is pausing, before that batch ends and its engagement is held).

An assignment not yet handed to a worker goes back to its place when its engagement is held or its submission parked,
when a worker of its
submission gives up (`pick_for`'s `give_up`), and when the submission's batch is over (`ended`), which also forgets
the submission's waiting calls: they stay queued in queue.db for the next time the submission is added. A call
handed out is counted as running until `finished` or `gave_back` names it. A start that goes back unrun, and one not
acted on because its record could not be written, gives its class back the share credit it paid, so a call is paid
for once.

Once `record` hands it a recorder (knightd's commit service, commitsvc.py), the scheduler records what it decides
before it acts on it. For each start, in decide()'s order, it asks the recorder to write the tick's snapshot frame to
the journal (schedjournal.py) and a `sched` dispatch entry naming it, and only once that is done assigns the call, so
no worker is handed a call whose decision is not in the chain. A start that cannot be recorded is not acted on: the
call keeps waiting in its place, its engagement is held at once, nothing more of it is recorded or started on that
tick (a start of it recorded earlier on the tick goes back to its place, as a hold sends it), and `on_unwritten` is
told, which holds it `sched_unwritten` and names it in run/knightd.log (pump.py). It stays
held, and nothing of it is recorded, until the held set handed to `set_held` lets it go.
A deferral is recorded only when a call's reason differs from the reason last recorded for it, which starts as its
row's `wait_reason`, and the recorder sets that row's `wait_reason` after it writes the entry, and clears it
after it writes a dispatch. Each entry is one chain
append, so a tick writes at most `DEFER_WINDOW` deferral entries: those of the first waiting calls in decide()'s
order whose reason changed, those nearest to starting. A call whose reason did not change, or whose engagement is held
for an unwritten record, writes nothing and takes no place among them. The changed reason of a call further back is
written on a later tick.

The scheduler has one lock and one condition and starts no thread of its own (the workers that ask it drive it). It
writes nothing itself: not the chain, not queue.db, not a file; the recorder does, on its own thread, while the
scheduler waits under its lock. `slots` is `[scheduler] slots` in knight.toml (`configured_slots`).
"""

from __future__ import annotations

import json
import threading
import time
import tomllib
from collections import deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Protocol

from knight import decide, dispatch, paths, schedjournal
from knight.queuestore import Row, Submission

# A submission's place apart from the next one's in enqueue numbers: more than the calls admission takes in one
# submission (admission.MAX_CALLS), so a call's index fits under it.
STRIDE = 1 << 14
# How often a worker waiting in `pick_for` asks its `give_up` again.
HOLD_SECONDS: float = 0.1
# How often, on the scheduler's clock, a waiting worker runs a tick while any call waits.
CLOCK_SECONDS: float = 1
SCHEDULER_KEYS = ("slots",)
# How many deferral entries a tick may write: those of the first calls in decide()'s order whose reason changed.
DEFER_WINDOW = 16


class SchedError(Exception):
    pass


class Recorder(Protocol):
    """What records the scheduler's decisions: knightd's commit service. Each raises when it cannot record."""

    def dispatch(self, engagement: str, start: decide.Start, frame: schedjournal.Frame, tick: int) -> object: ...

    def defer(self, engagement: str, deferral: decide.Defer, frame: schedjournal.Frame) -> object: ...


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
    out, in the order decide() started them. `items` holds the item of each row `add` was given, in row order, and
    `block` its journal block once a frame needs it."""

    def __init__(self, sub: Submission, ordinal: int) -> None:
        self.engagement = sub.engagement
        self.ordinal = ordinal
        self.calls: set[str] = set()
        self.waiting: set[str] = set()
        self.assigned: deque[str] = deque()
        self.items: list[decide.Item] = []
        self.block: schedjournal.Block | None = None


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
        # Each submission's place in admission order, kept once given (module docstring).
        self._order: dict[str, int] = {}
        # Every call held, waiting or started, with the item `add` built for it and its place.
        self._items: dict[str, decide.Item] = {}
        self._places: dict[str, _Place] = {}
        # The calls started and not yet finished or given back: assigned, handed out or taken.
        self._running: dict[str, decide.Running] = {}
        # What each running call started by share paid its class, given back if the call goes back unrun.
        self._paid: dict[str, tuple[str, int]] = {}
        self._held: frozenset[str] = frozenset()
        self._parked: frozenset[str] = frozenset()
        self._credits = decide.Credits()
        self._last: decide.Decision | None = None
        self._ticked = clock()
        self._ticks = 0
        # What records each decision before it is acted on, and what is told of one that could not be recorded.
        self._recorder: Recorder | None = None
        self._on_unwritten: Callable[[str, str], None] | None = None
        # The engagements held because a record of theirs could not be written; nothing of them is recorded.
        self._unwritten: set[str] = set()
        # The reason last recorded for each waiting call, or its row's wait_reason.
        self._reasons: dict[str, str | None] = {}

    def record(self, recorder: Recorder, on_unwritten: Callable[[str, str], None]) -> None:
        """Record every decision through `recorder` before acting on it; `on_unwritten(engagement, why)` is told of
        each engagement held because a record could not be written. It is called under the scheduler's lock, so it
        may not call the scheduler."""
        with self._cond:
            self._recorder = recorder
            self._on_unwritten = on_unwritten

    def seen(self, sub_ids: Iterable[str]) -> None:
        """`sub_ids` were admitted in this order: give each the scheduler has not seen the next place."""
        with self._cond:
            for sub_id in sub_ids:
                self._order.setdefault(sub_id, len(self._order))

    def add(self, sub: Submission, rows: Iterable[Row]) -> None:
        """Hold `sub`'s waiting `rows`, in the order its batch is given them, and tick."""
        rows = list(rows)
        with self._cond:
            if sub.sub_id in self._subs:
                raise SchedError(f"submission {sub.sub_id} is already held")
            if any(r.call_id in self._items for r in rows) or len({r.call_id for r in rows}) != len(rows):
                raise SchedError(f"submission {sub.sub_id} holds a call the scheduler already holds")
            if any(type(r.idx) is not int or not 0 <= r.idx < STRIDE for r in rows):
                raise SchedError(f"submission {sub.sub_id} holds a call index outside 0 to {STRIDE - 1}")
            place = self._order.setdefault(sub.sub_id, len(self._order))
            docs = [_document(row) for row in rows]
            # Only the operator orders calls: another client's rank is treated as absent (admission.py counts it).
            rank = dispatch._rank if sub.client_kind == "operator" else (lambda doc: dispatch.UNRANKED)
            engagement = self._engagements.setdefault(sub.engagement, len(self._engagements))
            held = _Sub(sub, self._sub_ordinals)
            self._sub_ordinals += 1
            self._subs[sub.sub_id] = held
            for index, (row, doc) in enumerate(zip(rows, docs, strict=True)):
                key = self._keys.setdefault(dispatch._key(doc), len(self._keys))
                self._items[row.call_id] = decide.Item(
                    call_id=row.call_id, engagement=engagement, submission=held.ordinal,
                    priority_class=row.priority_class, rank=rank(doc), enq=place * STRIDE + row.idx, key=key,
                    cost=row.cost, per_target=sub.per_target, workers=sub.workers)
                held.items.append(self._items[row.call_id])
                self._reasons[row.call_id] = row.wait_reason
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
            self._paid.pop(call_id, None)
            self._drop(call_id)
            self._tick()

    def gave_back(self, call_id: str) -> None:
        """`call_id` was handed out and not run: its slot is free, and it waits again in its place."""
        with self._cond:
            self._handed(call_id)
            self._unassign(call_id)
            self._tick()

    def set_held(self, engagements: Iterable[str], parked: Iterable[str] = ()) -> None:
        """The engagements that may start nothing, and the submissions `parked`, which may start nothing while the
        rest of their engagement goes on. Their assignments not yet handed out go back to their places. An engagement
        held because a record could not be written stays so until `engagements` leaves it out."""
        with self._cond:
            self._set_held(frozenset(engagements), frozenset(parked))

    def sync_held(self, read: Callable[[], Iterable[str]], parked: Iterable[str] = ()) -> None:
        """`set_held` with the engagements `read()` returns, read under the scheduler's lock. A hold placed by a
        record that could not be written lands under the same lock (`record`'s `on_unwritten`), so a read never
        predates one and lets its engagement go."""
        with self._cond:
            self._set_held(frozenset(read()), frozenset(parked))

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

    def _set_held(self, held: frozenset[str], parked: frozenset[str]) -> None:
        if held == self._held and parked == self._parked:
            return
        self._held, self._parked = held, parked
        self._unwritten &= held
        for sub_id, sub in self._subs.items():
            if sub.engagement in held or sub_id in parked:
                while sub.assigned:
                    self._unassign(sub.assigned.popleft())
        self._tick()

    def _snapshot(self) -> decide.Snapshot:
        held = frozenset(self._engagements[e] for e in self._held if e in self._engagements)
        waiting = [self._items[c] for sub_id, sub in self._subs.items() if sub_id not in self._parked
                   for c in sub.waiting]
        return decide.Snapshot(slots=self.slots, items=tuple(sorted(waiting, key=lambda item: item.enq)),
                               running=tuple(self._running.values()), held=held, credits=self._credits)

    def _tick(self) -> None:
        now = self.clock()
        self._ticked = now
        self._ticks += 1
        snapshot = self._snapshot()
        decision = decide.decide(snapshot, now)
        self._last = decision
        self._credits = decision.credits
        recorder = self._recorder
        starts = decision.starts if recorder is None else self._record(recorder, snapshot, now, decision)
        acted = {start.call_id for start in starts}
        for start in decision.starts:
            if start.why == decide.SHARE and start.call_id not in acted:
                # Not acted on, so not paid for.
                self._refund(start.priority_class, decide._price(self._items[start.call_id]))
        for start in starts:
            item = self._items[start.call_id]
            if start.why == decide.SHARE:
                self._paid[start.call_id] = (start.priority_class, decide._price(item))
            sub = self._subs[self._places[start.call_id].sub_id]
            sub.waiting.remove(start.call_id)
            sub.assigned.append(start.call_id)
            self._running[start.call_id] = decide.Running(
                call_id=item.call_id, submission=item.submission, key=item.key, per_target=item.per_target,
                ends_at=now + item.cost)
        if starts:
            self._cond.notify_all()

    def _record(self, recorder: Recorder, snapshot: decide.Snapshot, now: float,
                decision: decide.Decision) -> tuple[decide.Start, ...]:
        """Record the tick's starts and its changed deferrals (module docstring); return the starts recorded."""
        built: list[schedjournal.Frame] = []

        def frame() -> schedjournal.Frame:
            if not built:
                built.append(self._frame(snapshot, now))
            return built[0]

        started: list[decide.Start] = []
        for start in decision.starts:
            engagement = self._engagement_of(start.call_id)
            if engagement in self._unwritten:
                continue
            try:
                recorder.dispatch(engagement, start, frame(), self._ticks)
            except Exception as exc:  # noqa: BLE001 - whatever stops the record stops the start
                self._not_written(engagement, f"the dispatch record of call {start.call_id} could not be written "
                                              f"({type(exc).__name__}: {exc}), so the call was not started")
                continue
            # The recorder cleared the row's reason; a call that waits again has its reason recorded afresh.
            self._reasons[start.call_id] = None
            started.append(start)
        tried = 0
        for deferral in decision.defers:
            if tried == DEFER_WINDOW:
                break
            if self._reasons.get(deferral.call_id) == deferral.reason:
                continue
            engagement = self._engagement_of(deferral.call_id)
            if engagement in self._unwritten:
                continue
            # Only a deferral that would be written takes a place in the window, so calls whose reason has not
            # changed, such as those of a held engagement, cannot keep a later call's reason from being written.
            tried += 1
            try:
                recorder.defer(engagement, deferral, frame())
            except Exception as exc:  # noqa: BLE001 - a deferral not recorded holds its engagement as a start does
                self._not_written(engagement, f"the deferral record of call {deferral.call_id} could not be written "
                                              f"({type(exc).__name__}: {exc})")
                continue
            self._reasons[deferral.call_id] = deferral.reason
        return tuple(s for s in started if self._engagement_of(s.call_id) not in self._unwritten)

    def _not_written(self, engagement: str, why: str) -> None:
        """Hold `engagement` at once, as `set_held` holds one, record nothing more of it, and say why."""
        self._unwritten.add(engagement)
        self._held = self._held | {engagement}
        for sub in self._subs.values():
            if sub.engagement == engagement:
                while sub.assigned:
                    self._unassign(sub.assigned.popleft())
        if self._on_unwritten is not None:
            self._on_unwritten(engagement, why)

    def _engagement_of(self, call_id: str) -> str:
        return self._subs[self._places[call_id].sub_id].engagement

    def _frame(self, snapshot: decide.Snapshot, now: float) -> schedjournal.Frame:
        """The journal frame of `snapshot`: each submission's block and the bitmap of its waiting calls."""
        waiting: dict[str, list[int]] = {}
        for item in snapshot.items:
            place = self._places[item.call_id]
            waiting.setdefault(place.sub_id, []).append(place.index)
        parts: list[tuple[schedjournal.Block, str]] = []
        for sub_id in sorted(waiting, key=lambda s: self._subs[s].ordinal):
            sub = self._subs[sub_id]
            if sub.block is None:
                sub.block = schedjournal.make_block(sub.items)
            parts.append((sub.block, schedjournal.bitmap(len(sub.items), waiting[sub_id])))
        return schedjournal.make_frame(snapshot, now, parts)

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
        """A started call waits again, under the item `add` built for it, so in its place, and its class gets back
        what the start paid, so the call is paid for once when it starts again."""
        del self._running[call_id]
        paid = self._paid.pop(call_id, None)
        if paid is not None:
            self._refund(*paid)
        self._subs[self._places[call_id].sub_id].waiting.add(call_id)

    def _refund(self, priority_class: str, price: int) -> None:
        if priority_class == "P3":
            self._credits = replace(self._credits, p3=self._credits.p3 + price)
        elif priority_class == "P4":
            self._credits = replace(self._credits, p4=self._credits.p4 + price)

    def _drop(self, call_id: str) -> None:
        """Forget a call that is not running, and its submission once it holds no call."""
        sub_id = self._places.pop(call_id).sub_id
        del self._items[call_id]
        self._reasons.pop(call_id, None)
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
