"""An in-memory `queuestore.QueueStore`: the reference tests/queue_contract.py holds `SqliteQueue` to.

It keeps the same rules with plain dicts under one lock and nothing on disk: all rows or none, the cap counted inside
the same step as the insert, only the moves in `queuestore.MOVES`, a final row with no payload. It checks a new
submission with the same `queuestore.check_new` the file store uses, so both refuse the same input with the same
words; everything after that is its own.
"""

from __future__ import annotations

import threading
from collections.abc import Iterable, Sequence
from dataclasses import replace

from knight import queuestore
from knight.queuestore import FINAL, MOVES, QueueError, Row, Submission


class MemQueue:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._subs: dict[str, Submission] = {}
        self._calls: dict[str, Row] = {}
        self._epoch = 0

    def enqueue(self, submission: Submission, rows: Sequence[Row], cap: int) -> int | None:
        queuestore.check_new(submission, rows)
        with self._lock:
            if submission.sub_id in self._subs:
                raise QueueError(f"submission {submission.sub_id} is already in the queue")
            taken = [r.call_id for r in rows if r.call_id in self._calls]
            if taken:
                raise QueueError(f"call id {taken[0]} is already in the queue")
            unfinished = sum(1 for r in self._calls.values() if r.engagement == submission.engagement and r.state not in FINAL)
            if unfinished + len(rows) > cap:
                return None
            now = queuestore.now()
            self._subs[submission.sub_id] = replace(submission, admit_seq=None)
            for row in rows:
                self._calls[row.call_id] = replace(row, updated_at=now)
            return len(rows)

    def next_queued(self, sub_id: str, limit: int) -> list[Row]:
        with self._lock:
            found = sorted((r for r in self._calls.values() if r.sub_id == sub_id and r.state == "queued"), key=lambda r: r.idx)
            return found[:max(limit, 0)]

    def lease(self, call_id: str, epoch: int) -> bool:
        with self._lock:
            row = self._calls.get(call_id)
            if row is None or row.state != "queued":
                return False
            self._calls[call_id] = replace(row, state="leased", epoch=epoch, lease_count=row.lease_count + 1,
                                           updated_at=queuestore.now())
            return True

    def transition(self, call_id: str, to_state: str, **fields: object) -> bool:
        changes = queuestore.check_move(to_state, fields)
        with self._lock:
            row = self._calls.get(call_id)
            if row is None or to_state not in MOVES.get(row.state, frozenset()):
                return False
            if to_state == "queued":
                changes["epoch"] = None
            if to_state in FINAL:
                changes["payload"] = None
            self._calls[call_id] = replace(row, state=to_state, updated_at=queuestore.now(), **changes)  # type: ignore[arg-type]
            return True

    def refuse_queued(self, call_id: str, epoch: int, wait_reason: str) -> bool:
        if type(epoch) is not int:
            raise QueueError(f"the epoch {epoch!r} is not a whole number")
        queuestore.check_move("refused", {"wait_reason": wait_reason})
        with self._lock:
            row = self._calls.get(call_id)
            if row is None or row.state != "queued":
                return False
            self._calls[call_id] = replace(row, state="refused", epoch=epoch, lease_count=row.lease_count + 1,
                                           wait_reason=wait_reason, payload=None, updated_at=queuestore.now())
            return True

    def requeue_older(self, epoch: int) -> list[str]:
        with self._lock:
            moved = [r.call_id for r in self._ordered() if r.state == "leased" and r.epoch is not None and r.epoch < epoch]
            now = queuestore.now()
            for call_id in moved:
                self._calls[call_id] = replace(self._calls[call_id], state="queued", epoch=None, updated_at=now)
            return moved

    def rows(self, engagement: str | None = None, states: Iterable[str] | None = None) -> list[Row]:
        wanted = queuestore.check_states(states)
        with self._lock:
            return [r for r in self._ordered() if (engagement is None or r.engagement == engagement)
                    and (wanted is None or r.state in wanted)]

    def counts(self, engagement: str) -> dict[str, int]:
        with self._lock:
            found = dict.fromkeys(queuestore.STATES, 0)
            for row in self._calls.values():
                if row.engagement == engagement:
                    found[row.state] += 1
            return found

    def unfinished_engagements(self) -> list[str]:
        with self._lock:
            return sorted({r.engagement for r in self._calls.values() if r.state not in FINAL})

    def bump_epoch(self) -> int:
        with self._lock:
            self._epoch += 1
            return self._epoch

    def admit_seq(self, sub_id: str, seq: int) -> bool:
        with self._lock:
            sub = self._subs.get(sub_id)
            if sub is None or sub.admit_seq is not None:
                return False
            self._subs[sub_id] = replace(sub, admit_seq=seq)
            return True

    def submission(self, sub_id: str) -> Submission | None:
        with self._lock:
            return self._subs.get(sub_id)

    def withdraw(self, sub_id: str) -> bool:
        with self._lock:
            sub = self._subs.get(sub_id)
            mine = [r for r in self._calls.values() if r.sub_id == sub_id]
            if sub is None or sub.admit_seq is not None or any(r.state != "queued" for r in mine):
                return False
            for row in mine:
                del self._calls[row.call_id]
            del self._subs[sub_id]
            return True

    def wait(self, sub_id: str, reason: str | None) -> int:
        queuestore.check_move("queued", {"wait_reason": reason})
        with self._lock:
            mine = [r for r in self._calls.values() if r.sub_id == sub_id and r.state == "queued"]
            now = queuestore.now()
            for row in mine:
                self._calls[row.call_id] = replace(row, wait_reason=reason, updated_at=now)
            return len(mine)

    def set_wait(self, call_id: str, reason: str | None) -> bool:
        queuestore.check_move("queued", {"wait_reason": reason})
        with self._lock:
            row = self._calls.get(call_id)
            if row is None or row.state != "queued":
                return False
            self._calls[call_id] = replace(row, wait_reason=reason, updated_at=queuestore.now())
            return True

    def queued_submissions(self) -> list[str]:
        with self._lock:
            waiting = {r.sub_id for r in self._calls.values() if r.state == "queued"}
            return [sub_id for sub_id in self._subs if sub_id in waiting]

    def purge(self, engagement: str, older_than: int | None = None) -> tuple[int, list[str]]:
        if older_than is not None and type(older_than) is not int:
            raise QueueError(f"the epoch {older_than!r} is not a whole number")

        def held(row: Row) -> bool:
            return row.state in ("leased", "started") and (
                older_than is None or (row.epoch is not None and row.epoch >= older_than))

        with self._lock:
            mine = [r for r in self._ordered() if r.engagement == engagement]
            kept = [r.call_id for r in mine if held(r)]
            gone = [r for r in mine if not held(r)]
            for row in gone:
                del self._calls[row.call_id]
            left = {r.sub_id for r in self._calls.values()}
            for sub_id in [s for s, sub in self._subs.items() if sub.engagement == engagement and s not in left]:
                del self._subs[sub_id]
            return len(gone), kept

    def unfinished_costs(self) -> list[tuple[str, str | None, int]]:
        with self._lock:
            return [(r.engagement, r.target_alias, r.cost) for r in self._ordered() if r.state not in FINAL]

    def _ordered(self) -> list[Row]:
        """Rows in the order their submissions were admitted, each submission's by index."""
        order = {sub_id: n for n, sub_id in enumerate(self._subs)}
        return sorted(self._calls.values(), key=lambda r: (order[r.sub_id], r.idx))
