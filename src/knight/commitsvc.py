"""knightd's commit service: the one writer of queue.db and of knightd's own chain entries, `sched` and `knightd_start`.

`CommitService` is one thread, `knightd-commit`, over a queue of requests. Every other knightd thread hands it a
request and waits on that request's future for the answer, so the queue file and knightd's own chain entries
(`sched` and `knightd_start`) are written from that thread alone. The store is opened on it too. The calls the pump
runs still write their own entries through `audit.append` under the chain's lock, as `knight run --calls` does, and
`knight halt` stays a second writer by design; moving those behind the service is planned, with runners of knightd's own. The
reconcile knightd runs at its restart and on a continue (`knightd.recover_engagement`) writes its entries outside the
service too, under the chain's lock, as `knight reconcile` does.
scripts/check_repo.py `check_knightd_writers` keeps every other knightd module from appending to the chain, halting
or opening SQLite, and every module but this one from opening the queue to write.

At start the service takes a new epoch (`bump_epoch`). The first entry it writes to an engagement in that epoch is
`knightd_start` with `{"epoch", "pid"}`, so a reader of the chain sees where each knightd's entries begin.

An admission inserts the submission and its rows in one transaction, then appends one `sched` admit entry, then
records that entry's sequence on the submission (`admit_seq`). When the entry cannot be written the submission is
taken back in a new transaction (`withdraw`) and the answer is a refusal of class infra_transient, so no row waits
in the queue without the entry that admitted it. A batch past the engagement's cap is refused inside the insert,
and a refusal appends one `sched` refuse entry and writes no row. Admission reads what is ahead of a submission through
the service too (`unfinished_costs`), on the same thread, and hands its approval bound to `admit`, which asks it again
with the unfinished rows of that moment before the insert: a submission admitted in between is counted, and one that no
longer fits is refused `approval_infeasible` the same way.

No `sched` entry names a target or holds a list of calls: it carries a submission's id, its call count, the digest
of what was sent and who sent it, so it stays under 16 KiB (kibibytes) however large the submission. Every entry is
checked against that bound before it is written.

When knightd starts again after it died (knightd.py, the restart), more requests record and settle what the dead one
left. `crashed` appends one `sched` `{"op": "crash", "taken", "client"}` entry, once per engagement in an epoch, when
the restart finds calls the dead knightd had taken, before anything settles them; a continue past that entry takes a
signed statement (control.py), and its `sched` entry keeps that statement and the signer pair's document, the one
mapping a `sched` entry holds beside its client. `requeue` appends one `sched` requeue entry, then puts the named leased rows back to queued; `settle` moves a row to
the final state its outcome in the chain names; `recover_admit` records the admit entry of a submission whose rows
were written and whose `admit_seq` never was, writing that entry first, marked `"recovered": true`, when the chain
holds none for it. `requeue` and `recover_admit` write their entry before they change a row, so a knightd that dies
between the two leaves rows that the next restart settles in the same way. `withdraw` appends one `sched` withdraw
entry counting the named rows still queued, then moves each through a lease to `refused` with the entry's reason as
its `wait_reason`, dropping its document, the lease and the move in one transaction; the restart withdraws, `payload_unsealed`, the queued calls an older
knightd stored in plaintext (`unsealed`), so none of them runs.

The scheduler (sched.py) records each decision through two more requests before it acts on it. `dispatch` writes the
tick's snapshot frame to the journal (schedjournal.py), flushed, then appends one `sched` dispatch entry naming the
started call, its class, the rule that chose it, the runner-up, the frame's hash, the tick and the rules version
(`decide.DECIDE_RULES`), then clears the row's `wait_reason`, since the call waits no more. `defer` writes the frame, appends one `sched` defer entry naming the call, its reason and the
frame, then sets the row's `wait_reason` to that reason (`set_wait`). Either raises when the frame or the entry cannot
be written, and the scheduler then starts nothing of that engagement. The service opens the journal at start, on its
thread, and is its only writer; what Time Machine could not be told to leave out of it joins `not_excluded`.

A closed engagement's rows are taken out of the queue by two more requests, neither of which writes an entry, since a
chain that holds `engagement_closed` takes none. `purge_closed` refuses (`NotClosed`, code `not_closed`) unless the
engagement's chain verifies and holds `engagement_closed`, then removes its queued and finished rows, its leased and
started rows of an older epoch than the service's own, which a knightd that is gone took, and each of its
submissions left with none (`QueueStore.purge`), and cuts the log to nothing. The leased and started rows of the
service's epoch stay, and their call ids come back with the count. `purge_offline` does the same on a writer it opens
and closes itself, for a caller holding knightd's lock while no knightd runs (`knightd.purge_closed_engagement`);
there no knightd holds any row, so every row of the engagement goes.
"""

from __future__ import annotations

import json
import os
import queue
import re
import threading
from collections.abc import Callable, Iterable, Sequence
from concurrent.futures import Future
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Any, TypeVar

from knight import audit, decide, failure, passkey, paths, queuestore, schedjournal
from knight.queuestore import QueueStore, Row, Submission

SCHED = "sched"
KNIGHTD_START = "knightd_start"
THREAD = "knightd-commit"
# The reason code of a batch refused because the engagement's unfinished calls and its own would pass the cap.
QUEUE_CAP = "queue_cap"
# The reason code of an admission taken back because its admit entry could not be written.
CHAIN_UNWRITTEN = "chain_unwritten"
SCHED_MAX_BYTES = 16 * 1024
# What an entry's data may take: the rest of the 16 KiB holds the entry's own fields (seq, time, engagement, kind,
# prev, hash, sync), which come to under 600 bytes with the longest engagement id.
SCHED_DATA_MAX = SCHED_MAX_BYTES - 1024
# The clients a sched entry names: a token's kind (tokens.KINDS), or knightd itself for what its restart records.
KNIGHTD = "knightd"
CLIENT_KINDS = ("operator", "loop", "viewer", KNIGHTD)
RECORD_OPS = ("pause", "continue")
FINISHED = ("done", "failed", "halted", "refused")
# The reason a restart's requeue entry and its pause flags carry (knightd.py).
RESTART = "knightd_restart"
REASON = re.compile(r"[a-z][a-z0-9_]{0,63}")
SHA256 = re.compile(r"[0-9a-f]{64}")
# The keys of the one mapping a sched entry holds beside its client: the signer pair's document a signed continue
# keeps (control.py), the format first.
SIGNATURE_KEYS = ("format", "ed25519", "mldsa65")

T = TypeVar("T")


class CommitError(Exception):
    pass


class NotClosed(CommitError):
    """A purge of an engagement whose verified chain holds no `engagement_closed`."""

    code = "not_closed"


@dataclass(frozen=True)
class Answer:
    """What an admission came to. A refusal carries its reason code and, when the fault was Knight's, its failure class."""

    admitted: bool
    sub_id: str
    count: int
    reason_code: str | None = None
    reason: str | None = None
    failure_class: str | None = None
    # The sequence of the sched entry written for it; None when none could be written.
    seq: int | None = None
    # The index of the call a refusal names, when it names one (an approval bound's first call that misses).
    index: int | None = None


# What admission's approval bound answers on the commit thread, given the unfinished rows ahead: None when every
# approved call fits, else the reason code, the reason and the index of the first call that misses.
Bound = Callable[[list[tuple[str, str | None, int]]], tuple[str, str, int | None] | None]


def open_queue() -> QueueStore:
    """The Knight home's queue, opened to write. Only the commit service calls it, on its own thread, and
    `purge_offline` under knightd's lock."""
    return queuestore.SqliteQueue(queuestore.queue_path(), writer=True)


def closed_or_refuse(engagement: str) -> None:
    """Raise NotClosed unless the engagement's chain holds `engagement_closed`, and CommitError when it does not
    verify. Its marker alone is no close: the entry is what knight close writes to the chain (audit.closed_entry)."""
    if not (isinstance(engagement, str) and paths.safe_id(engagement)):
        raise CommitError(f"engagement {engagement!r} cannot name an engagement")
    try:
        entries = audit.entries(engagement)
    except (audit.AuditError, ValueError) as exc:
        # A byte in the chain that is not UTF-8 raises a ValueError; that chain does not verify either.
        raise CommitError(f"the audit chain of {engagement} does not verify ({exc}), so its queue rows are not "
                          f"purged; mend it with knight audit repair {engagement}") from exc
    if audit.closed_entry(entries) is None:
        raise NotClosed(f"{engagement} is not closed: its audit chain holds no {audit.CLOSED} entry, so its queue "
                        "rows are not purged")


def purge_offline(engagement: str) -> tuple[int, list[str]]:
    """`CommitService.purge_closed` with no knightd running, for a caller holding knightd's lock: on a writer opened
    for it alone, then closed. No knightd holds any row while the lock is held, so the leased and started rows go as
    well: every row is older than the epoch after the last one taken. With no queue file there is nothing to purge,
    and none is made."""
    closed_or_refuse(engagement)
    if not queuestore.queue_path().exists():
        return 0, []
    store = open_queue()
    try:
        last = getattr(store, "epoch", None)
        found = store.purge(engagement, older_than=(last() if callable(last) else 0) + 1)
        checkpoint = getattr(store, "checkpoint", None)
        if checkpoint is not None:
            checkpoint()
        return found
    finally:
        close = getattr(store, "close", None)
        if close is not None:
            close()


def check_client(client: Any) -> dict[str, Any]:
    if not (isinstance(client, dict) and set(client) == {"kind", "pid"} and client["kind"] in CLIENT_KINDS
            and type(client["pid"]) is int):
        raise CommitError(f"a client is {{'kind': one of {', '.join(CLIENT_KINDS)}, 'pid': a whole number}}, and this "
                          "one is not")
    return {"kind": client["kind"], "pid": client["pid"]}


def check_reason(reason: Any) -> str:
    if not (isinstance(reason, str) and REASON.fullmatch(reason)):
        raise CommitError("a refusal's reason is a reason code: a lowercase letter, then up to 63 lowercase letters, "
                          "digits or underscores")
    return reason


def _call_id(call_id: Any) -> str:
    if not (isinstance(call_id, str) and queuestore.CALL_ID.fullmatch(call_id)):
        raise CommitError("a call id is 32 lowercase hexadecimal characters")
    return call_id


def _frame_sha(frame: schedjournal.Frame) -> str:
    if not (isinstance(frame.sha, str) and SHA256.fullmatch(frame.sha)):
        raise CommitError("a frame's hash is 64 lowercase hexadecimal characters")
    return frame.sha


def _ranked(payload: bytes | None) -> bool:
    """True when a call document an older knightd stored in plaintext holds a rank admission would read, by admission's
    own rule. A sealed document is never read here: the count of a submission admitted sealed is on the submission."""
    from knight import admission  # admission imports this module

    if payload is None or payload.startswith(queuestore.SEALED_PREFIX):
        return False
    try:
        call = json.loads(payload) if payload is not None else None
    except ValueError:
        return False
    return isinstance(call, dict) and admission._rank(call) is not None


def _signature_document(value: Any) -> bool:
    """Whether `value` is a signature document of the operator's signer pair as a signed continue keeps it (control.py):
    a mapping of exactly the format, 2, and each half's signature as text. What it signs is checked by its readers."""
    return (isinstance(value, dict) and set(value) == set(SIGNATURE_KEYS) and type(value["format"]) is int
            and value["format"] == 2 and all(isinstance(value[half], str) for half in SIGNATURE_KEYS[1:]))


def check_sched(data: dict[str, Any]) -> dict[str, Any]:
    """Raise CommitError unless `data` can be a sched entry: a known client, no list or mapping but the client and a
    signed continue's signature document (`signature`) and passkey assertion (`passkey`), and small enough that the whole entry stays under 16 KiB. Any
    other field is a string, a whole number, true or false, or None."""
    out = dict(data)
    out["client"] = check_client(out.get("client"))
    for key, value in out.items():
        if key == "signature" and isinstance(value, dict):
            if not _signature_document(value):
                raise CommitError("a sched entry's signature is the pair's document: format 2, an ed25519 half and an "
                                  "mldsa65 half, each as text, and nothing more")
        elif key == "passkey":
            # Any other value reads as no answer (audit.touched), so none is written either.
            if not isinstance(value, dict) or set(value) != set(passkey.ASSERTION_FIELDS) or not all(isinstance(part, str) for part in value.values()):
                raise CommitError(f"a sched entry's passkey is one assertion: {', '.join(passkey.ASSERTION_FIELDS)}, each as text, and nothing more")
        elif key != "client" and not (value is None or isinstance(value, str) or type(value) in (int, bool)):
            raise CommitError(f"the sched field {key!r} is a string, a whole number, a boolean or None; an entry holds "
                              "no list")
    size = len(json.dumps(out, sort_keys=True).encode("utf-8"))
    if size > SCHED_DATA_MAX:
        raise CommitError(f"a sched entry stays under 16 KiB: its data may take {SCHED_DATA_MAX} bytes, and this one "
                          f"takes {size}")
    return out


class CommitService:
    """One thread that owns the queue store and knightd's chain entries. `store` opens the store, on that thread."""

    def __init__(self, store: Callable[[], QueueStore] = open_queue,
                 clock: Callable[[], datetime] = lambda: datetime.now(UTC),
                 journal: Callable[[], schedjournal.Journal] = schedjournal.Journal) -> None:
        self._open = store
        self._clock = clock
        self._open_journal = journal
        self._journal: schedjournal.Journal | None = None
        self._requests: queue.Queue[tuple[Callable[[], Any], Future[Any]] | None] = queue.Queue()
        self._state = threading.Lock()
        self._thread: threading.Thread | None = None
        self._stopped = False
        self._store: QueueStore | None = None
        # Engagements that already hold this epoch's knightd_start entry.
        self._announced: set[str] = set()
        # Engagements that already hold this epoch's sched crash entry.
        self._crashed: set[str] = set()
        self.epoch = 0
        # What the store could not keep out of backups, one reason each (queuestore.py); knightd says so at start.
        self.not_excluded: list[str] = []

    # The thread and its requests.

    def start(self) -> int:
        """Start the thread, open the store on it and take a new epoch; return the epoch."""
        with self._state:
            if self._thread is not None:
                raise CommitError("the commit service was already started")
            self._thread = threading.Thread(target=self._serve, name=THREAD)
            self._thread.start()
        try:
            return self._call(self._begin)
        except BaseException:
            self.stop()
            raise

    def stop(self) -> None:
        """Answer every request already handed in, close the store and end the thread. A later request raises."""
        with self._state:
            thread = self._thread
            if not self._stopped:
                self._stopped = True
                self._requests.put(None)
        if thread is not None and thread is not threading.current_thread():
            thread.join()

    def _serve(self) -> None:
        try:
            while True:
                item = self._requests.get()
                if item is None:
                    return
                fn, answer = item
                if not answer.set_running_or_notify_cancel():
                    continue
                try:
                    answer.set_result(fn())
                except BaseException as exc:  # noqa: BLE001 - handed back to the thread that asked
                    answer.set_exception(exc)
        finally:
            store, self._store = self._store, None
            close = getattr(store, "close", None)
            if close is not None:
                close()

    def _call(self, fn: Callable[[], T]) -> T:
        answer: Future[T] = Future()
        with self._state:
            if self._thread is None:
                raise CommitError("the commit service was not started")
            if self._stopped:
                raise CommitError("the commit service is stopped")
            self._requests.put((fn, answer))
        return answer.result()

    def _held(self) -> QueueStore:
        if self._store is None:
            raise CommitError("the commit service holds no queue")
        return self._store

    def _begin(self) -> int:
        self._store = self._open()
        self._journal = self._open_journal()
        self.not_excluded = list(getattr(self._store, "not_excluded", [])) + list(self._journal.not_excluded)
        self.epoch = self._store.bump_epoch()
        return self.epoch

    def _journaled(self) -> schedjournal.Journal:
        if self._journal is None:
            raise CommitError("the commit service holds no scheduler journal")
        return self._journal

    def _dropped(self, moved: bool) -> bool:
        """After a write that dropped call documents (a move to a final state, or rows taken back), cut the queue's
        write-ahead log to nothing, so no copy of them stays there while knightd runs. A store with no log has no
        `checkpoint`. Commit thread only; returns `moved`."""
        if moved:
            checkpoint = getattr(self._held(), "checkpoint", None)
            if checkpoint is not None:
                checkpoint()
        return moved

    def _append(self, engagement: str, data: dict[str, Any]) -> dict[str, Any]:
        """Write one sched entry, after this epoch's knightd_start when the engagement has none yet. Commit thread only.
        Neither is written once the chain holds `engagement_closed`: audit.append refuses it (audit.not_closed)."""
        if not (isinstance(engagement, str) and paths.safe_id(engagement)):
            raise CommitError(f"engagement {engagement!r} cannot name an engagement")
        checked = check_sched(data)
        if engagement not in self._announced:
            audit.append(engagement, KNIGHTD_START, {"epoch": self.epoch, "pid": os.getpid()},
                         check=audit.not_closed(engagement))
            self._announced.add(engagement)
        return audit.append(engagement, SCHED, checked, check=audit.not_closed(engagement))

    # What other threads ask.

    def admit(self, submission: Submission, rows: Sequence[Row], cap: int, client: dict[str, Any], *,
              ranks_ignored: int = 0, bound: Bound | None = None) -> Answer:
        """Insert the submission and its rows, append its admit entry, then record that entry's sequence. A
        `ranks_ignored` above 0, the ranks admission ignored as a client other than the operator sent them, goes in
        the admit entry, and the submission keeps it, so a restart that records the entry (`recover_admit`) reads it
        there and not from the sealed documents. A `bound`, admission's approval bound, is asked first, in the same
        request, with the unfinished rows the queue holds then; when it names a call that misses, the submission is
        refused with its reason in one refuse entry and no row is written, so two submissions admitted at once each
        count the other."""
        who = check_client(client)
        if type(ranks_ignored) is not int or ranks_ignored < 0:
            raise CommitError(f"the count of ranks ignored {ranks_ignored!r} is not a whole number")
        ignored = {"ranks_ignored": ranks_ignored} if ranks_ignored else {}

        def admit() -> Answer:
            store = self._held()
            sub = replace(submission, admitted_at=self._clock().isoformat(), ranks_ignored=ranks_ignored)
            count = len(rows)
            base = {"count": count, "payload_sha256": sub.payload_sha256, "client": who}
            if bound is not None:
                queued = store.unfinished_costs()
                # Past the cap the insert refuses it as queue_cap; the bound is asked only of a batch that fits.
                if sum(1 for named, _, _ in queued if named == sub.engagement) + count <= cap:
                    missed = bound(queued)
                    if missed is not None:
                        code, why, index = missed
                        entry = self._append(sub.engagement, {"op": "refuse", "reason": check_reason(code), **base})
                        return Answer(False, sub.sub_id, count, code, why, None, entry["seq"], index)
            if store.enqueue(sub, rows, cap) is None:
                entry = self._append(sub.engagement, {"op": "refuse", "reason": QUEUE_CAP, **base})
                return Answer(False, sub.sub_id, count, QUEUE_CAP,
                              f"the engagement's unfinished calls and these {count} would pass its queue cap of {cap}",
                              None, entry["seq"])
            try:
                entry = self._append(sub.engagement, {"op": "admit", "sub_id": sub.sub_id, **base, **ignored})
            except Exception as exc:  # noqa: BLE001 - any failure to write the entry takes the rows back
                if not self._dropped(store.withdraw(sub.sub_id)):
                    raise CommitError(f"submission {sub.sub_id} has no admit entry and could not be taken back out of "
                                      f"the queue: {exc}") from exc
                return Answer(False, sub.sub_id, count, CHAIN_UNWRITTEN,
                              f"the admit entry could not be written, so the calls were taken back: {exc}",
                              failure.INFRA_TRANSIENT)
            store.admit_seq(sub.sub_id, entry["seq"])
            return Answer(True, sub.sub_id, count, seq=entry["seq"])

        return self._call(admit)

    def refuse(self, engagement: str, reason: str, count: int, payload_sha256: str, client: dict[str, Any]) -> dict[str, Any]:
        """Append one sched refuse entry for a submission that writes no row; return the entry."""
        data = {"op": "refuse", "reason": check_reason(reason), "count": count, "payload_sha256": payload_sha256,
                "client": check_client(client)}
        if type(count) is not int or count < 0:
            raise CommitError(f"the call count {count!r} is not a whole number")
        if not (isinstance(payload_sha256, str) and SHA256.fullmatch(payload_sha256)):
            raise CommitError("payload_sha256 is 64 lowercase hexadecimal characters")
        return self._call(lambda: self._append(engagement, data))

    def record(self, engagement: str, data: dict[str, Any]) -> dict[str, Any]:
        """Append one sched entry for a pause or a continue; return the entry."""
        if not isinstance(data, dict) or data.get("op") not in RECORD_OPS:
            raise CommitError(f"record writes the op {' or '.join(RECORD_OPS)}; admissions and refusals have their own requests")
        checked = check_sched(data)
        return self._call(lambda: self._append(engagement, checked))

    def lease(self, call_id: str) -> bool:
        return self._call(lambda: self._held().lease(call_id, self.epoch))

    def finish(self, call_id: str, result: Any, outcome_seq: int | None = None) -> bool:
        """Move a call to the final state its result names (done, failed, halted or refused)."""
        status = getattr(result, "status", None)
        if status not in FINISHED:
            raise CommitError(f"a finished call is {', '.join(FINISHED)}, and this result is {status!r}")
        return self._call(lambda: self._dropped(self._held().transition(call_id, status, outcome_seq=outcome_seq)))

    def put_back(self, call_id: str) -> bool:
        """Move a leased call back to queued, keeping its call document and its lease count: a call the pump took and
        the dispatcher handed back before it started (dispatch.HeldBack). No chain entry, since nothing of it ran."""
        return self._call(lambda: self._held().transition(call_id, "queued"))

    # What the scheduler asks (sched.py), before it acts on a decision.

    def dispatch(self, engagement: str, start: decide.Start, frame: schedjournal.Frame, tick: int) -> dict[str, Any]:
        """Write `frame` to the journal, append one sched dispatch entry for `start` naming it, then clear the row's
        wait_reason; return the entry."""
        if start.priority_class not in decide.CLASSES or start.why not in (decide.CLASS_RANK, decide.SHARE):
            raise CommitError(f"a dispatch is of a class {', '.join(decide.CLASSES)}, chosen by "
                              f"{decide.CLASS_RANK} or {decide.SHARE}, and this one is not")
        if start.runner_up is not None:
            _call_id(start.runner_up)
        if type(tick) is not int or tick < 0:
            raise CommitError(f"the tick {tick!r} is not a whole number")
        data = check_sched({"op": "dispatch", "call_id": _call_id(start.call_id), "class": start.priority_class,
                            "why": start.why, "runner_up": start.runner_up, "frame": _frame_sha(frame), "tick": tick,
                            "rules": decide.DECIDE_RULES, "client": self._me()})

        def write() -> dict[str, Any]:
            self._journaled().write(frame)
            entry = self._append(engagement, data)
            self._held().set_wait(start.call_id, None)
            return entry

        return self._call(write)

    def defer(self, engagement: str, deferral: decide.Defer, frame: schedjournal.Frame) -> dict[str, Any]:
        """Write `frame` to the journal, append one sched defer entry for `deferral` naming it, then set the row's
        wait_reason to its reason; return the entry."""
        if deferral.reason not in decide.REASONS:
            raise CommitError(f"a deferral's reason is one of {', '.join(decide.REASONS)}, and this one is not")
        data = check_sched({"op": "defer", "call_id": _call_id(deferral.call_id), "reason": deferral.reason,
                            "frame": _frame_sha(frame), "client": self._me()})

        def write() -> dict[str, Any]:
            self._journaled().write(frame)
            entry = self._append(engagement, data)
            self._held().set_wait(deferral.call_id, deferral.reason)
            return entry

        return self._call(write)

    # What a restart asks (knightd.py), before the pump starts.

    def _me(self) -> dict[str, Any]:
        return {"kind": KNIGHTD, "pid": os.getpid()}

    def requeue(self, engagement: str, call_ids: Sequence[str]) -> tuple[dict[str, Any] | None, list[str]]:
        """Append one sched requeue entry counting those of the engagement's `call_ids` that are leased, then put
        each of them back to queued; return the entry and the call ids moved. With none leased, nothing is written
        and the entry is None. Rows keep their lease count and their call document."""
        ids = list(call_ids)
        if not ids:
            raise CommitError("a requeue names at least one call")

        def requeue() -> tuple[dict[str, Any] | None, list[str]]:
            store = self._held()
            leased = {r.call_id for r in store.rows(engagement, ("leased",))}
            moving = [i for i in dict.fromkeys(ids) if i in leased]
            if not moving:
                return None, []
            entry = self._append(engagement, {"op": "requeue", "reason": RESTART, "count": len(moving),
                                              "client": self._me()})
            return entry, [i for i in moving if store.transition(i, "queued")]

        return self._call(requeue)

    def crashed(self, engagement: str, taken: int) -> dict[str, Any] | None:
        """Append one sched crash entry, `{"op": "crash", "taken", "client"}`: the restart found `taken` calls of the
        engagement that the dead knightd had taken, so it died holding them. Return the entry. It is written once per
        engagement in this epoch; asked again, as a continue that runs the restart again asks it, nothing is written
        and the answer is None. The entry names no call, so its size does not grow with the count."""
        if type(taken) is not int or taken < 1:
            raise CommitError(f"a crash entry counts at least one call the dead knightd took, and this one counts "
                              f"{taken!r}")

        def crashed() -> dict[str, Any] | None:
            if engagement in self._crashed:
                return None
            entry = self._append(engagement, {"op": "crash", "taken": taken, "client": self._me()})
            self._crashed.add(engagement)
            return entry

        return self._call(crashed)

    def settle(self, call_id: str, state: str, outcome_seq: int | None) -> bool:
        """Move an unfinished row to the final `state` its outcome in the chain names (or `abandoned`, with none). A
        row still queued is leased under this epoch first, since a row moves to a final state only from a lease."""
        if state not in queuestore.FINAL:
            raise CommitError(f"a settled call is {', '.join(sorted(queuestore.FINAL))}, and this one is {state!r}")
        if outcome_seq is not None and type(outcome_seq) is not int:
            raise CommitError(f"the outcome's sequence {outcome_seq!r} is not a whole number")

        def settle() -> bool:
            store = self._held()
            if store.transition(call_id, state, outcome_seq=outcome_seq):
                return self._dropped(True)
            return self._dropped(store.lease(call_id, self.epoch)
                                 and store.transition(call_id, state, outcome_seq=outcome_seq))

        return self._call(settle)

    def recover_admit(self, sub_id: str, seq: int | None) -> int:
        """Record the admit entry of a submission whose `admit_seq` was never set: the entry at `seq` when the chain
        holds one for it, or else a new one marked recovered, written now, which counts the ranks admission ignored as
        `admit` does, from the submission. Return the entry's sequence."""

        def recover() -> int:
            store = self._held()
            sub = store.submission(sub_id)
            if sub is None:
                raise CommitError(f"submission {sub_id} is not in the queue")
            if sub.admit_seq is not None:
                return sub.admit_seq
            found = seq
            if found is None:
                rows = [r for r in store.rows(sub.engagement) if r.sub_id == sub_id]
                # The count of ranks ignored, as admission gave it (admission.admit): the submission keeps it, as the
                # documents are sealed. A submission an older knightd queued keeps 0 and its documents in plaintext,
                # so their ranks are counted from them (`_ranked`).
                legacy = 0 if sub.client_kind == "operator" else sum(1 for r in rows if _ranked(r.payload))
                ignored = sub.ranks_ignored + legacy
                found = self._append(sub.engagement, {
                    "op": "admit", "sub_id": sub_id, "count": len(rows), "payload_sha256": sub.payload_sha256,
                    "client": self._me(), "submitted_by": sub.client_kind, "recovered": True,
                    **({"ranks_ignored": ignored} if ignored else {})})["seq"]
            store.admit_seq(sub_id, found)
            return found

        return self._call(recover)

    def withdraw(self, engagement: str, call_ids: Sequence[str], reason: str) -> list[str]:
        """Append one sched withdraw entry counting those of the engagement's `call_ids` still queued, then move each
        of them through a lease under this epoch to `refused`, waiting `reason`, which drops its call document as
        `settle` does, the lease and the move in one transaction (`QueueStore.refuse_queued`), so a withdraw cut short
        leaves no row leased for the next restart to count as a crash; then cut the log to nothing. Return the call ids
        moved. With none queued nothing is written."""
        why = check_reason(reason)
        ids = [_call_id(i) for i in dict.fromkeys(call_ids)]

        def withdraw() -> list[str]:
            store = self._held()
            queued = {r.call_id for r in store.rows(engagement, ("queued",))}
            moving = [i for i in ids if i in queued]
            if not moving:
                return []
            self._append(engagement, {"op": "withdraw", "reason": why, "count": len(moving), "client": self._me()})
            moved = [i for i in moving if store.refuse_queued(i, self.epoch, why)]
            self._dropped(True)
            return moved

        return self._call(withdraw)

    def unsealed(self) -> dict[str, list[str]]:
        """The call ids of the unfinished rows whose call document is not sealed (an older knightd stored it in
        plaintext), by engagement, in queue order."""

        def read() -> dict[str, list[str]]:
            found: dict[str, list[str]] = {}
            for row in self._held().rows(None, queuestore.UNFINISHED):
                if row.payload is None or not row.payload.startswith(queuestore.SEALED_PREFIX):
                    found.setdefault(row.engagement, []).append(row.call_id)
            return found

        return self._call(read)

    # What a purge asks (control.py, and knightd.py at its restart), once an engagement is closed.

    def purge_closed(self, engagement: str) -> tuple[int, list[str]]:
        """Refuse unless the engagement's chain verifies and holds `engagement_closed` (`closed_or_refuse`), then
        remove its queued and finished rows, its leased and started rows of an older epoch than this service's (a
        knightd that is gone took them), and each of its submissions left with none, and cut the log to nothing.
        Return how many rows went and the call ids of this epoch's leased and started rows, which stay. No entry is
        written."""

        def purge() -> tuple[int, list[str]]:
            closed_or_refuse(engagement)
            found = self._held().purge(engagement, older_than=self.epoch)
            self._dropped(True)
            return found

        return self._call(purge)

    def wait(self, sub_id: str, reason: str | None) -> int:
        """Name why the submission's queued rows wait, or clear it with None (pump.py)."""
        return self._call(lambda: self._held().wait(sub_id, reason))

    def queued(self, sub_id: str, limit: int) -> list[Row]:
        """Up to `limit` queued rows of the submission, by index."""
        return self._call(lambda: self._held().next_queued(sub_id, limit))

    def queued_submissions(self) -> list[str]:
        return self._call(lambda: self._held().queued_submissions())

    def requeue_older(self) -> list[str]:
        """Return the rows an older epoch leased to queued."""
        return self._call(lambda: self._held().requeue_older(self.epoch))

    def unfinished_engagements(self) -> list[str]:
        return self._call(lambda: self._held().unfinished_engagements())

    def rows(self, engagement: str | None = None, states: Iterable[str] | None = None) -> list[Row]:
        wanted = None if states is None else list(states)
        return self._call(lambda: self._held().rows(engagement, wanted))

    def counts(self, engagement: str) -> dict[str, int]:
        return self._call(lambda: self._held().counts(engagement))

    def unfinished_costs(self) -> list[tuple[str, str | None, int]]:
        """The engagement, target alias and cost of every unfinished row, in queue order: the work admission's
        approval bound puts ahead of a new submission (admission.latest_starts)."""
        return self._call(lambda: self._held().unfinished_costs())

    def submission(self, sub_id: str) -> Submission | None:
        return self._call(lambda: self._held().submission(sub_id))
