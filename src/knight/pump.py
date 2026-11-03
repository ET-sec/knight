"""knightd's pump: the thread that runs each admitted submission through the dispatcher.

`Pump` is one thread, `knightd-pump`. It runs one submission at a time in the whole daemon, the oldest first among
those whose engagement is not held and whose `sched` admit entry is in the chain. Every new row is admitted waiting
`behind_submission` (queuestore.BEHIND_SUBMISSION); the pump clears that on the rows of the submission it takes up,
so the rows of every other one read as waiting behind it.

For a submission the pump does what `knight run --calls` does before its batch: it verifies the scope again from the
path stored at admission, loads its batch approval when it has one, builds one `authorize.Prover` and the same
`recheck`, and calls `dispatch.execute_many` with the submission's queued calls, its workers and its per-target
limit. So rank order, the target slots, the run credential, the decoy lane stop and the injection pause are the
dispatcher's own code, run as it runs for `knight run --calls`. It hands the dispatcher four more things:

- `call_ids`: each row's call id, so each call runs under the id the queue gave it at admission.
- `hold`: asked by each worker before it takes its next call. While the engagement is held (a pause, control.py) it
  waits on the pump's stop event `HOLD_SECONDS` at a time, so a worker sees a pause before its next call and a
  continue within `HOLD_SECONDS`. It returns False once knightd is stopping, and the worker takes no more calls.
- `on_take`: leases the row through the commit service before the call's stops are read.
- `on_result`: finishes the row in the state its result names (done, failed, halted or refused), which drops its
  call document.

A row the batch never took stays queued with its document, for the next knightd or the next turn of the pump. A
hook that raises stops every worker (the dispatcher fails closed); the pump then finishes, as the dispatcher answered
them, the rows it had leased, and holds the engagement (`dispatch_failed`) so it is not taken up again until the
operator continues it. A scope that no longer verifies, or a batch approval or prover that cannot be had, holds the
engagement too (`scope_invalid`, `setup_failed`), with every row left queued. These holds live in memory and are
named in run/knightd.log; knight status, which reads only files, does not show them. Continue lets them go as it
lets a pause go.

The pump never writes queue.db or the chain itself: every row change goes through the commit service, and the
calls write their own entries as they do under `knight run --calls`. It passes neither `allow_rootful` nor a reader,
since admission refuses both.
"""

from __future__ import annotations

import json
import sys
import threading
from pathlib import Path
from typing import Any

from knight import admission, authorize, batch, commitsvc, control, dispatch, failure, osint, queuestore, run, scope
from knight.output import terminal as t
from knight.queuestore import Row, Submission

THREAD = "knightd-pump"
# How long a held worker waits before it looks at its engagement's hold again.
HOLD_SECONDS: float = 0.1
# How long an idle pump waits before it looks for a submission again.
POLL_SECONDS: float = 0.25
# The reasons the pump holds an engagement itself.
SCOPE_INVALID = "scope_invalid"
SETUP_FAILED = "setup_failed"
DISPATCH_FAILED = "dispatch_failed"


class PumpError(Exception):
    pass


class Pump:
    """The thread that takes each admitted submission up in turn and runs it through `dispatch.execute_many`."""

    def __init__(self, commit: commitsvc.CommitService, holds: control.Holds) -> None:
        self.commit = commit
        self.holds = holds
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        # The submission running now, or None.
        self.running: str | None = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self._serve, name=THREAD)
        self._thread.start()

    def stop(self) -> None:
        """Take no more calls, let each running call finish and be recorded, then end the thread."""
        self._stop.set()
        if self._thread is not None and self._thread is not threading.current_thread():
            self._thread.join()

    def _warn(self, why: str) -> None:
        print(f"knightd: warning: {t(why)}", file=sys.stderr)

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                sub = self.next()
            except (commitsvc.CommitError, queuestore.QueueError) as exc:
                self._warn(f"the pump could not read the queue: {exc}")
                sub = None
            if sub is None:
                self._stop.wait(POLL_SECONDS)
                continue
            self.running = sub.sub_id
            try:
                self.run_submission(sub)
            finally:
                self.running = None

    def next(self) -> Submission | None:
        """The oldest submission with a queued row, an admit entry in the chain and an engagement not held."""
        for sub_id in self.commit.queued_submissions():
            sub = self.commit.submission(sub_id)
            if sub is None or sub.admit_seq is None or self.holds.held(sub.engagement):
                continue
            return sub
        return None

    def _setup(self, sub: Submission) -> tuple[dict[str, Any], dict[str, Any] | None, authorize.Prover] | None:
        """The verified scope, the batch approval and the prover for `sub`; None, holding its engagement, when one
        cannot be had."""
        scope_path, pub = Path(sub.scope_path), Path(sub.pub_path)
        try:
            verified = scope.verify(scope_path, pub)
            if verified.get("engagement") != sub.engagement:
                raise scope.ScopeError(f"the scope is now for engagement {verified.get('engagement')}")
        except Exception as exc:  # noqa: BLE001 - whatever stops the scope verifying holds the engagement
            self._hold(sub, SCOPE_INVALID, f"the scope of submission {sub.sub_id} does not verify again ({exc})")
            return None
        try:
            batch_doc = batch.load(Path(sub.batch_path)) if sub.batch_path else None
            prover = authorize.Prover(scope_path, public_key=pub)
        except Exception as exc:  # noqa: BLE001 - nothing runs without its approval and its prover
            self._hold(sub, SETUP_FAILED, f"submission {sub.sub_id} cannot start: {exc}")
            return None
        return verified, batch_doc, prover

    def _hold(self, sub: Submission, reason: str, why: str) -> None:
        self.holds.hold(sub.engagement, reason)
        self._warn(f"{why}; engagement {sub.engagement} is held, its calls stay queued, and knight continue takes it "
                   "up again")

    def run_submission(self, sub: Submission) -> None:
        """Run the submission's queued calls through the dispatcher, leasing and finishing each row it takes."""
        rows: list[Row] = self.commit.queued(sub.sub_id, admission.MAX_CALLS)
        if not rows:
            return
        found = self._setup(sub)
        if found is None:
            return
        verified, batch_doc, prover = found
        scope_path, pub = Path(sub.scope_path), Path(sub.pub_path)
        calls = [json.loads(r.payload or b"null") for r in rows]
        ids = [r.call_id for r in rows]
        lock = threading.Lock()
        taken: set[int] = set()
        answered: set[int] = set()
        failed: list[str] = []

        def hold() -> bool:
            while self.holds.held(sub.engagement):
                if self._stop.wait(HOLD_SECONDS):
                    return False
            return not self._stop.is_set()

        def on_take(n: int) -> None:
            try:
                leased = self.commit.lease(ids[n])
            except Exception as exc:
                with lock:
                    failed.append(f"call {ids[n]} could not be leased: {exc}")
                raise
            if not leased:
                with lock:
                    failed.append(f"call {ids[n]} was no longer queued")
                raise PumpError(f"call {ids[n]} of submission {sub.sub_id} was no longer queued")
            with lock:
                taken.add(n)

        def on_result(n: int, result: run.Result | osint.Result) -> None:
            try:
                self.commit.finish(ids[n], result)
            except Exception as exc:
                with lock:
                    failed.append(f"call {ids[n]} could not be finished: {exc}")
                raise
            with lock:
                answered.add(n)

        self.commit.wait(sub.sub_id, None)
        results: list[run.Result | osint.Result] | None = None
        try:
            results = dispatch.execute_many(
                calls,
                verified,
                pub,
                workers=sub.workers,
                per_target=sub.per_target,
                # As knight run --calls: each renewal verifies the scope file again and checks any owner proof due.
                recheck=lambda: prover.recheck(scope.verify(scope_path, pub)),
                batch_doc=batch_doc,
                prover=prover,
                call_ids=ids,
                hold=hold,
                on_take=on_take,
                on_result=on_result,
            )
        except Exception as exc:  # noqa: BLE001 - the daemon goes on; the engagement is held below
            failed.append(f"the dispatcher raised {type(exc).__name__}: {exc}")
        self._settle(sub, ids, calls, taken - answered, results)
        if failed:
            self._hold(sub, DISPATCH_FAILED, f"submission {sub.sub_id} stopped: {failed[0]}")

    def _settle(self, sub: Submission, ids: list[str], calls: list[Any], left: set[int],
                results: list[run.Result | osint.Result] | None) -> None:
        """Finish each row a worker leased and no `on_result` finished, as the dispatcher answered it."""
        for n in sorted(left):
            result = results[n] if results is not None else run.Result(
                "refused", dict(calls[n]) if isinstance(calls[n], dict) else {},
                reasons=["not run: the dispatcher stopped"], failure_class=failure.INFRA_FATAL)
            try:
                self.commit.finish(ids[n], result)
            except Exception as exc:  # noqa: BLE001 - the row stays leased; the next knightd settles it
                self._warn(f"call {ids[n]} of submission {sub.sub_id} stays leased: {exc}")
