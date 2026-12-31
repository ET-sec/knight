"""knightd's pump: the thread that runs each admitted submission through the dispatcher.

`Pump` is one thread, `knightd-pump`, that takes up each submission whose engagement is not held, whose `sched`
admit entry is in the chain and whose batch is not already running, the engagements in turn and the oldest of each
first, as the bounds below allow, and runs each on a thread of its own, so the submissions knightd has admitted run
side by side.

The pump takes up a submission only while fewer than `slots` batches of its class hold a slot or may take one, `slots`
being the scheduler's, which knightd reads once from knight.toml (sched.configured_slots). A batch counts so while it
starts up, before the scheduler holds its calls, and then while the scheduler runs one of its calls or would start one
were a slot free (`_competing`, which asks decide() of the scheduler's snapshot). A batch whose calls all wait on their
target's slot, on their submission's workers or on a hold, or that is parked beside a pausing batch, counts toward no
class, so it keeps no submission out of a class's room it cannot use; while one of an engagement waits so, a submission
of another engagement in its class is taken up before that engagement's next one. All the engagements together have at
most `slots` times the four classes batches under way at once, whatever they wait on, held or not, so a long queue of
small submissions, one on a single busy target included, never has a batch, with its threads, under way for every one of
them, however many engagements share the queue. Each engagement has at most `slots` fewer than that, `slots` times
three, so the batches of one engagement alone never fill the bound, whatever they wait on: another engagement's
submission always has room. The engagements take the bound in turn: of the submissions that may be taken up, the pump
takes one of the engagement whose last submission it took up longest ago, an engagement it has not taken up first, and
the oldest of that engagement, so while the batches of several engagements fill the bound, another engagement's
submission waits only until one of them ends, and then goes first. An engagement's batches at its cap keep its own next
submission, of any class, waiting until one of them ends, even while slots are free. A submission's class is the best
class among its queued rows when it is taken up, and once the scheduler holds its calls, the best class among those it
has not yet answered, so a batch whose better calls are answered keeps no better submission out of its class's room, and
P3 and P4 still share the slots (decide.py). A batch of a held engagement counts in no class, since it runs no call
until continue, so a pause never keeps another engagement's submission out of a class's room. It still counts toward the
bound across engagements, since it holds its threads while it waits. One held engagement never fills that bound, as its
cap is `slots` below it, so the batches of one held engagement, one an injection pause a target's output brought about
holds included, leave room in it for another engagement's submission; while the batches of two or more held engagements
fill it, another engagement's submission waits until one of them ends, after continue or a halt. The room of a class is
read as each submission is taken up: once continue lets a held engagement go, or a batch that waited on its target may
take a slot again, more than `slots` batches of a class may count in it until enough of them end, while the scheduler's
slots still bound the calls. A submission a class's room keeps waiting is taken up on the pump's first poll after a
batch of its class ends, stops competing or moves to a worse class, one its engagement's cap keeps waiting on the first
poll after a batch of that engagement ends, and one the bound across engagements keeps waiting on a poll after a batch
of any engagement ends, in its engagement's turn. When the process can start no thread for a batch (thread.start()
raises RuntimeError at its thread limit), run/knightd.log names the submission, which stays queued, and the pump goes on
and takes it up again on a later poll.

Every new row is admitted waiting
`behind_submission` (queuestore.BEHIND_SUBMISSION); the pump clears that on a submission's rows as its thread hands
them to the scheduler, which from then on records why a call waits when its reason changes, at most
`sched.DEFER_WINDOW` calls a tick, those nearest to starting (sched.py).

One scheduler (sched.py) serves every batch. Each submission's thread adds its queued rows to it, and each worker of
its batch asks it, through the dispatcher's `pick` hook, which call of the submission it may take next. The
scheduler's `slots` bound the calls running across every submission, each submission's `workers` bound its own, and a
call whose target's slot is busy waits in the scheduler, in its place, while its worker takes nothing, so other calls
may start. A call the scheduler assigned while its engagement became held goes back to the scheduler unleased
(`gave_back`) and stays queued. The pump tells the scheduler which engagements are held whenever it reads or sets a
hold, and knightd's poll does too, so the scheduler assigns no call of a held engagement.

The pump hands the scheduler the commit service to record each decision with (`Scheduler.record`). A decision whose
record cannot be written starts nothing: the scheduler holds the engagement at once and the pump holds it
`sched_unwritten`, names it in run/knightd.log, and lets it go on knight continue as it lets a pause go.

For a submission the pump does what `knight run --calls` does before its batch: it checks the files again as admission
does (`admission.files_problem`), then verifies the scope again from the path stored at admission, read only, as each
renewal's `recheck` does too (the recheck with no file check, as `knight run --calls` rechecks), loads its batch
approval when it has one, builds one `authorize.Prover` and the same `recheck`, and calls `dispatch.execute_many` with
the submission's queued calls, its workers and its per-target limit. So the run credential, the decoy lane stop and
the injection pause are the dispatcher's own code, run as it runs for `knight run --calls`, and the dispatcher's
target slots stay as the backstop behind the scheduler's. It hands the dispatcher more things:

- `call_ids`: each row's call id, so each call runs under the id the queue gave it at admission.
- `hold`: asked by each worker before it takes its next call. While the engagement is held (a pause, control.py) it
  waits on the pump's stop event `HOLD_SECONDS` at a time, so a worker sees a pause before its next call and a
  continue within `HOLD_SECONDS`. It returns False once knightd is stopping, or once the engagement is halted or
  closed, and the worker takes no more calls.
  Asked again by every taken call once it holds its target's slot (dispatch.py), then by the call's lane at each of
  its checks up to the call's first chain write (run.py and osint.py `held`), it never waits: it says stop while the
  engagement is held or knightd is stopping, and the dispatcher hands that call back not run, with nothing written
  for it. So a pause that lands while a worker leases its call, which goes through the commit thread and then the
  scheduler's tick, both slow on a loaded machine, or while the lane checks the call's image or waits for its
  source's rate, or while its commit waits for the engagement's chain lock, still stops that call. The lane's last
  ask comes under that lock, once a call's commit check has passed or as a lookup's start is appended
  (run.ask_under_lock), and there the hold reads only what takes no lock the scheduler may hold (`held_unlocked`). A
  pause that lands after the last ask still lets the tool start: the window from that ask to the tool process
  starting is in docs/engineering/known-gaps.md, Known gaps.
- `on_take`: leases the row through the commit service before the call's stops are read.
- `on_result`: finishes the row in the state its result names (done, failed, halted or refused), which drops its
  call document. A call handed back (`dispatch.HeldBack`) is put back to queued instead, with its document, so a
  pause or a stop that lands after a call is taken and before its first chain write never starts it and never
  finishes it as refused. Either way the scheduler frees the call's slot (`finished`); a call handed back runs in the
  submission's next batch.
- `pick`: asks the scheduler for the submission's next call (`Scheduler.pick_for`), giving up while the engagement is
  held or knightd is stopping. An assignment that arrives as a hold lands goes back to the scheduler, and the worker
  waits as `hold` waits; a halt, a close or a stop ends it. When the batch returns, every call the scheduler handed
  out and the batch never took goes back to it, and the scheduler forgets the submission's waiting calls (`ended`),
  which stay queued.
- `lane_stop` and `on_lane_stop`: a decoy that stops a lane in one batch holds that lane of the engagement until the
  operator's knight continue (control.LaneHolds). The batch that reached the decoy tells the pump before its
  containers are swept and its `lane_stopped` entry is written, and the pump holds the lane at once, in memory and
  then in the engagement's lane flag. From then on every batch of the engagement, one still in `_setup` and one
  taken up later included, refuses each call of that lane it takes, a call handed out or leased before the stop
  included, for the lane and never runs it, as the dispatcher refuses the lane's calls in the batch that stopped it;
  the engagement's other lanes run on. Batches ending release nothing. `_setup` reads the lanes held before this
  knightd started, from the lane flag and from each `lane_stopped` entry, held until an operator continue names its
  lane (control.chain_lanes), before any call of the engagement runs. A call of another batch reads the hold at each stop check run.py and container.py
  make, the last once its guard is up and its commit written, as a call of the stopping batch reads the stop, so
  one that passed that check before the stop has the window a call of one batch has: its tool may start after the
  sweep, inside a guard the sweep killed (docs/engineering/known-gaps.md).

An engagement whose halt file or closed marker is on disk (`audit.halted`) is held too, with reason `halted`: by the
pump when it looks at a submission or a worker asks `hold`, and by knightd's poll for every engagement with unfinished
rows, so an engagement with a submission the pump has not taken up yet is held within one poll, and a halt lifted
before the pump reaches it still needs knight continue. No submission of a halted engagement is taken up. A halt or a close
ends every batch of that engagement under way: `hold` and `pick` say stop, so no worker takes another call, a call
taken goes back to queued when it asks the hold again, once it holds its slot or at its lane's next check before its
first chain write, unless that check finds the halt first and refuses the call for it as knight run --calls does, and
each dispatcher returns before a renewal of its run credential can revoke it under the halt. The batches of other
engagements run on. The calls not yet taken stay queued, and none of them is refused. knight continue refuses while the halt stands; once `knight resume`
lifts it, continue lets the hold go and the pump takes the submission up again under a new run credential. A close
is never lifted: `knight engagement close` purges the engagement's queued and finished rows, through knightd or under
its lock when knightd is down, and the other engagements' submissions run.

When the dispatcher pauses the batch as likely injection, the pump holds the engagement `injection_suspected` and
names the pause in run/knightd.log, so no other submission of that engagement starts, and none running beside it takes
another call, before the operator has read the refusals and run knight continue. The hold lands as the result that
paused the run comes back: after a gate refusal or a withheld lookup, the only results that can pause a run, the pump
reads the chain for a pause entry naming the call's run id (`audit.paused`); a chain it cannot read holds the engagement
too. Until that batch ends, every other batch of the engagement waits as under a hold, and none is taken up; the
batch that paused goes on, so the dispatcher refuses the rest of its calls for the run's pause as it does for knight
run --calls, and once it ends the engagement is held. A pause the dispatcher reports only at the end of the batch
(`dispatch.Results.paused`) holds the engagement then. A continue already at work when any hold of the pump's lands does
not lift that hold (control.Holds).

A row the batch never took stays queued with its document, for the next knightd or the next turn of the pump. A hook
that raises stops every worker (the dispatcher fails closed, and tells the pump through `on_died`): a call handed out
and not leased goes back to the scheduler at once, freeing its slot, and no other worker of the batch waits on the
scheduler for another call. The pump then finishes, as the dispatcher answered them,
the rows it had leased, and holds the engagement (`dispatch_failed`) so it is not taken up again until the operator
continues it. A file admission would refuse now (`file_refused`), a scope that no longer verifies, a scope that needs
passkey state written (which knightd never writes; `knight scope verify` in the foreground does), or a batch approval or
prover that cannot be had, a batch approval missing from its path included, holds the engagement too (`file_refused`,
`scope_invalid`, `scope_unrecorded`, `setup_failed`), with every row left queued.

Each row's call document is sealed in queue.db under the engagement's payload key (records.seal_payload). The pump
reads the engagement's card once per batch (records.queue_card) and opens each document in memory
(records.open_payload); the scheduler and the dispatcher are handed the plaintext in memory alone, and the pump
itself writes none of it. A card that cannot be read, or a document that does not open as a call, holds the
engagement `payload_unreadable`, names the call id in run/knightd.log and runs nothing of the batch, every row left
queued and sealed. A chain lock another writer held past its wait while the card is matched (audit.LockTimeout,
records.ChainUnread) holds nothing: run/knightd.log says so, the rows stay queued, and the pump takes the submission
up again on a later turn.

A call whose approval lapsed while it waited is withdrawn before any worker takes it. A row has lapsed (`lapsed`) when
admission stored an expiry on it and `approval._now()`, the clock approval.verify reads, plus admission's
`APPROVAL_MARGIN_SECONDS` is past that expiry. Before a batch starts, the pump withdraws its lapsed rows in one request
to the commit service (`withdraw`, reason `approval_expired`), which writes one `sched` withdraw entry and moves each
row to `refused` waiting `approval_expired`, dropping its document, and leaves them out of the batch. `pick` does the
same for an assignment whose approval lapsed in the scheduler: it withdraws that call and every other call of the
batch no worker was handed whose approval has lapsed, in one request, frees the assignment's slot (`finished`) and
picks again; a call withdrawn so and assigned later is only freed. A withdraw that fails before the batch starts
holds the engagement `setup_failed`, nothing of the batch started and its rows left as the queue holds them; one that
fails in `pick` ends the batch as a dispatcher failure does and holds the engagement `dispatch_failed`. A withdrawn call is never leased and no `call`
entry is written for it, so no run credential counts it at renewal (credential.refused_since). A call handed out
with at least the margin left runs, and run.execute checks its approval as under knight run --calls.

These holds live in memory and are named in run/knightd.log; knight status, which reads only files, does not show them.
Continue lets them go as it lets a pause go. Each hold of a fault, and a `sched_unwritten` hold the pump places, is
logged as an `engagement_held` error event in the engagement's event log (eventlog.py) with its reason code and the
failure class `ERROR_CODES` maps it to, and never the fault's words or a target; the operator's halt and an injection
pause have no row there and log none (docs/engineering/known-gaps.md, Known gaps). A batch logs `run_started`, with its calls, as it is
handed to the dispatcher, and `run_ended`, with the calls it answered, once it has ended, both notice events. An event
that cannot be logged changes nothing of the batch or the hold.

Each call a worker takes is bound to that worker's thread (`observe.bind`, with its queue call id and its engagement)
once its lease is in, and unbound (`observe.unbind`) once its result lands, whatever the result: a call refused for a
held lane or a run's pause, and one handed back, included. The dispatcher runs `on_take`, the call and `on_result` on
that one thread, so the stage the call is in and a command it waits on in flight (`observe.stage` and
`observe.in_flight`, at the sites observe.py names) name themselves in `run/inflight/<call id>.json` for knight status,
and a thread with no call bound writes nothing. When the batch ends, before anything else, the pump removes the
in-flight file of every call of the submission (`observe.clear`), so none outlives its batch, a worker that died and a
remove that failed included. knightd removes every file a knightd before it left when it starts (`observe.sweep`), once
it holds the lock.

`Pump.alive` is whether the pump thread runs. knightd's loop pings the dead man's switch (deadman.py) only while it
does, so a knightd that lost its pump stops pinging and the receiver alerts. When the pump's loop leaves by an
exception rather than the stop, the pump writes `run/pump.json` (observe.pump_stopped), with a reason from
observe.PUMP_REASONS that names the kind of exception (`stop_reason`) and never its text, and names the stop in
run/knightd.log, before it waits for the batches under way. knight status then says the pump stopped and that knightd
must be restarted; knightd removes the record as it starts and as it closes. The stop is logged as a `pump_stopped`
error event in knightd's own event log, with the same reason as its code.

The pump never writes queue.db or the chain itself: every row change goes through the commit service, and the
calls write their own entries as they do under `knight run --calls`. It passes neither `allow_rootful` nor a reader,
since admission refuses both.
"""

from __future__ import annotations

import dataclasses
import json
import sys
import threading
import time
from collections import Counter
from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from knight import (admission, approval, audit, authorize, batch, commitsvc, control, decide, dispatch, eventlog, failure,
                    observe, osint, queuestore, records, run, sched, scope)
from knight.output import terminal as t
from knight.queuestore import Row, Submission

THREAD = "knightd-pump"
# How long a held worker waits before it looks at its engagement's hold again.
HOLD_SECONDS: float = 0.1
# How long an idle pump waits before it looks for a submission again.
POLL_SECONDS: float = 0.25
# The reasons the pump holds an engagement itself.
SCOPE_INVALID = "scope_invalid"
SCOPE_UNRECORDED = "scope_unrecorded"
FILE_REFUSED = admission.FILE_REFUSED
SETUP_FAILED = "setup_failed"
DISPATCH_FAILED = "dispatch_failed"
HALTED = "halted"
# The dispatcher paused the run as likely injection (dispatch.PAUSE_AFTER_REFUSALS), so the engagement waits for
# the operator.
INJECTION_SUSPECTED = "injection_suspected"
# A decision of the scheduler's could not be recorded, so nothing of the engagement starts (sched.py).
SCHED_UNWRITTEN = "sched_unwritten"
# A queued call document did not open under the engagement's payload key, or the card was not there to open it.
PAYLOAD_UNREADABLE = "payload_unreadable"
# Why a call whose approval lapsed while it waited is withdrawn (`lapsed`): its row's wait_reason, and the reason of
# the one sched withdraw entry.
APPROVAL_EXPIRED = "approval_expired"
# The one map from the reason code of an error event (`log_error`) to its failure class (failure.py): each hold the
# pump places for a fault, and each reason of observe.PUMP_REASONS a stopped loop names. A hold of no fault, the
# operator's halt and an injection pause, has no row and logs no error event.
ERROR_CODES: dict[str, str] = {
    SCOPE_INVALID: failure.POLICY,
    SCOPE_UNRECORDED: failure.OPERATOR,
    FILE_REFUSED: failure.POLICY,
    SETUP_FAILED: failure.INFRA_FATAL,
    DISPATCH_FAILED: failure.INFRA_FATAL,
    PAYLOAD_UNREADABLE: failure.INFRA_FATAL,
    SCHED_UNWRITTEN: failure.INFRA_TRANSIENT,
    **{reason: failure.INFRA_FATAL for reason in observe.PUMP_REASONS},
}


def lapsed(row: Row, now: datetime) -> bool:
    """Whether the approval `row` waits under has lapsed: its expiry is set and `now` plus admission's margin
    (admission.APPROVAL_MARGIN_SECONDS) is past it. An expiry that does not read as a time counts as lapsed."""
    if row.approval_expires is None:
        return False
    at = admission.expiry_time(row.approval_expires)
    return at is None or now + timedelta(seconds=admission.APPROVAL_MARGIN_SECONDS) > at


class PumpError(Exception):
    pass


class Pump:
    """The thread that takes up each admitted submission and runs it, beside the others, through
    `dispatch.execute_many` under one scheduler."""

    def __init__(self, commit: commitsvc.CommitService, holds: control.Holds,
                 scheduler: sched.Scheduler | None = None, lanes: control.LaneHolds | None = None) -> None:
        self.commit = commit
        self.holds = holds
        # The lanes a decoy stopped, held until knight continue (control.LaneHolds), shared with the control socket.
        self.lanes = lanes if lanes is not None else control.LaneHolds()
        self.sched = scheduler if scheduler is not None else sched.Scheduler(dispatch.MAX_WORKERS)
        if commit is not None:
            self.sched.record(commit, self._unwritten)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        # The thread of each submission whose batch runs now, oldest taken up first.
        self._batches: dict[str, threading.Thread] = {}
        # The engagement and the class of each batch in `_batches`, which `next` counts against `slots`.
        self._kinds: dict[str, tuple[str, str]] = {}
        # The class of each call a batch handed the scheduler, by submission, noted once `sched.add` holds them.
        # `next` asks the scheduler which of them it still holds and whether any holds or may take a slot.
        self._calls: dict[str, dict[str, str]] = {}
        # The best class of each submission waiting to be taken up, by submission, kept by the pump's thread alone.
        self._classes: dict[str, str] = {}
        # The engagement of each submission waiting to be taken up, by submission, kept by the pump's thread alone.
        self._engagements: dict[str, str] = {}
        # The count of take-ups at each engagement's last, kept by the pump's thread alone, so `_next` takes the
        # engagements in turn, the one taken up longest ago first. One with nothing under way or known to wait is
        # forgotten, and counts as one never taken up.
        self._turns: dict[str, int] = {}
        self._taken = 0
        self._lock = threading.Lock()
        # Taken while the held engagements are read and handed to the scheduler, so an older read never lands last.
        self._syncing = threading.Lock()
        # (engagement, submission) for each batch that found its run paused as likely injection and runs on.
        self._pausing: set[tuple[str, str]] = set()
        # The engagement of each submission whose batch is under way in `run_submission`.
        self._live: dict[str, str] = {}
        # The engagements held sched_unwritten whose engagement_held event is not yet logged: noted under the
        # scheduler's lock (`_unwritten`) and logged later by a batch's thread or the pump's loop (`_log_unwritten`).
        # `_logging` is taken around the list alone.
        self._unlogged: list[str] = []
        self._logging = threading.Lock()
        # Told, when set, of what the batches saw, each with time.monotonic() read once they saw it: ("held",
        # engagement) each time a batch's check finds its engagement held, ("taken", call id) once a call's row is
        # leased and the scheduler counts it taken, and ("go", call id) each time the hold, asked again by a taken
        # call, lets it go on to its start. Tests set it; knightd sets none.
        self.on_event: Callable[[str, str, float], None] | None = None

    @property
    def running(self) -> str | None:
        """The oldest submission whose batch runs now, or None when none runs."""
        with self._lock:
            return next(iter(self._batches), None)

    @property
    def slots(self) -> int:
        """How many batches of one class may hold a slot or may take one as a submission is taken up, a quarter of the
        bound on the batches under way across all engagements and a third of each engagement's cap: the scheduler's
        slots, which knightd reads once from knight.toml (sched.configured_slots) and builds the scheduler with, before
        the pump."""
        return self.sched.slots

    @property
    def alive(self) -> bool:
        """Whether the pump's thread runs: knightd's dead man's switch pings only while it does (deadman.py)."""
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        self._thread = threading.Thread(target=self._serve, name=THREAD)
        self._thread.start()

    def stop(self) -> None:
        """Take no more calls, let each running call finish and be recorded, then end every batch and the thread."""
        self._stop.set()
        if self._thread is not None and self._thread is not threading.current_thread():
            self._thread.join()

    def _warn(self, why: str) -> None:
        print(f"knightd: warning: {t(why)}", file=sys.stderr)

    def _event(self, kind: str, subject: str, at: float | None = None) -> None:
        # `at` is a time read before the check the event reports, so a test can order the event against another one.
        if self.on_event is not None:
            self.on_event(kind, subject, time.monotonic() if at is None else at)

    def _unwritten(self, engagement: str, why: str) -> None:
        """The scheduler could not record a decision of `engagement`'s: hold it and say so. Called under the
        scheduler's lock, which already holds the engagement, so this never calls the scheduler; a hold it places is
        noted, and its event logged once the scheduler's call has returned (`_log_unwritten`).

        When the engagement's halt or close is on disk the hold is `halted`, with the halt's words, and no
        `sched_unwritten` event: the halt or the close is why the record was refused, and continue must not be offered
        for an engagement that is closed."""
        placed = self.holds.reason(engagement) is None
        if placed and self._halt_on_disk(engagement):
            # The record was refused because of the halt or the close: the closed marker refuses every entry
            # (audit.not_closed), and it can land before `held` next reads the halt. It is held as `held` holds it.
            self.holds.hold(engagement, HALTED)
            self._warn(f"{why}; engagement {engagement} is halted or closed; it is held, its calls not started stay "
                       "queued, and knight continue takes it up once the halt is lifted")
            return
        if placed:
            self.holds.hold(engagement, SCHED_UNWRITTEN)
        self._warn(f"{why}; engagement {engagement} is held ({SCHED_UNWRITTEN}), its calls stay queued, and knight "
                   "continue takes it up again")
        if placed:
            with self._logging:
                self._unlogged.append(engagement)

    @staticmethod
    def _halt_on_disk(engagement: str) -> bool:
        """Whether the engagement's halt file or closed marker is on disk (audit.halted). A halt file or closed marker
        that cannot be looked at counts as there (audit._there). Any error audit.halted raises counts as none here: an
        id or a home it refuses, and an OSError from halt_path or closed_path when the halt or audit folder cannot be
        listed (audit._one_case); the record that was not written then holds the engagement."""
        try:
            return audit.halted(engagement)
        except Exception:  # noqa: BLE001 - `_unwritten` runs under the scheduler's lock and raises nothing
            return False

    def _log_unwritten(self) -> None:
        """Log the engagement_held event of each sched_unwritten hold `_unwritten` noted, outside the scheduler's
        lock and never on a dispatch worker: a batch's thread calls it after it hands the scheduler its calls and
        before its run_ended, and the pump's loop on each pass and as it ends."""
        with self._logging:
            noted, self._unlogged = self._unlogged, []
        for engagement in noted:
            log_error(SCHED_UNWRITTEN, engagement)

    def sync_held(self) -> None:
        """Tell the scheduler which engagements are held now, so it assigns no call of one, and which batches are
        parked beside one whose run is pausing, so it assigns none of theirs before that batch ends and the
        engagement is held."""
        with self._syncing:
            with self._lock:
                pausing = self._pausing.copy()
                # A batch that is pausing itself is never parked beside another, so two never wait on each other.
                parked = {s for s, e in self._live.items()
                          if (e, s) not in pausing and any(e == pe and s != ps for pe, ps in pausing)}
            # The holds are read under the scheduler's lock, where a sched_unwritten hold is placed (`_unwritten`).
            self.sched.sync_held(self.holds.snapshot, parked)

    def held(self, engagement: str) -> bool:
        """Whether `engagement` is held: by a hold in memory, or by a halt or a close on disk, which this holds as
        `halted` until continue lets it go. A halt that cannot be read holds it too."""
        if self.holds.held(engagement):
            return True
        try:
            halted = audit.halted(engagement)
        except Exception as exc:  # noqa: BLE001 - a halt that cannot be read holds the engagement
            halted = True
            why = f"whether engagement {engagement} is halted cannot be read ({exc})"
        else:
            why = f"engagement {engagement} is halted or closed"
        if not halted:
            return False
        if self.holds.reason(engagement) is None:
            self.holds.hold(engagement, HALTED)
            self.sync_held()
            self._warn(f"{why}; it is held, its calls not started stay queued, and knight continue takes it up once "
                       "the halt is lifted")
        return True

    def halted(self, engagement: str) -> bool:
        """Whether `engagement` is held as `halted`, or its halt or close is on disk under a hold of another reason. A
        halt that cannot be read counts as one."""
        if self.holds.reason(engagement) == HALTED:
            return True
        try:
            return audit.halted(engagement)
        except Exception:  # noqa: BLE001 - a halt that cannot be read ends the batch as a halt does
            return True

    def _serve(self) -> None:
        try:
            while not self._stop.is_set():
                self._log_unwritten()
                try:
                    found = self._next()
                except (commitsvc.CommitError, queuestore.QueueError) as exc:
                    self._warn(f"the pump could not read the queue: {exc}")
                    found = None
                if found is None:
                    self._stop.wait(POLL_SECONDS)
                    continue
                sub, klass = found
                try:
                    self._begin(sub, klass)
                except RuntimeError as exc:
                    # thread.start() raises RuntimeError once the process holds as many threads as it may. The batch
                    # never ran, so its rows are as the queue holds them, and a later poll takes it up again.
                    with self._lock:
                        self._batches.pop(sub.sub_id, None)
                        self._kinds.pop(sub.sub_id, None)
                        self._calls.pop(sub.sub_id, None)
                    self._warn(f"submission {sub.sub_id} could not be taken up, as no thread could be started for "
                               f"its batch ({exc}); it stays queued and is taken up again")
                    self._stop.wait(POLL_SECONDS)
        except BaseException as exc:
            # The loop is gone, so no submission is taken up again before knightd restarts: the record says so to knight
            # status, with the kind of exception alone, before the batches under way are waited for.
            reason = stop_reason(exc)
            observe.pump_stopped(reason)
            self._warn(f"the pump stopped ({reason}); knightd takes up no more submissions until it is restarted, and "
                       "knight status says so")
            log_error(reason)
            raise
        finally:
            # Each batch takes no more calls once the stop is set, and ends once its running calls are recorded.
            with self._lock:
                batches = list(self._batches.values())
            for thread in batches:
                thread.join()
            self._log_unwritten()

    def next(self) -> Submission | None:
        """The oldest submission with a queued row, an admit entry in the chain, an engagement not held and no batch
        running, whose class has room (`_next`). A submission's class is the best class among its queued rows."""
        found = self._next()
        return None if found is None else found[0]

    def _next(self) -> tuple[Submission, str] | None:
        """`next`'s submission and the class it is counted in while its batch runs, or None. Asked by one thread at a
        time, in knightd the pump's own, which is the only one that reads or writes `_classes`.

        A class has room while fewer than `slots` of its batches compete for a slot. A batch competes while it starts
        up, before the scheduler holds its calls, and then while the scheduler runs one of its calls or would start one
        were a slot free (`_competing`). A batch whose calls all wait on their target, on their submission's workers or
        on a hold, or that is parked beside a pausing batch, takes no place in its class, so it keeps no submission out
        of a class's room it cannot use. While a batch of an engagement waits so, a submission of another engagement
        in its class is taken up before that engagement's next one. A batch counts in the class it was taken up in
        until the scheduler holds its calls, then in the best class among those it has left.

        Beside that, no submission is taken up while `slots` times the number of classes batches are under way across
        all engagements, or `slots` fewer of its own engagement, whatever they wait on, held or not, so the bound is
        the most ever under way and one engagement's batches, held ones included, never fill it alone. Batches of one
        engagement at its cap keep their own engagement's next submission, of any class, waiting until one of them
        ends, even while slots are free. The engagements take turns: of the
        submissions that may be taken up, a look takes one of the engagement taken up longest ago, one never taken up
        (`_turns`) first, and the oldest of that engagement, so none waits for another's queue to drain. One whose
        engagement has a batch of its class waiting so still goes after every other engagement's, as above."""
        with self._lock:
            running = set(self._batches)
            kinds = dict(self._kinds)
            calls = {s: dict(c) for s, c in self._calls.items()}
            pausing = set(self._pausing)
        competing, left = self._competing(calls)
        busy: Counter[str] = Counter()
        # The (engagement, class) of each batch the scheduler holds that takes no place, its calls all waiting.
        stalled: set[tuple[str, str]] = set()
        # Every batch under way of each engagement, held or not, which the bound counts.
        under_way: Counter[str] = Counter(engagement for engagement, _ in kinds.values())
        for sub_id, (engagement, taken) in kinds.items():
            # A batch of a held engagement runs no call until continue, so it takes the place of no other batch.
            if self.holds.held(engagement):
                continue
            # The class it was taken up in until the scheduler holds its calls, then that of the calls it has left.
            klass = left.get(sub_id, taken)
            if (engagement, sub_id) not in pausing and any(e == engagement and s != sub_id for e, s in pausing):
                # Parked beside a pausing batch: the scheduler starts nothing of it before that batch ends.
                continue
            if sub_id not in calls or sub_id in competing:
                busy[klass] += 1
            else:
                stalled.add((engagement, klass))
        queued = self.commit.queued_submissions()
        # The scheduler places each submission by admission order, so one taken up again keeps its place.
        self.sched.seen(queued)
        waiting = set(queued)
        for sub_id in [s for s in self._classes if s not in waiting]:
            del self._classes[sub_id]
        for sub_id in [s for s in self._engagements if s not in waiting]:
            del self._engagements[sub_id]
        present = set(under_way) | set(self._engagements.values())
        for engagement in [e for e in self._turns if e not in present]:
            del self._turns[engagement]
        # Each batch holds threads of its own, so a long queue waiting on one target never starts one per row, from
        # one engagement or from many. One engagement's cap is the slots below the bound, so its batches alone, held
        # or waiting on a busy target, never fill it, and another engagement always has room.
        bound = self.slots * len(queuestore.PRIORITY_CLASSES)
        cap = bound - self.slots
        if sum(under_way.values()) >= bound or all(busy[klass] >= self.slots for klass in queuestore.PRIORITY_CLASSES):
            # The bound across engagements is reached, or every class is full, so a look reads no submission and no
            # class.
            return None
        # The submission to take up and its class, with its order: one whose engagement has a batch of its class
        # waiting in the scheduler, which it would likely join, after every other; then its engagement's turn; then
        # its place in the queue.
        best: tuple[tuple[bool, int, int], Submission, str] | None = None
        for place, sub_id in enumerate(queued):
            if sub_id in running:
                continue
            known = self._classes.get(sub_id)
            if known is not None and busy[known] >= self.slots:
                # Its class is known and full, so the look reads nothing more of it.
                continue
            whose = self._engagements.get(sub_id)
            if whose is not None and (under_way[whose] >= cap or (
                    best is not None and (False, self._turns.get(whose, 0)) >= best[0][:2])):
                # Its engagement is known and at its cap, or its turn comes after the submission found, so the look
                # reads nothing more of it either.
                continue
            sub = self.commit.submission(sub_id)
            if sub is not None:
                self._engagements[sub_id] = sub.engagement
            if sub is None or sub.admit_seq is None or under_way[sub.engagement] >= cap or self.held(
                    sub.engagement) or self._paused_beside(sub.engagement, None):
                continue
            klass = self._class_of(sub_id)
            if busy[klass] >= self.slots:
                continue
            order = ((sub.engagement, klass) in stalled, self._turns.get(sub.engagement, 0), place)
            if best is None or order < best[0]:
                best = (order, sub, klass)
            if order[:2] == (False, 0):
                # Its engagement's turn is first and none of its batches waits so, so nothing later comes before it.
                return sub, klass
        return None if best is None else (best[1], best[2])

    def _competing(self, calls: dict[str, dict[str, str]]) -> tuple[set[str], dict[str, str]]:
        """The batches in `calls` that hold a slot or may take one: the scheduler runs one of their calls, or decide(),
        asked of the scheduler's snapshot, starts one or defers it for `capacity` alone. Beside them, for each batch
        with a call the scheduler still holds, waiting or running, the best class among those calls, so a batch whose
        better calls have been answered counts in the class of the calls it has left. The snapshot is read under the
        scheduler's lock, which the pump's thread takes here beside no other lock."""
        if not calls:
            return set(), {}
        snapshot = self.sched.snapshot()
        decision = decide.decide(snapshot, self.sched.clock())
        running = {r.call_id for r in snapshot.running}
        open_calls = (running | {s.call_id for s in decision.starts}
                      | {d.call_id for d in decision.defers if d.reason == decide.CAPACITY})
        held = running | {i.call_id for i in snapshot.items}
        classes: dict[str, str] = {}
        for sub_id, ids in calls.items():
            left = {klass for call_id, klass in ids.items() if call_id in held}
            best = next((c for c in queuestore.PRIORITY_CLASSES if c in left), None)
            if best is not None:
                classes[sub_id] = best
        return {sub_id for sub_id, ids in calls.items() if not open_calls.isdisjoint(ids)}, classes

    def _class_of(self, sub_id: str) -> str:
        """The best class among the submission's queued rows, P1 first, read from the queue once while it waits to be
        taken up; the queue's default class when no row of a class it knows is left."""
        klass = self._classes.get(sub_id)
        if klass is None:
            found = {r.priority_class for r in self.commit.queued(sub_id, admission.MAX_CALLS)}
            klass = next((c for c in queuestore.PRIORITY_CLASSES if c in found), queuestore.DEFAULT_CLASS)
            self._classes[sub_id] = klass
        return klass

    def _begin(self, sub: Submission, klass: str) -> None:
        thread = threading.Thread(target=self._batch, args=(sub,), name=f"{THREAD}-{sub.sub_id[:8]}")
        with self._lock:
            self._batches[sub.sub_id] = thread
            self._kinds[sub.sub_id] = (sub.engagement, klass)
        # Read again when the submission is next taken up, since its batch may finish its best rows.
        self._classes.pop(sub.sub_id, None)
        thread.start()
        # Its engagement's turn is spent once its batch runs, so one whose thread could not start keeps its turn.
        self._taken += 1
        self._turns[sub.engagement] = self._taken

    def _batch(self, sub: Submission) -> None:
        try:
            self.run_submission(sub)
        except Exception as exc:  # noqa: BLE001 - the daemon goes on; the rows stay as the queue holds them
            self._warn(f"submission {sub.sub_id} stopped: {type(exc).__name__}: {exc}")
        finally:
            with self._lock:
                self._batches.pop(sub.sub_id, None)
                self._kinds.pop(sub.sub_id, None)
                self._calls.pop(sub.sub_id, None)

    def _setup(self, sub: Submission) -> tuple[dict[str, Any], dict[str, Any] | None, authorize.Prover] | None:
        """The verified scope, the batch approval and the prover for `sub`; None, holding its engagement, when one
        cannot be had. A halt or a close is read before the scope, and the scope is verified read only: knightd writes
        no passkey state, so a scope that needs some written holds the engagement `scope_unrecorded`."""
        if self.held(sub.engagement):
            return None
        scope_path, pub = Path(sub.scope_path), Path(sub.pub_path)
        # Neither the scope, its key, nor the batch approval is read unless admission would read it now.
        why = admission.files_problem(scope_path, pub, Path(sub.batch_path) if sub.batch_path else None)
        if why is not None:
            self._hold(sub, FILE_REFUSED, f"submission {sub.sub_id} cannot start: {why}")
            return None
        try:
            verified = scope.verify(scope_path, pub, read_only=True)
            if verified.get("engagement") != sub.engagement:
                raise scope.ScopeError(f"the scope is now for engagement {verified.get('engagement')}")
        except scope.Unrecorded as exc:
            self._hold(sub, SCOPE_UNRECORDED, f"the scope of submission {sub.sub_id} cannot be used yet ({exc})")
            return None
        except Exception as exc:  # noqa: BLE001 - whatever stops the scope verifying holds the engagement
            self._hold(sub, SCOPE_INVALID, f"the scope of submission {sub.sub_id} does not verify again ({exc})")
            return None
        try:
            batch_doc = batch.load(Path(sub.batch_path)) if sub.batch_path else None
            prover = authorize.Prover(scope_path, public_key=pub)
        except Exception as exc:  # noqa: BLE001 - nothing runs without its approval and its prover
            self._hold(sub, SETUP_FAILED, f"submission {sub.sub_id} cannot start: {exc}")
            return None
        try:
            # The lanes a decoy stopped before this knightd started, from the lane flag and the chain, held before any
            # call of the engagement runs.
            self.lanes.ensure(sub.engagement)
        except Exception as exc:  # noqa: BLE001 - lanes that cannot be read hold the whole engagement
            self._hold(sub, SETUP_FAILED, f"submission {sub.sub_id} cannot start: the lanes a decoy stopped in "
                       f"{sub.engagement} cannot be read ({exc})")
            return None
        return verified, batch_doc, prover

    def _hold(self, sub: Submission, reason: str, why: str) -> None:
        self.holds.hold(sub.engagement, reason)
        self.sync_held()
        self._warn(f"{why}; engagement {sub.engagement} is held, its calls stay queued, and knight continue takes it "
                   "up again")
        log_error(reason, sub.engagement)

    def _open(self, sub: Submission, rows: list[Row]) -> list[tuple[bytes, dict[str, Any]]] | None:
        """Each row's call document, opened in memory with the engagement's card (records.queue_card), read once for
        the batch, and the call it holds. When the card cannot be read or a document does not open as a call, the
        engagement is held `payload_unreadable`, run/knightd.log names the call, and None is returned: every row stays
        queued and sealed, and continue takes the submission up again. A chain lock held past its wait while the card
        is matched holds nothing: run/knightd.log says so, every row stays queued, and the pump takes the submission
        up again on a later turn."""
        call_id = rows[0].call_id
        try:
            card = records.queue_card(sub.engagement)
            out: list[tuple[bytes, dict[str, Any]]] = []
            for row in rows:
                call_id = row.call_id
                plain = records.open_payload(card, row.call_id, row.payload or b"")
                call = json.loads(plain)
                if not isinstance(call, dict):
                    raise ValueError("it holds no JSON object")
                out.append((plain, call))
        except records.ChainUnread as exc:
            if not exc.transient:
                self._hold(sub, PAYLOAD_UNREADABLE, f"submission {sub.sub_id} cannot start ({PAYLOAD_UNREADABLE}): "
                           f"the card its queued documents open with cannot be read: {exc}")
                return None
            self._warn(f"submission {sub.sub_id} waits: the audit chain of {sub.engagement} was held by another writer "
                       f"past the wait ({exc.cause}), so its card could not be read; its calls stay queued and are "
                       "taken up again")
            return None
        except (records.RecordError, ValueError) as exc:
            self._hold(sub, PAYLOAD_UNREADABLE, f"submission {sub.sub_id} cannot start ({PAYLOAD_UNREADABLE}): the "
                       f"queued document of call {call_id} cannot be opened: {exc}")
            return None
        return out

    def run_submission(self, sub: Submission) -> None:
        """Run the submission's queued calls through the dispatcher under the scheduler, leasing and finishing each row
        it takes."""
        rows: list[Row] = self.commit.queued(sub.sub_id, admission.MAX_CALLS)
        if not rows:
            return
        found = self._setup(sub)
        if found is None:
            return
        verified, batch_doc, prover = found
        scope_path, pub = Path(sub.scope_path), Path(sub.pub_path)
        # A call whose approval lapsed while it waited is withdrawn in one record and left out of the batch, so no
        # worker leases it and no run credential counts it.
        now = approval._now()
        stale = {r.call_id for r in rows if lapsed(r, now)}
        if stale:
            try:
                self.commit.withdraw(sub.engagement, [r.call_id for r in rows if r.call_id in stale], APPROVAL_EXPIRED)
            except Exception as exc:  # noqa: BLE001 - nothing of the batch starts; its rows stay as the queue holds them
                self._hold(sub, SETUP_FAILED, f"submission {sub.sub_id} cannot start: its calls whose approval lapsed "
                           f"could not be withdrawn ({exc})")
                return
            rows = [r for r in rows if r.call_id not in stale]
            if not rows:
                return
        opened = self._open(sub, rows)
        if opened is None:
            return
        # The scheduler is handed each row with its document in plaintext, in memory only; queue.db keeps it sealed.
        rows = [dataclasses.replace(r, payload=plain) for r, (plain, _) in zip(rows, opened, strict=True)]
        calls = [call for _, call in opened]
        ids = [r.call_id for r in rows]
        lock = threading.Lock()
        taken: set[int] = set()
        answered: set[int] = set()
        failed: list[str] = []
        over: list[bool] = []  # set under `lock` once the batch's finally ran
        # The call each worker thread has taken and not yet been told the result of, by the thread's id.
        taking: dict[int, int] = {}
        # The calls the scheduler handed to this batch's workers, and those whose slot this batch has freed since.
        handed: set[int] = set()
        freed: set[int] = set()
        # The calls this batch withdrew once their approval lapsed in the scheduler, never handed to a worker.
        withdrawn: set[int] = set()
        # The scheduler records why each call waits from here on, starting from rows that name no reason.
        self.commit.wait(sub.sub_id, None)
        try:
            self.sched.add(sub, [dataclasses.replace(r, wait_reason=None) for r in rows])
        except sched.SchedError as exc:
            self._hold(sub, SETUP_FAILED, f"submission {sub.sub_id} cannot start: {exc}")
            return
        finally:
            self._log_unwritten()
        # From here `next` counts this batch by what the scheduler holds of it, no longer as a batch starting up.
        with self._lock:
            self._calls[sub.sub_id] = {r.call_id: r.priority_class for r in rows}

        # Why this batch's own result paused its run, once the chain names the pause: the other batches of the
        # engagement wait from then on, and the engagement is held when this batch ends.
        paused_here: list[str] = []

        def held() -> bool:
            if self.held(sub.engagement) or self._paused_beside(sub.engagement, sub.sub_id):
                self._event("held", sub.engagement)
                return True
            return False

        def held_unlocked() -> bool:
            """`held` as the lane asks it under the engagement's chain lock (run.under_chain_lock): the holds in memory
            (control.Holds, whose own lock waits on nothing), the halt and close files (audit.halted, which reads two
            paths and takes no lock), and the batches pausing beside this one through the pump's own lock
            (`_paused_beside`, never held across another lock). It places no hold and never tells the scheduler, as
            `held` does on a halt it finds first (`self.held`, through `sync_held`): that takes the scheduler's lock,
            which a tick may hold while it waits on the commit thread, which may wait on this chain lock. A halt found
            here first is held, and the scheduler told, at the batch's next ask outside the lock, once the call is
            handed back."""
            try:
                halted = audit.halted(sub.engagement)
            except Exception:  # noqa: BLE001 - a halt that cannot be read holds the engagement, as in `self.held`
                halted = True
            if self.holds.held(sub.engagement) or halted or self._paused_beside(sub.engagement, sub.sub_id):
                self._event("held", sub.engagement)
                return True
            return False

        def stopped() -> bool:
            return self._stop.is_set() or held()

        def give_up() -> bool:
            # A worker that died stops every worker of the batch, so none waits on the scheduler for another call.
            return stopped() or bool(failed)

        def dead(why: str) -> None:
            with lock:
                if over:  # the finally ran: a late death of a worker settle gave up on marks no later batch
                    return
                failed.append(f"a worker of the dispatcher died ({why})")
            # The batch ends held dispatch_failed. Until then the batches beside it wait, as beside a pause: the death
            # may be the pause's own entry failing to be written, which the pump is then never told of.
            with self._lock:
                self._pausing.add((sub.engagement, sub.sub_id))
            self.sync_held()

        def hold() -> bool:
            with lock:
                n = taking.get(threading.get_ident())
            if n is not None:
                # Asked again by a call holding its target's slot, and by its lane up to its first chain write: never
                # waits, so a held call goes back to queued. The go carries the time read before the check. The lane's
                # last ask comes under the engagement's chain lock, and there no lock the scheduler holds is taken.
                asked = time.monotonic()
                if self._stop.is_set() or (held_unlocked() if run.under_chain_lock() else held()):
                    return False
                self._event("go", ids[n], asked)
                return True
            while held():
                if failed:
                    # A worker died: the batch ends, held dispatch_failed, whatever else holds the engagement.
                    return False
                # A halt or a close ends the batch, and its run credential with it, so no renewal under the halt
                # revokes that credential for good; continue takes the submission up again under a new one.
                if self.halted(sub.engagement) or self._stop.wait(HOLD_SECONDS):
                    return False
            return not self._stop.is_set()

        def withdrew(n: int) -> bool:
            """Hand assignment `n` to its worker, or, when its approval has lapsed, withdraw it and every other call
            of the batch no worker was handed whose approval has lapsed too, in one record, and free its slot. A call
            withdrawn earlier is only freed. True when `n` is not handed out."""
            now = approval._now()
            with lock:
                if n in withdrawn:
                    stale: list[int] = []
                elif lapsed(rows[n], now):
                    stale = [m for m in range(len(rows))
                             if m not in handed and m not in withdrawn and lapsed(rows[m], now)]
                    withdrawn.update(stale)
                else:
                    handed.add(n)
                    return False
            if stale:
                try:
                    self.commit.withdraw(sub.engagement, [ids[m] for m in stale], APPROVAL_EXPIRED)
                except Exception as exc:
                    with lock:
                        failed.append(f"the calls whose approval lapsed could not be withdrawn: {exc}")
                    # Never leased, so it stays queued; the batch ends held dispatch_failed.
                    self.sched.gave_back(ids[n])
                    raise
            self.sched.finished(ids[n])
            return True

        def pick() -> int | None:
            while True:
                self.sync_held()
                n = self.sched.pick_for(sub.sub_id, give_up)
                if n is None and not stopped():
                    # The submission has no call left for the scheduler to start, or a worker of the batch died.
                    return None
                if n is not None:
                    if not give_up():
                        if withdrew(n):
                            continue
                        return n
                    # Assigned as a hold, a stop or a worker's death landed: it goes back to its place, never leased,
                    # and stays queued.
                    self.sync_held()
                    self.sched.gave_back(ids[n])
                if failed:
                    return None
                # Wait as `hold` waits: a continue goes on, and a halt, a close or a stop ends the worker.
                if not hold():
                    return None

        def gone(n: int) -> None:
            # Handed out and never taken: its slot is free at once, so no worker beside it waits on it, and the call
            # waits in its place until the batch ends.
            with lock:
                freed.add(n)
            self.sched.gave_back(ids[n])

        def on_take(n: int) -> None:
            try:
                leased = self.commit.lease(ids[n])
            except Exception as exc:
                with lock:
                    failed.append(f"call {ids[n]} could not be leased: {exc}")
                gone(n)
                raise
            if not leased:
                with lock:
                    failed.append(f"call {ids[n]} was no longer queued")
                gone(n)
                raise PumpError(f"call {ids[n]} of submission {sub.sub_id} was no longer queued")
            with lock:
                taken.add(n)
                taking[threading.get_ident()] = n
            # The call is this thread's until its result lands, so a command it waits on names itself in flight.
            observe.bind(ids[n], sub.engagement)
            self.sched.took(ids[n])
            self._event("taken", ids[n])

        def on_result(n: int, result: run.Result | osint.Result) -> None:
            with lock:
                taking.pop(threading.get_ident(), None)
            if not paused_here and _may_pause(result):
                why = self._run_paused(sub, calls[n])
                if why is not None:
                    with self._lock:
                        paused_here.append(why)
                        self._pausing.add((sub.engagement, sub.sub_id))
                    # Before this call's slot frees and the scheduler ticks again, so no call beside it starts.
                    self.sync_held()
            try:
                self._answer(ids[n], result)
            except Exception as exc:
                with lock:
                    failed.append(f"call {ids[n]} could not be finished: {exc}")
                raise
            finally:
                # Its slot is free whatever its row became. A call handed back is queued again and the batch, which
                # took it once, never takes it again, so the scheduler forgets it until the submission's next batch.
                with lock:
                    freed.add(n)
                observe.unbind()
                self.sched.finished(ids[n])
            with lock:
                answered.add(n)

        with self._lock:
            self._live[sub.sub_id] = sub.engagement
        eventlog.emit("run_started", engagement=sub.engagement, calls=len(ids))
        results: dispatch.Results | None = None
        try:
            try:
                results = dispatch.execute_many(
                    calls,
                    verified,
                    pub,
                    workers=sub.workers,
                    per_target=sub.per_target,
                    # As knight run --calls: each renewal verifies the scope file again and checks any owner proof due.
                    recheck=lambda: prover.recheck(scope.verify(scope_path, pub, read_only=True)),
                    batch_doc=batch_doc,
                    prover=prover,
                    call_ids=ids,
                    hold=hold,
                    on_take=on_take,
                    on_result=on_result,
                    pick=pick,
                    on_died=dead,
                    lane_stop=lambda lane: self._lane_stopped(sub.engagement, lane),
                    on_lane_stop=lambda lane, why: self._stop_lane(sub.engagement, lane, why),
                    settle_by=dispatch.settle_deadline(verified),
                )
            except Exception as exc:  # noqa: BLE001 - the daemon goes on; the engagement is held below
                failed.append(f"the dispatcher raised {type(exc).__name__}: {exc}")
        finally:
            try:
                # Every worker has returned, or settle gave up on one (dispatch._give_up): its answer is dropped, the hooks it
                # has not entered are skipped (dispatch._answered), a late death is ignored (dead), and its call's start stays
                # open for a halt or knight reconcile. No file of the batch's calls outlives it. observe.clear never raises.
                observe.clear(ids)
                self._release(sub, ids, handed - freed, taken)
                self._settle(sub, ids, calls, taken - answered, results)
                failed += [f"it ended with entries the audit chain did not take: {', '.join(results.unwritten)}"] if results is not None and results.unwritten else []
                if failed:
                    self._hold(sub, DISPATCH_FAILED, f"submission {sub.sub_id} stopped: {failed[0]}")
                paused = results.paused if results is not None and results.paused is not None else None
                if paused is not None or paused_here:
                    # The pause the dispatcher keeps for the run's ids alone holds the whole engagement here, so no
                    # other submission of it starts, and none beside it takes another call, before the operator has
                    # read the refusals and continued.
                    self._hold(sub, INJECTION_SUSPECTED, f"submission {sub.sub_id} paused ({INJECTION_SUSPECTED}): "
                               f"{paused or paused_here[0]}")
            finally:
                with lock:
                    over.append(True)
                # Only once the hold is in place, so the batches beside this one never see the engagement free.
                with self._lock:
                    self._pausing.discard((sub.engagement, sub.sub_id))
                    self._live.pop(sub.sub_id, None)
                with lock:
                    count = len(answered)
                self._log_unwritten()
                eventlog.emit("run_ended", engagement=sub.engagement, calls=count)

    def _stop_lane(self, engagement: str, lane: str, why: str) -> None:
        """A decoy stopped `lane` in a batch of `engagement`: the lane is held, in memory at once and then in its lane
        flag, until the operator's knight continue, so every batch of the engagement refuses its calls from here on
        (dispatch's `lane_stop`)."""
        unwritten = self.lanes.hold(engagement, lane, why)
        if unwritten is not None:
            self._warn(f"the lane flag of {engagement} could not be written ({unwritten}); lane {lane} is held in "
                       "memory, and after a restart the decoy call's outcome entry holds it, if the audit chain takes that entry")

    def _lane_stopped(self, engagement: str, lane: str) -> str | None:
        """Why `lane` of `engagement` is held, or None."""
        return self.lanes.held(engagement, lane)

    def _paused_beside(self, engagement: str, sub_id: str | None) -> bool:
        """Whether a batch of `engagement` other than `sub_id`'s found its run paused and has not yet ended. Never
        for a batch that is pausing itself, so two batches pausing at once, or whose workers died, never wait on each
        other and each ends."""
        with self._lock:
            return (engagement, sub_id) not in self._pausing and any(
                e == engagement and s != sub_id for e, s in self._pausing)

    def _run_paused(self, sub: Submission, call: Any) -> str | None:
        """Why the run of `call` is paused, read from the chain, or None when no pause entry the operator has not
        acknowledged names its run id. A chain that cannot be read is taken as a pause."""
        run_id = str(call.get("run_id")) if isinstance(call, dict) else ""
        try:
            entry = audit.paused(audit.entries(sub.engagement), run_id, Path(sub.pub_path))
        except Exception as exc:  # noqa: BLE001 - a pause that cannot be read holds the engagement
            return f"whether run {run_id} is paused cannot be read ({exc})"
        if entry is None:
            return None
        return f"{dispatch.PAUSED} (run {run_id}, chain entry {entry.get('seq')})"

    def _release(self, sub: Submission, ids: list[str], left: set[int], taken: set[int]) -> None:
        """Once the batch is over, free each call the scheduler handed it and no result freed: one a worker took ends,
        and one a worker died before taking goes back to its place. Then the scheduler forgets the submission's
        waiting calls, which stay queued for its next batch."""
        for n in sorted(left):
            try:
                if n in taken:
                    self.sched.finished(ids[n])
                else:
                    self.sched.gave_back(ids[n])
            except sched.SchedError as exc:
                self._warn(f"call {ids[n]} of submission {sub.sub_id} could not be handed back to the scheduler: {exc}")
        self.sched.ended(sub.sub_id)

    def _answer(self, call_id: str, result: run.Result | osint.Result) -> None:
        """Finish the row as its result names, or put it back to queued when the dispatcher handed it back not run."""
        if isinstance(result, dispatch.HeldBack):
            if not self.commit.put_back(call_id):
                raise PumpError(f"call {call_id} was handed back not run and is no longer leased")
            return
        self.commit.finish(call_id, result)

    def _settle(self, sub: Submission, ids: list[str], calls: list[Any], left: set[int],
                results: list[run.Result | osint.Result] | None) -> None:
        """Finish each row a worker leased and no `on_result` finished, as the dispatcher answered it; one it handed
        back goes back to queued."""
        for n in sorted(left):
            result = results[n] if results is not None else run.Result(
                "refused", dict(calls[n]) if isinstance(calls[n], dict) else {},
                reasons=["not run: the dispatcher stopped"], failure_class=failure.INFRA_FATAL)
            try:
                self._answer(ids[n], result)
            except Exception as exc:  # noqa: BLE001 - the row stays leased; the next knightd settles it
                self._warn(f"call {ids[n]} of submission {sub.sub_id} stays leased: {exc}")


def stop_reason(exc: BaseException) -> str:
    """The reason in observe.PUMP_REASONS for an exception that ended the pump's loop, by its class alone."""
    for kind, reason in ((RuntimeError, "runtime_error"), (MemoryError, "memory_error"), (OSError, "os_error")):
        if isinstance(exc, kind):
            return reason
    return "exception"


def log_error(code: str, engagement: str | None = None) -> bool:
    """Log an error event with `code` and its failure class from ERROR_CODES, and nothing else of the fault:
    `engagement_held` in `engagement`'s log, or `pump_stopped` in knightd's own with no engagement. False, with
    nothing logged, for a code with no row; it never raises (eventlog.emit)."""
    klass = ERROR_CODES.get(code)
    if klass is None:
        return False
    if engagement is None:
        return eventlog.emit("pump_stopped", reason_code=code, failure_class=klass)
    return eventlog.emit("engagement_held", engagement=engagement, reason_code=code, failure_class=klass)


def _may_pause(result: run.Result | osint.Result) -> bool:
    """Whether `result` is one the dispatcher may pause its run on: a gate refusal or a withheld lookup."""
    return result.status == "refused" and (result.gate_refused or bool(getattr(result, "withheld", False)))
