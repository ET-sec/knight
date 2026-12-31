"""knight reconcile: settle the calls a dead process left open, one call at a time, under each call's lease.

A call's commit (a `call_started` entry, commit.py) is written once its guard is up and before its tool starts, and
its `call` entry closes it. A process that dies between the two leaves the commit open: it holds the call's plan
claim, so planning is refused, and its address slot (commit.holders), and the call's containers may still run.
Before this module only `knight halt` closed such a commit, by stopping the whole engagement.

Leases. run.execute and osint.execute each hold an exclusive flock on $KNIGHT_HOME/leases/<engagement>/<call id> from before the call's
first entry until it returns (`lease`), and the operating system drops the lock when the process dies, however it
dies. The lock is the holder, never the file: a process killed before its call's start and before any container of
the call leaves its lease file with nothing to bring reconcile to it, and the call's next attempt, which knightd runs
under the same call id, takes the file over, while an attempt at a lease whose lock is held raises LeaseHeld (`lease`).
Reconcile acts on a call only when it takes that lock without waiting (`try_lease`), and holds it while it
acts, so a call whose process still runs is never touched. A lease it cannot take at all, since what stands at its
path is no ordinary file or the open fails, leaves that one call or start as it is, reported in `left`, and both
passes go on to the rest. A start with no call id, written before calls had one,
has no lease and no label to find its containers by; reconcile reports it and leaves it to knight halt. A lease is
a file under one $KNIGHT_HOME: a run under another home, on the same daemon and engagement, is not seen as live.

Reconcile reads a chain that verifies, and refuses a torn tail, naming knight audit repair and knight halt. Then:

1. For each open start (audit.open_starts) whose lease is free, it asks the daemon the start recorded who it is
   (Backend.identity) and removes every container labelled with the call, in any state (Backend.kill_call).
   A start with no outcome gets a `call` entry with status `abandoned` and failure class `unknown_outcome`. With
   no `unstopped` when the daemon confirmed none of the call's containers is left, which closes the start, its claim
   and its address slot; the plan rank stays spent, as for any call that reached its commit. With `unstopped: true`
   and the reason when the daemon did not answer, reports another id, or still lists a container: then all three
   stay held. An osint start's outcome is the `osint_query` entries naming it, so reconcile abandons it only when
   none does, with an `osint_query` of status `abandoned` (osint.abandon) in place of the `call` entry; an osint
   call holds no claim and no address slot, and a start an abandoned query names takes no further query. A start whose outcome is `unstopped`, the run's own or an earlier reconcile's, gets a `slot_release`
   with `how: kill_confirmed` once the daemon answers with the recorded id and lists none of the call's
   containers; the release closes the start and its claim. The call's own run asks the same once, under the lease it
   still holds, as soon as its outcome is recorded unstopped (`settle_own`), except a call on
   knight-net's daemon, so reconcile meets such a start only when that check too could not confirm the call's
   containers gone, or when the call ran on knight-net's daemon. After the call's hard deadline plus
   RELEASE_MARGIN_SECONDS a `slot_release` with `how: deadline_passed` would release a slot the daemon cannot
   confirm, on the strength of the guard's drop of all traffic at its deadline (guard.py). It is built and stays
   off (DEADLINE_RELEASE) until the live test of that drop passes on the lab job.
   A start that a halt closed with no outcome (in audit.no_outcome_starts and not in audit.open_starts) gets the
   same `abandoned` outcome once its lease is free, with no removal (`_settle_closed`). When the
   halt's sweep reached the daemon the start recorded, the entry has no `unstopped`, since that halt removed what the
   daemon held. When a `halt_incomplete` reported that daemon replaced, neither the halt nor reconcile could ask it,
   so the entry carries `unstopped` and says nothing confirmed the call's containers stopped; the
   start, its claim and its address stay closed, since the `halt_incomplete` closed them first. Before this pass such
   a call kept no outcome entry for good.
2. Every container of the engagement, on each daemon Knight knows (the lanes daemon, knight-re, and each daemon a
   start recorded), whose knight.call label names a call with no open start and a free lease, is an orphan: what a
   process that died before its commit left, or a container of a call already closed. Reconcile removes them and
   records them in one `orphan_killed` entry. Containers with no call label are left to knight halt.

Neither `abandoned` nor `slot_release` is a refusal: no run credential counts either (failure.counted), and the
injection pause does not (dispatch.py). Reconcile is unsigned: it only removes containers and records, and never
starts work. Run again once all is settled, it changes nothing. A container that a dead process's docker command
creates a moment after reconcile listed the daemon is missed; run reconcile again. It reports each action, and
what it left open or could not confirm (`left`), which the command's exit code follows.
"""

from __future__ import annotations

import contextlib
import fcntl
import os
import stat
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from knight import audit, commit, container, daemons, failure, paths, records

# The release of a slot after its call's hard deadline plus RELEASE_MARGIN_SECONDS, when its daemon cannot confirm
# the kill. Off until the live test of the guard's drop at its deadline passes on the lab job (tests/test_guard.py);
# the owner turns it on.
DEADLINE_RELEASE = False
RELEASE_MARGIN_SECONDS = 300
ABANDONED = "abandoned"
# osint.LANE and osint.QUERY, named here since osint imports this module for its lease.
OSINT_LANE, OSINT_QUERY = "osint", "osint_query"
KILL_CONFIRMED, DEADLINE_PASSED = "kill_confirmed", "deadline_passed"
# How long the run's own settle (settle_own) may list and remove the call's containers before it leaves the start held:
# it runs while the call still holds its lease, the install hold and its worker.
SETTLE_SECONDS = 30
# How many times an attempt at a lease opens its file again when the file it locked is no longer the one at the path
# (`_take`). Each such miss means a holder returned in that instant, so a few cover any real run of them.
LEASE_TRIES = 4


class ReconcileError(Exception):
    """Reconcile acted on nothing: the engagement cannot name a folder, or its audit chain does not verify. From `lease` and `try_lease` it is a lease that was not taken: one that is held (LeaseHeld), or one whose file is not an ordinary file."""


class LeaseHeld(ReconcileError):
    """A call's lease was asked for while its lock was held, or could not be taken in LEASE_TRIES opens (`lease`, `_take`): nothing was taken and nothing was removed."""


@dataclass
class Report:
    """What one reconcile did (`done`), what it left open or could not confirm (`left`), and the entries it wrote.

    `unreached` holds the entry number of each open start the pass could not look at, since its lease could not be
    taken at all or the chain could not be read again (`_settle`), and of each whose outcome or release a full disk or a
    held lock kept out of the chain (`_append`), so it is open still: each is in `left` too. knightd's restart reads it
    to keep its engagement paused as a failed reconcile (knightd.py `recover_engagement`). A start whose call is live is
    in `left` alone, and so is one a halt had closed whose `abandoned` entry the chain did not take: the next pass writes it.

    `unswept` names each call and each daemon the orphan pass could not sweep: a call whose lease could not be taken
    at all or whose containers the daemon did not confirm removed, and a daemon that did not answer its listing or
    listed past the cap. Each is in `left` too. A lanes daemon that could not be named is in `left` alone: a call
    names its daemon the same way (container.backend), so a knightd that cannot name it could not have started a call's
    container there either. knightd's restart reads it as it reads
    `unreached`: a call it requeued runs under the same call id, attempt and run id, so its next attempt
    would meet the containers its last one left, by name.
    """

    engagement: str
    done: list[str] = field(default_factory=list)
    left: list[str] = field(default_factory=list)
    entries: list[int] = field(default_factory=list)
    unreached: list[int] = field(default_factory=list)
    unswept: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {"engagement": self.engagement, "done": self.done, "left": self.left, "entries": self.entries, "unreached": self.unreached, "unswept": self.unswept}


def lease_path(engagement: str, call_id: str) -> Path:
    """The lease file of one call: $KNIGHT_HOME/leases/<engagement>/<call id>."""
    if not paths.safe_id(engagement):
        raise ReconcileError(f"engagement {engagement!r} must be letters, digits, dot, dash or underscore")
    if not daemons.CALL_ID.fullmatch(call_id):
        raise ReconcileError(f"call id {call_id!r} is not one run.execute mints")
    return records.home() / "leases" / engagement / call_id


@contextlib.contextmanager
def lease(engagement: str, call_id: str) -> Iterator[None]:
    """Hold the lease of a call this process runs, from before its first entry until it returns.

    The lock is taken at once, without waiting, and the operating system drops it when the process dies. A lease file
    that is there already is taken over when its lock is free: a process killed after it took the lease, before its
    call's start and before any container of the call, leaves the file with no start and no container, so no pass of
    reconcile visits it, and knightd hands the call's next attempt the same call id. When the lock is held, by the
    process that runs the call or, at that moment, by a reconcile, a close, a halt's stopped step (audit.py
    `_stopped`) or a knight-net call's check of an unanswered start (run.py `_lease_held`), this raises LeaseHeld and touches nothing. On return the file is removed, then the lock dropped, so a reconcile that opened it meanwhile
    finds it held and one that comes later finds no file and the call's outcome in the chain.
    """
    path = lease_path(engagement, call_id)
    paths.private_dir(path.parent)
    fd = _take(path)
    if fd is None:
        raise LeaseHeld(f"the lease of call {call_id} of engagement {engagement} is held, by the process that runs the call or, at this moment, by a reconcile, a close, a halt's stopped step or a knight-net check of an unanswered start; a call has one holder")
    try:
        yield
    finally:
        _drop(path, fd)


@contextlib.contextmanager
def try_lease(engagement: str, call_id: str) -> Iterator[bool]:
    """Take a call's lease without waiting: True while this process holds it, False when a live process does."""
    path = lease_path(engagement, call_id)
    paths.private_dir(path.parent)
    fd = _take(path)
    if fd is None:
        yield False
        return
    try:
        yield True
    finally:
        _drop(path, fd)


def _take(path: Path) -> int | None:
    """Open and lock the lease file at `path` without waiting: its descriptor, or None when its lock is held.

    The lock says whether a holder lives, never the file: one a dead process left is locked like a new one. The open
    follows no link, waits on nothing and takes no terminal, and what it opened must be an ordinary file: a named pipe
    or a device at the path raises ReconcileError, neither locked nor removed, and a folder or a socket fails the open
    itself. A holder that returns removes its file and then drops its lock (`_drop`), so a file opened a
    moment before can be locked once no path names it, and that lock would keep no later attempt out. So the locked
    file must still be the one at the path, else it is closed and the open is made again, LEASE_TRIES times at most;
    past that the lease reads as held, the answer that touches nothing. Only a holder that passed this check removes
    the file, so two processes never hold one call.
    """
    for _ in range(LEASE_TRIES):
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY, 0o600)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ReconcileError(f"the lease of call {path.name} of engagement {path.parent.name} is not an ordinary file, so it is neither locked nor removed")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if _at(path, fd):
                return fd
        except BlockingIOError:
            os.close(fd)
            return None
        except BaseException:
            os.close(fd)
            raise
        os.close(fd)
    return None


def _at(path: Path, fd: int) -> bool:
    """Whether the open file `fd` is the one `path` names now, following no link."""
    try:
        return os.path.samestat(os.fstat(fd), os.lstat(path))
    except FileNotFoundError:
        return False


def _not_taken(exc: Exception, engagement: str, call_id: str) -> str:
    """Why taking one call's lease raised, and the step that clears it: the words a pass that leaves that call and goes on reports.

    The step never says to remove an ordinary file: the error may be one of the open alone (its owner, its mode, no
    descriptor left), with a live call's lease at the path, and a lease removed under its holder reads as free.
    """
    return (f"{type(exc).__name__}: {exc}; see what stands at leases/{engagement}/{call_id} under the Knight home and remove it only if it is "
            f"not an ordinary file, since an ordinary file there may be the lease of a call that still runs, then run knight reconcile {engagement} again")


def _drop(path: Path, fd: int) -> None:
    try:
        path.unlink(missing_ok=True)
    finally:
        os.close(fd)


def reconcile(engagement: str, clock: Callable[[], datetime] | None = None) -> dict[str, Any]:
    """Settle the engagement's open calls, the starts a halt closed with no outcome, and orphans (module docstring);
    returns the Report as a dict.

    Raises ReconcileError, having acted on nothing, when the engagement cannot name a folder or its chain does not verify.
    Once it has begun, a chain that cannot be read again or that takes no entry leaves that one start open, named in
    `left`, and the pass goes on: what the other calls left running is removed all the same.
    """
    if not isinstance(engagement, str) or not paths.safe_id(engagement):
        raise ReconcileError(f"engagement {engagement!r} must be letters, digits, dot, dash or underscore")
    now = (clock or _now)()
    report = Report(engagement)
    entries = _chain(engagement)
    starts = audit.open_starts(entries)
    for start in starts:
        _settle(engagement, start, now, report)
    opened = {w["seq"] for w in starts}
    # A closed engagement's chain takes no outcome, so its starts with none are left as the close found them.
    for start in audit.no_outcome_starts(entries) if audit.closed_entry(entries) is None else []:
        if start["seq"] not in opened:
            _settle_closed(engagement, start, report)
    _orphans(engagement, report)
    return report.as_dict()


def _now() -> datetime:
    return datetime.now(UTC)


def _chain(engagement: str) -> list[dict[str, Any]]:
    try:
        return audit.entries(engagement)
    except (audit.AuditError, UnicodeDecodeError, ValueError) as exc:
        raise ReconcileError(
            f"the audit chain of {engagement} does not verify, so reconcile cannot tell which calls are open and acts on none: {exc}. "
            f"When its last line is a write that never finished, knight audit repair {engagement} cuts it under a signed statement; "
            f"knight halt {engagement} stops every container of the engagement whatever the chain holds"
        ) from exc


def _again(engagement: str, what: str, report: Report) -> list[dict[str, Any]] | None:
    """The chain read again while the pass is under way; None, said in `left`, when it cannot be: its lock is held, or it
    no longer verifies."""
    try:
        return _chain(engagement)
    except (ReconcileError, OSError) as exc:
        report.left.append(f"{what}: left as it is: {exc}")
        return None


def _settle(engagement: str, start: dict[str, Any], now: datetime, report: Report) -> None:
    """Close one open start whose lease is free: `abandoned` when it has no outcome, a `slot_release` once its kill is confirmed."""
    seq = start["seq"]
    data = start["data"] if isinstance(start.get("data"), dict) else {}
    what = f"entry {seq} ({data.get('lane')}/{data.get('tool')} run {data.get('run_id')})"
    call_id = data.get("call_id")
    if not isinstance(call_id, str) or not daemons.CALL_ID.fullmatch(call_id):
        report.left.append(f"{what}: a start with no call id, so no lease or label ties a container to it; knight halt {engagement} reaches it")
        return
    with contextlib.ExitStack() as held:
        try:
            free = held.enter_context(try_lease(engagement, call_id))
        except (ReconcileError, OSError) as exc:
            # One lease that cannot be taken leaves its own start open and stops no other.
            report.left.append(f"{what}: its lease could not be taken, so the start is left as it is: {_not_taken(exc, engagement, call_id)}")
            report.unreached.append(seq)
            return
        if not free:
            report.left.append(f"{what}: call {call_id} is live, its process holds its lease; left alone")
            return
        entries = _again(engagement, what, report)
        if entries is None:
            report.unreached.append(seq)
            return
        if seq not in {w.get("seq") for w in audit.open_starts(entries)}:
            return
        recorded = data.get("daemon")
        why, removed = _remove(recorded, call_id)
        gone = f"removed {len(removed)} of its containers and " if removed else ""
        if _outcome(entries, seq) is None:
            said = f"its daemon {gone}lists none of them" if why is None else f"Knight could not confirm its containers are gone: {why}"
            # Only an abandoned call whose kill was not confirmed is unstopped: its start, claim and address stay held.
            abandoned = _abandoned(start, call_id, said, removed, unstopped=why is not None)
            if data.get("lane") == OSINT_LANE:
                if _abandon_osint(engagement, start, abandoned, what, report) is None:
                    return
            elif _append(engagement, "call", abandoned, _no_outcome(seq), what, report, seq) is None:
                return
            report.done.append(f"{what}: call {call_id} abandoned" + ("; its claim and its address are free" if why is None else f", unstopped: {why}"))
            if why is None:
                return
        if why is None:
            _release(engagement, seq, call_id, recorded, KILL_CONFIRMED, f"its daemon {gone}lists none of its containers", what, report)
        elif DEADLINE_RELEASE and _passed(data, now):
            _release(engagement, seq, call_id, recorded, DEADLINE_PASSED, f"its hard deadline {data.get('deadline')} passed more than {RELEASE_MARGIN_SECONDS} seconds ago; {why}", what, report)
        else:
            report.left.append(f"{what}: call {call_id} still holds its claim and its address: {why}")


def _abandoned(start: dict[str, Any], call_id: str, said: str, removed: list[str], *, unstopped: bool) -> dict[str, Any]:
    """The data of the `abandoned` outcome of a start no outcome names; `said` ends its reason. It names what the start names
    (commit.subject): a target, or the artifact of a call on a binary, and a null target where the start holds neither."""
    data = start["data"] if isinstance(start.get("data"), dict) else {}
    return {
        "call_id": call_id,
        "status": ABANDONED,
        "run_id": data.get("run_id"),
        "lane": data.get("lane"),
        "tool": data.get("tool"),
        **(commit.subject(data) if "target" in data or "artifact" in data else {"target": None}),
        "plan": data.get("plan"),
        "daemon": data.get("daemon"),
        "start_entry": start["seq"],
        "reasons": [f"the process that ran this call ended after its commit and before its outcome; {said}"],
        "containers_removed": removed,
        "failure_class": failure.UNKNOWN_OUTCOME,
        **({"unstopped": True} if unstopped else {}),
    }


def _settle_closed(engagement: str, start: dict[str, Any], report: Report) -> None:
    """Abandon one start that a halt closed with no outcome, once its lease is free.

    Such a start is in audit.no_outcome_starts and not in audit.open_starts: a halt whose sweep reached the daemon it
    recorded, or a `halt_incomplete` that reported that daemon replaced, closed it, and no `call` or `osint_query`
    entry names it. It gets the `abandoned` outcome `_settle` writes, with no removal. When a halt reached the call's
    daemon, the entry has no `unstopped`: that halt removed what the daemon held, so reconcile does not ask that daemon
    again, and the orphan pass sweeps any container still labelled with the call. When the `halt_incomplete` reported
    the daemon replaced, the halt could not reach it and reconcile cannot ask it, so nothing confirmed the call's
    containers stopped: the entry carries `unstopped`, as `_settle`'s does for a kill its daemon did not confirm, and
    its reason says so. It holds nothing open again, since the `halt_incomplete` before it already
    closed the start, its claim and its address. A call whose process still holds its lease may yet write its own outcome
    and is left alone, as an open start is. A start with no call id has no lease to say its process has ended; the
    halt closed it, so it is left as it is and not reported, as before this pass.
    """
    seq = start["seq"]
    data = start["data"] if isinstance(start.get("data"), dict) else {}
    what = f"entry {seq} ({data.get('lane')}/{data.get('tool')} run {data.get('run_id')})"
    call_id = data.get("call_id")
    if not isinstance(call_id, str) or not daemons.CALL_ID.fullmatch(call_id):
        return
    with contextlib.ExitStack() as held:
        try:
            free = held.enter_context(try_lease(engagement, call_id))
        except (ReconcileError, OSError) as exc:
            # A halt closed this start, so it is in `left` alone and never in `unreached`, which holds open starts.
            report.left.append(f"{what}: its lease could not be taken, so the start a halt closed is left with no outcome: {_not_taken(exc, engagement, call_id)}")
            return
        if not free:
            report.left.append(f"{what}: call {call_id} is live, its process holds its lease; left alone")
            return
        entries = _again(engagement, what, report)
        if entries is None or seq not in {w["seq"] for w in audit.no_outcome_starts(entries)} or _open(entries, seq):
            return
        said, reached = _closed_by(entries, start)
        # Only a halt that reached the call's daemon confirmed its containers stopped; any other closing leaves it unstopped.
        abandoned = _abandoned(start, call_id, said, [], unstopped=not reached)
        if data.get("lane") == OSINT_LANE:
            if _abandon_osint(engagement, start, abandoned, what, report, check=_closed_no_outcome(seq)) is None:
                return
        elif _append(engagement, "call", abandoned, _closed_no_outcome(seq), what, report) is None:
            return
        report.done.append(f"{what}: call {call_id} abandoned; a halt had closed its start with no outcome"
                           + ("" if reached else f", unstopped: {UNCONFIRMED}"))


# Why an abandoned call whose start no reached halt closed is `unstopped`: no daemon said its containers are gone.
UNCONFIRMED = "nothing confirmed its containers stopped"


def _closed_by(entries: list[dict[str, Any]], start: dict[str, Any]) -> tuple[str, bool]:
    """The words naming the entry after `start` that closed it in audit.open_starts with no outcome, and whether that
    entry confirmed the call's containers stopped: only a halt whose sweep reached the daemon the start recorded did.
    A `halt_incomplete` that reported that daemon replaced closed the start because no one can reach that daemon, so
    neither the halt nor reconcile asked it."""
    recorded = start["data"].get("daemon") if isinstance(start.get("data"), dict) else None
    for e in entries:
        if type(e.get("seq")) is not int or e["seq"] <= start["seq"] or not isinstance(e.get("data"), dict):
            continue
        if e.get("kind") == "halt" and audit.reached_by(e["data"], recorded):
            return f"the halt at entry {e['seq']} reached its daemon and closed its start, so reconcile did not ask that daemon again", True
        if e.get("kind") == audit.HALT_INCOMPLETE and start["seq"] in audit.replaced(e["data"]):
            return f"the halt_incomplete at entry {e['seq']} closed its start: its daemon was replaced and could not be asked, so {UNCONFIRMED}", False
    return f"its start was closed with no outcome, and {UNCONFIRMED}", False


def settle_own(engagement: str, call_id: str, start_entry: int | None) -> tuple[int | None, str | None]:
    """The run's own settle of its call's start once its outcome was recorded `unstopped`.

    run.execute asks this while it still holds the call's lease, after the call's outcome is in the chain and every
    docker command of the call has returned, so no other process acts on the call and none of its own is still making a
    container. `start_entry` is that run's own commit: only the open start at that entry naming `call_id` is settled,
    never an earlier attempt under the same id. The proof is reconcile's own (`_remove`,
    `_release`), narrowed to the engagement and bounded by SETTLE_SECONDS: the daemon the start recorded answers with
    that id, removes every container of the engagement labelled with the call, lists none of them and still answers
    with that id, and only then is a `slot_release` with `how: kill_confirmed` written, under the same check. A start on
    knight-net's daemon is left to knight reconcile, since that daemon is spent whatever a release says
    (run.net_chain_refusal). Returns (the release's entry, None), or (None, why the start stays held). It never raises:
    anything that goes wrong leaves the start held, as it was before this was asked, so a halt or knight reconcile
    settles it."""
    try:
        if type(start_entry) is not int:
            return None, f"call {call_id} has no start entry to settle"
        entries = _chain(engagement)
        start = next((w for w in audit.open_starts(entries) if w.get("seq") == start_entry and isinstance(w.get("data"), dict)
                      and w["data"].get("call_id") == call_id), None)
        if start is None:
            return None, f"the start at entry {start_entry} of call {call_id} is not open"
        seq, data = start["seq"], start["data"]
        done = _outcome(entries, seq)
        if done is None or done["data"].get("unstopped") is not True:
            return None, f"the call started at entry {seq} has no outcome that keeps it open"
        recorded = data.get("daemon")
        if _on_knight_net(recorded):
            return None, f"the call started at entry {seq} ran on knight-net's daemon, which is spent whatever a release says; knight reconcile settles it"
        why, removed = _remove(recorded, call_id, engagement=engagement, deadline=time.monotonic() + SETTLE_SECONDS)
        if why is not None:
            return None, why
        report = Report(engagement)
        gone = f"removed {len(removed)} of its containers and " if removed else ""
        what = f"entry {seq} ({data.get('lane')}/{data.get('tool')} run {data.get('run_id')})"
        _release(engagement, seq, call_id, recorded, KILL_CONFIRMED, f"the call's own run checked again: its daemon {gone}lists none of its containers", what, report)
    except Exception as exc:  # noqa: BLE001 - the outcome is recorded; any failure here leaves the start held, as before
        return None, str(exc)
    return (report.entries[0], None) if report.entries else (None, report.left[0] if report.left else "no release was written")


def _on_knight_net(recorded: Any) -> bool:
    """Whether a start's recorded daemon is knight-net's, by its name or its socket, as run._ran_on_knight_net reads a
    call entry's; a field that names no daemon is not."""
    if not (isinstance(recorded, dict) and isinstance(recorded.get("name"), str) and isinstance(recorded.get("host"), str)):
        return False
    try:
        return daemons.Daemon(recorded["name"], recorded["host"]).on_knight_net
    except (daemons.DaemonError, ValueError):
        return bool(recorded["name"] == daemons.KNIGHT_NET)


def _remove(recorded: Any, call_id: str, engagement: str | None = None, deadline: float | None = None) -> tuple[str | None, list[str]]:
    """Remove a call's containers on the daemon its start recorded: (None, ids) once confirmed, else (why not, ids removed).

    `engagement` narrows the removal to that engagement's containers as well as the call's (the run's own settle),
    and `deadline` (a time.monotonic) bounds its listings; reconcile's own pass gives neither, as before. The daemon is
    asked its id again once the removal is confirmed, so a daemon replaced behind the socket while it listed never
    confirms anything."""
    if not isinstance(recorded, dict) or not all(isinstance(recorded.get(k), str) for k in ("name", "host", "id")):
        return "its start records no daemon Knight can ask", []
    name, host = recorded["name"], recorded["host"]
    if not host.startswith("unix:///"):
        # As a halt's sweep: a recorded socket that is not an absolute unix:// path is never dialled.
        return f"its start records the daemon {name} at {host}, which is not a local socket Knight dials", []
    try:
        box = container.backend(daemons.Daemon(name, host))
        found = box.identity()
    except daemons.DaemonError as exc:
        return str(exc), []
    if found.get("id") != recorded["id"]:
        return f"the Docker daemon {name} at {host} now reports id {found.get('id')}, not {recorded['id']} as the start recorded, so the daemon the call ran on is not the one answering", []
    try:
        removed = box.kill_call(call_id, engagement=engagement, deadline=deadline)
    except daemons.UnconfirmedError as exc:
        return str(exc), list(exc.done)
    except daemons.DaemonError as exc:
        return str(exc), []
    try:
        again = box.identity()
    except daemons.DaemonError as exc:
        return f"the Docker daemon {name} at {host} did not answer once its listing showed none of the call's containers: {exc}", removed
    if again.get("id") != recorded["id"]:
        return (f"the Docker daemon {name} at {host} reports id {again.get('id')} once its listing showed none of the call's containers, not "
                f"{recorded['id']} as the start recorded, so that listing may not be the daemon the call ran on"), removed
    return None, removed


def _abandon_osint(engagement: str, start: dict[str, Any], abandoned: dict[str, Any], what: str, report: Report,
                   check: Callable[[list[dict[str, Any]]], str | None] | None = None) -> dict[str, Any] | None:
    """Abandon an osint start no query names: an `osint_query` (osint.abandon) carrying the same reasons and kill.
    `check` runs under the chain's lock; an open start's (`_no_outcome`) when none is given."""
    # osint imports this module for its lease, so the lane is imported here, when reconcile first meets one of its starts.
    from knight import osint

    try:
        entry = osint.abandon(
            engagement, start, reasons=abandoned["reasons"], removed=abandoned["containers_removed"], unstopped=abandoned.get("unstopped") is True,
            check=check or _no_outcome(start["seq"]),
        )
    except (audit.AuditError, OSError) as exc:
        _untaken(OSINT_QUERY, exc, what, report, start["seq"] if check is None else None)
        return None
    report.entries.append(entry["seq"])
    return entry


def _release(engagement: str, seq: int, call_id: str, recorded: Any, how: str, why: str, what: str, report: Report) -> None:
    data = {"start_entry": seq, "call_id": call_id, "daemon": recorded, "how": how, "reason": why}
    if _append(engagement, audit.SLOT_RELEASE, data, _unstopped_outcome(seq), what, report, seq) is not None:
        report.done.append(f"{what}: call {call_id} released its claim and its address ({how})")


def _untaken(kind: str, exc: Exception, what: str, report: Report, seq: int | None) -> None:
    """Say that the chain took no `kind` entry. `seq` is the open start it would have settled: one a full disk or a held
    lock left open is `unreached` too, while one the entry's own check refused has been settled by another."""
    report.left.append(f"{what}: the audit chain took no {kind} entry: {exc}")
    if seq is not None and isinstance(exc, (OSError, audit.LockTimeout)):
        report.unreached.append(seq)


def _append(engagement: str, kind: str, data: dict[str, Any], check: Callable[[list[dict[str, Any]]], str | None] | None, what: str, report: Report,
            seq: int | None = None) -> dict[str, Any] | None:
    try:
        entry = audit.append(engagement, kind, data, check=check)
    except (audit.AuditError, OSError) as exc:
        _untaken(kind, exc, what, report, seq)
        return None
    report.entries.append(entry["seq"])
    return entry


def _outcome(entries: list[dict[str, Any]], seq: int) -> dict[str, Any] | None:
    """The last `call` or `osint_query` entry naming the start at entry `seq`, or None.

    An osint call may write several queries naming its start; the start stays open only while every one of them is
    `unstopped` (audit.open_starts), so the last speaks for them all.
    """
    found = None
    for e in entries:
        data = e.get("data")
        if e.get("kind") in ("call", OSINT_QUERY) and isinstance(data, dict) and type(data.get("start_entry")) is int and data["start_entry"] == seq:
            found = e
    return found


def _open(entries: list[dict[str, Any]], seq: int) -> bool:
    return seq in {w.get("seq") for w in audit.open_starts(entries)}


def _no_outcome(seq: int) -> Callable[[list[dict[str, Any]]], str | None]:
    """The check for an `abandoned` entry: the start is still open and nothing has recorded its outcome."""

    def check(entries: list[dict[str, Any]]) -> str | None:
        if not _open(entries, seq):
            return f"the call started at entry {seq} is no longer open"
        done = _outcome(entries, seq)
        return f"the call started at entry {seq} already has its outcome at entry {done['seq']}" if done is not None else None

    return check


def _closed_no_outcome(seq: int) -> Callable[[list[dict[str, Any]]], str | None]:
    """The check for the `abandoned` entry of a start a halt closed: still no `call` or `osint_query` entry names it."""

    def check(entries: list[dict[str, Any]]) -> str | None:
        if seq in {w["seq"] for w in audit.no_outcome_starts(entries)}:
            return None
        done = _outcome(entries, seq)
        return f"the call started at entry {seq} already has its outcome at entry {done['seq']}" if done is not None else f"entry {seq} is no call start"

    return check


def _unstopped_outcome(seq: int) -> Callable[[list[dict[str, Any]]], str | None]:
    """The check for a `slot_release`: the start is still open and its outcome says a container may still run."""

    def check(entries: list[dict[str, Any]]) -> str | None:
        if not _open(entries, seq):
            return f"the call started at entry {seq} is no longer open"
        done = _outcome(entries, seq)
        return None if done is not None and done["data"].get("unstopped") is True else f"the call started at entry {seq} has no outcome that keeps it open"

    return check


def _passed(data: dict[str, Any], now: datetime) -> bool:
    """True when the start's hard deadline is more than RELEASE_MARGIN_SECONDS behind `now`; False without one."""
    deadline = data.get("deadline")
    if not isinstance(deadline, str):
        return False
    try:
        at = datetime.strptime(deadline, commit.DEADLINE_FORMAT).replace(tzinfo=UTC)
    except ValueError:
        return False
    return now >= at + timedelta(seconds=RELEASE_MARGIN_SECONDS)


def _orphans(engagement: str, report: Report) -> None:
    """Remove the containers of calls with no open start and a free lease, on every daemon Knight knows; one entry for all."""
    entries = _again(engagement, "the orphans", report)
    if entries is None:
        report.unswept.append("any daemon")
        return
    open_calls = {w["data"].get("call_id") for w in audit.open_starts(entries) if isinstance(w.get("data"), dict)}
    killed: list[dict[str, Any]] = []
    unconfirmed: list[dict[str, Any]] = []
    for daemon in _daemons(entries, report):
        where = f"the Docker daemon {daemon.name} at {daemon.host}"
        try:
            box = container.backend(daemon)
            listing = box.labelled(engagement)
        except daemons.DaemonError as exc:
            report.left.append(f"{where} was not swept for orphans: {exc}")
            report.unswept.append(where)
            continue
        if listing.more:
            report.left.append(f"{where} {daemons.cut(listing, 'containers')}; run knight reconcile {engagement} again")
            report.unswept.append(where)
        for call_id in sorted({c for c in listing.calls.values() if c} - open_calls):
            with contextlib.ExitStack() as held:
                try:
                    free = held.enter_context(try_lease(engagement, call_id))
                except (ReconcileError, OSError) as exc:
                    # The call is left and the pass goes on, so the entry for what it already removed is always written.
                    report.left.append(f"call {call_id} on {where}: its lease could not be taken, so the call is left as it is: {_not_taken(exc, engagement, call_id)}")
                    report.unswept.append(f"call {call_id} on {where}")
                    continue
                if not free:
                    report.left.append(f"call {call_id} on {where} is live, its process holds its lease; left alone")
                    continue
                try:
                    ids = box.kill_call(call_id)
                except daemons.UnconfirmedError as exc:
                    ids = list(exc.done)
                    unconfirmed.append({"daemon": {"name": daemon.name, "host": daemon.host}, "call_id": call_id, "containers": list(exc.left), "reason": str(exc)})
                    report.left.append(f"call {call_id} on {where}: {exc}")
                    report.unswept.append(f"call {call_id} on {where}")
                except daemons.DaemonError as exc:
                    report.left.append(f"call {call_id} on {where}: {exc}")
                    report.unswept.append(f"call {call_id} on {where}")
                    continue
            if ids:
                killed.append({"daemon": {"name": daemon.name, "host": daemon.host}, "call_id": call_id, "containers": ids})
                report.done.append(f"call {call_id} on {where}: removed {len(ids)} orphaned containers ({', '.join(ids)})")
    if killed:
        _append(engagement, audit.ORPHAN_KILLED, {"calls": killed, "unconfirmed": unconfirmed}, None, "the orphans", report)


def _daemons(entries: list[dict[str, Any]], report: Report) -> list[daemons.Daemon]:
    """The lanes daemon, knight-re and knight-net each when its socket is there, and every daemon a start recorded, by socket."""
    found: dict[str, daemons.Daemon] = {}
    try:
        lanes = daemons.lanes()
        found[lanes.host] = lanes
    except (daemons.DaemonError, OSError) as exc:
        report.left.append(f"the lanes daemon could not be named, so it was not swept for orphans: {exc}")
    try:
        knight_re = daemons.knight_re()
    except OSError:
        knight_re = None
    if knight_re is not None:
        found[knight_re.host] = knight_re
    try:
        knight_net = daemons.knight_net()
    except OSError:
        knight_net = None
    if knight_net is not None:
        found[knight_net.host] = knight_net
    for e in entries:
        recorded = e["data"].get("daemon") if e.get("kind") == audit.CALL_STARTED and isinstance(e.get("data"), dict) else None
        if isinstance(recorded, dict) and isinstance(recorded.get("name"), str) and isinstance(recorded.get("host"), str):
            # As a halt's sweep: only an absolute unix:// socket is dialled.
            if recorded["host"].startswith("unix:///") and recorded["name"] and recorded["host"] not in found:
                found[recorded["host"]] = daemons.Daemon(recorded["name"], recorded["host"])
    return list(found.values())
