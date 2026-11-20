"""knight reconcile: settle the calls a dead process left open, one call at a time, under each call's lease.

A call's commit (a `call_started` entry, commit.py) is written once its guard is up and before its tool starts, and
its `call` entry closes it. A process that dies between the two leaves the commit open: it holds the call's plan
claim, so planning is refused, and its address slot (commit.holders), and the call's containers may still run.
Before this module only `knight halt` closed such a commit, by stopping the whole engagement.

Leases. run.execute and osint.execute each hold an exclusive flock on $KNIGHT_HOME/leases/<engagement>/<call id> from before the call's
first entry until it returns (`lease`), and the operating system drops the lock when the process dies, however it
dies. Reconcile acts on a call only when it takes that lock without waiting (`try_lease`), and holds it while it
acts, so a call whose process still runs is never touched. A start with no call id, written before calls had one,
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
   containers; the release closes the start and its claim. After the call's hard deadline plus
   RELEASE_MARGIN_SECONDS a `slot_release` with `how: deadline_passed` would release a slot the daemon cannot
   confirm, on the strength of the guard's drop of all traffic at its deadline (guard.py). It is built and stays
   off (DEADLINE_RELEASE) until the live test of that drop passes on the lab job.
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


class ReconcileError(Exception):
    """Reconcile acted on nothing: the engagement cannot name a folder, or its audit chain does not verify."""


@dataclass
class Report:
    """What one reconcile did (`done`), what it left open or could not confirm (`left`), and the entries it wrote."""

    engagement: str
    done: list[str] = field(default_factory=list)
    left: list[str] = field(default_factory=list)
    entries: list[int] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {"engagement": self.engagement, "done": self.done, "left": self.left, "entries": self.entries}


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

    The file is new, since the call id is, and the lock is taken at once; the operating system drops it when the
    process dies. On return the file is removed, then the lock dropped, so a reconcile that opened it meanwhile
    finds it held and one that comes later finds no file and the call's outcome in the chain.
    """
    path = lease_path(engagement, call_id)
    paths.private_dir(path.parent)
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        _drop(path, fd)


@contextlib.contextmanager
def try_lease(engagement: str, call_id: str) -> Iterator[bool]:
    """Take a call's lease without waiting: True while this process holds it, False when a live process does."""
    path = lease_path(engagement, call_id)
    paths.private_dir(path.parent)
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        yield False
        return
    try:
        yield True
    finally:
        _drop(path, fd)


def _drop(path: Path, fd: int) -> None:
    try:
        path.unlink(missing_ok=True)
    finally:
        os.close(fd)


def reconcile(engagement: str, clock: Callable[[], datetime] | None = None) -> dict[str, Any]:
    """Settle the engagement's open calls and orphans (module docstring); returns the Report as a dict.

    Raises ReconcileError, having acted on nothing, when the engagement cannot name a folder or its chain does not verify.
    """
    if not isinstance(engagement, str) or not paths.safe_id(engagement):
        raise ReconcileError(f"engagement {engagement!r} must be letters, digits, dot, dash or underscore")
    now = (clock or _now)()
    report = Report(engagement)
    for start in audit.open_starts(_chain(engagement)):
        _settle(engagement, start, now, report)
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


def _settle(engagement: str, start: dict[str, Any], now: datetime, report: Report) -> None:
    """Close one open start whose lease is free: `abandoned` when it has no outcome, a `slot_release` once its kill is confirmed."""
    seq = start["seq"]
    data = start["data"] if isinstance(start.get("data"), dict) else {}
    what = f"entry {seq} ({data.get('lane')}/{data.get('tool')} run {data.get('run_id')})"
    call_id = data.get("call_id")
    if not isinstance(call_id, str) or not daemons.CALL_ID.fullmatch(call_id):
        report.left.append(f"{what}: a start with no call id, so no lease or label ties a container to it; knight halt {engagement} reaches it")
        return
    with try_lease(engagement, call_id) as free:
        if not free:
            report.left.append(f"{what}: call {call_id} is live, its process holds its lease; left alone")
            return
        entries = _chain(engagement)
        if seq not in {w.get("seq") for w in audit.open_starts(entries)}:
            return
        recorded = data.get("daemon")
        why, removed = _remove(recorded, call_id)
        gone = f"removed {len(removed)} of its containers and " if removed else ""
        if _outcome(entries, seq) is None:
            said = f"its daemon {gone}lists none of them" if why is None else f"Knight could not confirm its containers are gone: {why}"
            abandoned = {
                "call_id": call_id,
                "status": ABANDONED,
                "run_id": data.get("run_id"),
                "lane": data.get("lane"),
                "tool": data.get("tool"),
                "target": data.get("target"),
                "plan": data.get("plan"),
                "daemon": recorded,
                "start_entry": seq,
                "reasons": [f"the process that ran this call ended after its commit and before its outcome; {said}"],
                "containers_removed": removed,
                "failure_class": failure.UNKNOWN_OUTCOME,
                # Only an abandoned call whose kill was not confirmed: its start, claim and address stay held.
                **({"unstopped": True} if why is not None else {}),
            }
            if data.get("lane") == OSINT_LANE:
                if _abandon_osint(engagement, start, abandoned, what, report) is None:
                    return
            elif _append(engagement, "call", abandoned, _no_outcome(seq), what, report) is None:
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


def _remove(recorded: Any, call_id: str) -> tuple[str | None, list[str]]:
    """Remove a call's containers on the daemon its start recorded: (None, ids) once confirmed, else (why not, ids removed)."""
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
        return None, box.kill_call(call_id)
    except daemons.UnconfirmedError as exc:
        return str(exc), list(exc.done)
    except daemons.DaemonError as exc:
        return str(exc), []


def _abandon_osint(engagement: str, start: dict[str, Any], abandoned: dict[str, Any], what: str, report: Report) -> dict[str, Any] | None:
    """Abandon an osint start no query names: an `osint_query` (osint.abandon) carrying the same reasons and kill."""
    # osint imports this module for its lease, so the lane is imported here, when reconcile first meets one of its starts.
    from knight import osint

    try:
        entry = osint.abandon(
            engagement, start, reasons=abandoned["reasons"], removed=abandoned["containers_removed"], unstopped=abandoned.get("unstopped") is True,
            check=_no_outcome(start["seq"]),
        )
    except audit.AuditError as exc:
        report.left.append(f"{what}: the audit chain took no {OSINT_QUERY} entry: {exc}")
        return None
    report.entries.append(entry["seq"])
    return entry


def _release(engagement: str, seq: int, call_id: str, recorded: Any, how: str, why: str, what: str, report: Report) -> None:
    data = {"start_entry": seq, "call_id": call_id, "daemon": recorded, "how": how, "reason": why}
    if _append(engagement, audit.SLOT_RELEASE, data, _unstopped_outcome(seq), what, report) is not None:
        report.done.append(f"{what}: call {call_id} released its claim and its address ({how})")


def _append(engagement: str, kind: str, data: dict[str, Any], check: Callable[[list[dict[str, Any]]], str | None] | None, what: str, report: Report) -> dict[str, Any] | None:
    try:
        entry = audit.append(engagement, kind, data, check=check)
    except audit.AuditError as exc:
        report.left.append(f"{what}: the audit chain took no {kind} entry: {exc}")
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
    entries = _chain(engagement)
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
            continue
        if listing.more:
            report.left.append(f"{where} listed more containers than the {daemons.MAX_PS} bytes of docker ps Knight reads; run knight reconcile {engagement} again")
        for call_id in sorted({c for c in listing.calls.values() if c} - open_calls):
            with try_lease(engagement, call_id) as free:
                if not free:
                    report.left.append(f"call {call_id} on {where} is live, its process holds its lease; left alone")
                    continue
                try:
                    ids = box.kill_call(call_id)
                except daemons.UnconfirmedError as exc:
                    ids = list(exc.done)
                    unconfirmed.append({"daemon": {"name": daemon.name, "host": daemon.host}, "call_id": call_id, "containers": list(exc.left), "reason": str(exc)})
                    report.left.append(f"call {call_id} on {where}: {exc}")
                except daemons.DaemonError as exc:
                    report.left.append(f"call {call_id} on {where}: {exc}")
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
