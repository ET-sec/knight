"""Running many calls at once without hammering any one target.

The scheduler is a queue with a pool of workers. Each call still goes through
the whole run loop on its own: its approval, the gate by name, its plan claim, the gate by address,
the halt check and its own container (a lookup takes the osint lane's own
path, below). On top of that the scheduler holds a
limit per target, so ten workers do not open ten scans against the same host
at once. That limit is keyed by the name a call gives; each call's commit
also holds its looked-up address to `per_target` open commits (commit.py),
so two names for one address share one limit, and a call that finds its
address full is refused, naming the commits that hold it, and not counted. A halt stops every worker's next call, and `knight halt` kills what
is already running.

Calls start in priority order: a call carrying `rank` (1 is first, as
`knight plan` numbers its candidates) starts before any call ranked lower,
and calls without a rank start after every ranked call, in the order given.

A decoy interrupts the queue. When the gate refuses a call and
reports `stop_lane` (its target or address is a flagged decoy; the runner
reads that value, never the wording of a reason), the call's lane stops at once,
before the refusal itself is written (`at_decoy`), so a chain another process
holds the lock of delays no kill: every running container in the lane is
killed, every call in the lane still waiting is refused without running, and
the stop is written to the audit chain. Other lanes go on.

Repeated refusals pause the whole run. A planned batch should pass the
gate; a planned call that matches its plan's newest record, from this
scope, where that record lists the rank as waiting for a signature nobody
gave, or whose exec_sha256 moved since its candidate was recorded
(decision.exec_drift), is refused before the gate as plan bookkeeping and
never reaches it. When the gate itself refuses PAUSE_AFTER_REFUSALS of its calls for a
reason a target caused, the dispatcher treats it as likely injection: it
revokes the run credential at once, writes `injection_suspected` with every
refusal to the audit chain, and refuses the rest of the queue with that
reason. Only a gate refusal of class `target_caused` counts (failure.py,
decision 0039). Uncounted: a decoy stop and the calls that only follow it, a
refusal the gate reports as `run_wide` (the scope, the halt, the window or
the owner's proof), a gate that could not answer at all (`infra_transient`),
and anything after the credential was already revoked.
Calls already past their checks are stopped too: each call asks
`run_stopped` just before its guard starts and again just before its tool
starts, and that check also answers for a credential revoked by a renewal
or by an owner's proof that stopped holding. Once a tool returns, the call
asks `run_killed` once: when the credential's revocation killed the run's
running work (an owner's proof that could not be checked within decision
0014's bound, cause `proof_stale`), the call is recorded halted with that
cause, never as a tool that failed. Nothing prompts: the operator
reads the reasons with `knight audit attempts`, and the result list's
`paused` says why the run paused, or None. The pause outlives the process:
`run.execute` and `osint.execute` refuse every call and lookup of a run id
named by an `injection_suspected` or `credential_revoke` entry, in any
process, until the operator signs a `pause_acknowledged` entry with
`knight audit acknowledge` (audit.paused); a new run id starts clean.

A call in lane `osint` is a passive lookup (osint.py) and goes to that
lane's own path in place of the run loop, under the same run credential and
the same run and lane stops; its gate refusals count toward the pause like
any other call's, and so does a lookup withheld because the signed scope
does not list its subject (decision 0016). It names a source and no target, so the limit per target
holds one slot per source. No approval, batch, owner's proof or rootless
override reaches a lookup yet. A lookup the dispatcher refuses before it
runs is still recorded as an `osint_query` entry, marked as following the
run or lane stop, since that lane records every query, refused ones
included. A single `knight osint run` has no run credential, as a single
`knight run --call` has none.

A call that raises out of its lane is refused, and when it names an
engagement and a run id it is recorded as a refused `call` or
`osint_query` entry of class `infra_fatal`, which no run credential counts.
A call for an engagement the scope does not name is recorded nowhere, as
`run.execute` records none (keystore.scope_refusal).
Its reason is fixed words and the exception's type name, never the
exception's text, which can quote what a tool, a target or a source wrote;
a `call` keeps that text, cleaned and capped, in its sealed run record
alone, under reason code `lane_raised`, and a lookup keeps it in one sealed
evidence object its query names by hash, under the same code. A sweep that raises and a worker
that dies are named the same way.

Before any call, the run asks for the root-owned anchor (anchor.require,
decision B2), so on a host with none it raises and nothing is recorded.
Each call asks again as it starts; one refused there, because the anchor
went away while the run went on, is recorded as above.

A termination signal, a hangup or Ctrl+C stops the run. The command line turns
SIGTERM and SIGHUP into the KeyboardInterrupt Ctrl+C raises (cli.main), unless
the caller set one to be ignored, as nohup does for SIGHUP, and the interrupt
reaches the dispatcher's main thread while it waits on its workers, which are
daemon threads the interrupt never reaches. The dispatcher sets the run stop,
which each call asks before its guard and before its tool and which refuses
every call still queued, waits for each worker to finish its call, guard
removal and outcome included, and raises the interrupt again. A call already
in its tool runs to its end or its timeout first; a second signal ends the
wait, and knight reconcile settles what the process leaves. A single `knight
run --call` runs on the main thread, so the interrupt unwinds the call itself:
its guard is removed, its lease goes with the process, and knight reconcile
closes its start. Knight makes no process group of its own for the docker
commands it runs, so a signal sent to Knight alone never reaches a tool.

A caller that keeps its own queue (knightd) can hand the batch eight more
things, each optional, and with none of them the run goes as described
above. `call_ids` gives each call the id it runs under, in place of the one
its lane would mint. `hold` is asked by each worker before it takes its next
call: it may block while the caller holds the batch, and returns True to go
on or False to take no more calls, so the calls left are answered as not
run. A taken call reads its lane stop once it holds its target's slot, as
every call does, and is refused when a decoy stopped its lane; only then
does it ask `hold` again, whether or not it waited for the slot: False
hands it back not run (`HeldBack`, recorded nowhere), so a hold that lands
while `on_take` runs or while a call waits for its slot still stops it.
Its lane then asks `hold` again at each of its checks up to the call's
first chain write (run.execute and osint.execute `held`), and a stop there
hands the call back the same way, so a hold that lands while the lane checks
the call's image or waits for its source's rate stops it too. A caller's
hold must answer at once when a taken call asks it, as knightd's pump does,
or the call waits there holding its target's slot. A hold that lands after
that last ask lets the tool start.
`on_take` is told the place of each call a worker takes, before the
call's lane or run stop is read, and `on_result` is told each taken call's
result once its lane stop and the pause count are done. A hook that raises
stops every worker, as a write that fails does.
`pick`, a scheduler's choice, is asked by each worker once `hold` says go
on, outside the guard, and may block: it returns the place of the call to
take next, in place of the rank order, or None to take no more calls for
that worker, so the calls no worker took are answered as not run. A place
outside the batch or one already taken stops every worker, as a hook that
raises does. A picked call goes the way of any taken call: `on_take`, its
lane and run stops, its target's slot, which stays the backstop for a
scheduler that named a call whose slot is busy, its lane stop and `hold`
again once it holds that slot, the decoy stop, the pause count and
`on_result`. So a call picked in a lane a decoy stopped is refused for the
lane and never run. `on_died` is told why, each time a worker dies, once
the death stops every worker, so a caller whose `pick` blocks may stop
blocking; one that raises is ignored. It is told too when a worker thread
cannot start: the run stops, every worker already started finishes its
call, and only then does the error go up. `lane_stop` is the caller's own
stop for a lane, read after the batch's own wherever a call reads its lane
stop (after `on_take`, once its target's slot is held, and in the lane up
to the tool's start): a call in a lane it names is refused for that lane,
as for a decoy this batch reached, and never run. `on_lane_stop` is told
the lane and why each time a decoy stops a lane here, once the batch's
own stop is set and before its containers are swept and the
`lane_stopped` entry is written; one that raises stops every worker after
the sweep and the entry. So a caller running batches side by side can
stop the lane in each of them before the entry is in the chain.

This is the solo form of the team mode design, where runners on many
machines pull jobs from one Postgres queue ordered by priority
(architecture.md, scaling).
"""

from __future__ import annotations

import contextlib
import functools
import heapq
import re
import threading
import time
from collections import defaultdict
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from knight import anchor, artifacts, audit, authorize, credential, failure, findings, keystore, loot, osint, parse, paths, profile, run, records

MAX_WORKERS = 32
DEFAULT_WORKERS = 4
DEFAULT_PER_TARGET = 1
# Gate refusals in one run before the run pauses as likely injection (docs/decisions/0016-injection-suite.md).
PAUSE_AFTER_REFUSALS = 3
PAUSED = "run paused as likely injection"
# The run stop a termination signal, a hangup or Ctrl+C sets (cli.main turns the first two into KeyboardInterrupt).
INTERRUPTED = "run stopped: Knight was interrupted"
MAX_RANK = 1_000_000
UNRANKED = MAX_RANK + 1


def _asked_for(call: dict[str, Any]) -> dict[str, Any]:
    """What a pause's entry names of a cloud-audit call beside its target, the provider's one host: the subject, as its own `call`
    entry holds it (run.cloud_named), so never the caller's own words. Nothing for any other lane's call."""
    return {"subject": run.cloud_named(call)["subject"]} if call.get("lane") == "cloud-audit" else {}


def _rank(call: dict[str, Any]) -> int:
    """A plan rank from 1 to MAX_RANK; anything else counts as unranked."""
    rank = call.get("rank")
    return rank if type(rank) is int and 1 <= rank <= MAX_RANK else UNRANKED


def _key(call: dict[str, Any], verified_scope: dict[str, Any] | None = None) -> str:
    """The per-target slot a call waits for. Given the verified scope, as execute_many gives it, a cloud-audit call's
    is the host the scope lists for its subject, the one run.execute sets as its target (run.cloud_target), never the
    target its caller sent."""
    if verified_scope is not None:
        call = run.cloud_target(call, verified_scope)
    if call.get("lane") == osint.LANE:
        # A lookup has no target, and its lane's lock lets one holder ask a source at a time, so its slot is per source.
        return f"osint:{call.get('tool', '')}"
    return str(call.get("target", "")).lower().rstrip(".")


def _lookup(call: dict[str, Any]) -> dict[str, Any]:
    """An osint call as its lane takes it. The rank is the dispatcher's to read, and the lane refuses any field not its own."""
    return {k: v for k, v in call.items() if k != "rank"}


# What the fixed reasons below say for an exception whose type name is not held to a name's form.
UNNAMED = "an exception"

# A call that raises out of its lane and names no target, lane or tool is recorded with a fixed word in that place: a
# target that never resolves, or UNNAMED_PART, which is no lane and no tool. One more reason says which were missing
# (the lane and the tool).
NO_TARGET = "no-target.invalid"
UNNAMED_PART = "unnamed"
MISSING_PARTS = {"target": NO_TARGET, "lane": UNNAMED_PART, "tool": UNNAMED_PART}


# What a batch's own entries hold for a run id of the wrong form, which may be any text at all, and why its call is refused.
MALFORMED_RUN = "(malformed run id; withheld)"
MALFORMED_RUN_REASON = ("the call's run id is malformed, so the call was refused before its lane and has no entry of its own: a run id is "
                        "1 to 128 letters, digits, dots, dashes or underscores")


def _sound_run(call: dict[str, Any]) -> str | None:
    """The call's run id when it is text that can name a run (paths.safe_id), else None."""
    run_id = call.get("run_id")
    return run_id if isinstance(run_id, str) and paths.safe_id(run_id) else None


def _name_missing(result: run.Result) -> None:
    """Fill what a raised call leaves out of the three words run.write_record's chain entry names, so the entry is
    written. Failed before: with no target or no lane the record was sealed, the entry raised KeyError and `raised`
    swallowed it, so a sealed record stood with no `call` entry, in every lane but osint; with no tool neither was
    written. A word that is there but is no text stays as the call gave it, so what was asked is not lost. A call of a
    lane that reads a listed file (profile.FILE_LANES) names it by its SHA-256 and has no target to leave out: its entry names the file."""
    lane = result.call.get("lane")
    named = result.call.get(profile.FILE_LANES[lane]) if isinstance(lane, str) and lane in profile.FILE_LANES else None
    on_a_file = isinstance(named, str) and artifacts.SHA256.fullmatch(named) is not None
    for part, word in MISSING_PARTS.items():
        if part == "target" and on_a_file and "target" not in result.call:
            continue
        if result.call.get(part) in (None, ""):
            result.call[part] = word
            result.reasons = [*result.reasons, f"the call names no {part}, so its record and its chain entry name {word} in its place"]


def _recorded(result: run.Result, verified_scope: dict[str, Any]) -> run.Result:
    """Write a raised call's record and its chain entry, a fixed word in the place of each it leaves out, and return it. A call for
    an engagement the scope does not name is handed back unrecorded, as run.execute refuses a whole one: that engagement's
    chain is not this scope's to write, and a call with a word missing raises before run.execute asks.
    A call nested too deep for a record goes in without its lists and objects, and says so (run.recordable)."""
    mismatch = keystore.scope_refusal(result.call["engagement"], verified_scope)
    if mismatch is not None:
        result.reasons, result.run_wide, result.failure_class = [*result.reasons, mismatch], True, failure.POLICY
        return result
    result.call, too_deep = run.recordable(result.call)
    if too_deep is not None:
        result.reasons = [*result.reasons, too_deep]
    _name_missing(result)
    result.record = run.write_record(result, {"plan": None})
    return result


def _type_name(exc: BaseException) -> str:
    """The exception's type name when it is a plain str with a name's form (osint.EXCEPTION_NAME, as the osint parse
    child's fault), else UNNAMED: a class may be named with any text, and the name goes into the chain. A str subclass
    could format as other text than the content the pattern read, and a metaclass can give a name that is no str or
    raise when it is read, so only a plain str is returned and reading the name never raises."""
    try:
        name = type(exc).__name__
        if type(name) is str and osint.EXCEPTION_NAME.fullmatch(name):
            return name
    except Exception:  # noqa: BLE001 - a name that cannot be read is written as UNNAMED
        pass
    return UNNAMED


def _said(name: str, exc: BaseException) -> str:
    """The exception's type name and its text, as a raised call's detail starts from; the name alone when the text
    cannot be read (its __str__ raises), so reading it never raises."""
    try:
        return f"{name}: {exc}"
    except Exception:  # noqa: BLE001 - a text that cannot be read leaves the type name
        return name


# How long past the engagement window's end settle waits for a worker still running a call.
# Every hard deadline is at or before the window end, and the waits after a hard deadline come to about 180 seconds
# (docker kill and ps, rm, the holder, the guard's removal and ps, one chain append), so 300 covers them with room. A
# window that has already ended gives the same grace from the moment settle begins, so its calls, refused at once, are
# never cut short.
SETTLE_GRACE_SECONDS = 300
# How often settle looks at the clock while it waits.
SETTLE_SLICE_SECONDS = 1.0


def _wall() -> datetime:
    """Settle's own clock, the wall clock: never the credential's, which a test moves for the calls it drives, so the
    wait beside them never reads it (golden chain stamps stay as they were)."""
    return datetime.now(UTC)
# Why the dispatcher stopped when a worker did not end by settle_by, and the first words of that worker's call's reason.
UNSETTLED = "a worker did not end by"


def settle_deadline(verified_scope: dict[str, Any]) -> datetime:
    """The time settle waits for the run's workers until: the scope's window end plus SETTLE_GRACE_SECONDS, or that grace
    from now when the scope names no end Knight can read, an end with no zone included, so a
    command path never waits with no bound. Every command path that runs calls hands it to execute_many."""
    end = credential.window_end(verified_scope)
    if end is None or end.tzinfo is None:
        end = _wall()
    return end + timedelta(seconds=SETTLE_GRACE_SECONDS)


def _settle_until(settle_by: datetime | None) -> datetime | None:
    """When settle stops waiting: `settle_by`, or SETTLE_GRACE_SECONDS from now when that is later; None for none."""
    return None if settle_by is None else max(settle_by, _wall() + timedelta(seconds=SETTLE_GRACE_SECONDS))


def _waited(begun: list[threading.Event], until: datetime | None) -> bool:
    """Wait for every worker in `begun`, until `until` when one is given, looking at the clock each
    SETTLE_SLICE_SECONDS; whether they all finished."""
    for done in begun:
        while not done.is_set():
            if until is None:
                done.wait()
                continue
            left = (until - _wall()).total_seconds()
            if left <= 0:
                return False
            done.wait(min(left, SETTLE_SLICE_SECONDS))
    return True


def _unsettled(until: datetime, running: set[int], calls: list[dict[str, Any]]) -> tuple[str, dict[int, run.Result]]:
    """Why the run stops when a worker did not end by `until`, and the answer to each call still `running`: failed,
    infra_transient, its start left open for a halt or knight reconcile."""
    why = f"{UNSETTLED} {until.strftime('%Y-%m-%dT%H:%M:%SZ')}, the window end plus {SETTLE_GRACE_SECONDS} seconds"
    said = f"{why}; this call was still running, so its start stays open for a halt or knight reconcile"
    return why, {n: run.Result("failed", dict(calls[n]), reasons=[said], failure_class=failure.INFRA_TRANSIENT) for n in sorted(running)}


def _give_up(until: datetime, guard: threading.Lock, state: tuple[set[int], list[dict[str, Any]], list[Any], set[int]],
             stops: tuple[list[str], list[str]], on_died: Callable[[str], None] | None) -> None:
    """A worker did not end by `until`: under `guard`, the run's stop and the dispatcher's death say why (`stops`), and
    each call still running (`state`: the running places, the calls, the results, the places given up on) is answered
    as _unsettled says and marked given up, so its worker, should it return, touches nothing; then
    `on_died` is told, as of a worker's death."""
    running, calls, results, gave_up = state
    with guard:
        why, late = _unsettled(until, running, calls)
        stops[0].append(f"run stopped: {why}")
        stops[1].append(why)
        for n, answer in late.items():
            results[n] = answer
        gave_up.update(late)
        gave_up.add(GIVEN_UP)
    if on_died is not None:
        with contextlib.suppress(Exception):
            on_died(why)


# In the gave-up set, the mark that settle gave the whole run up: no place of a call is negative.
GIVEN_UP = -1


def _lane_sweep(engagement: str, lane: str) -> dict[str, Any]:
    """Kill the containers of `lane`, and what a `lane_stopped` entry says of it. Never raises."""
    try:
        killed = audit.stop_containers(engagement, lane)
        # The sweep never raises; each daemon it did not reach is said here, so a stop that killed nothing on a
        # daemon that was down never reads as a lane with nothing running.
        kill_error = "; ".join(getattr(killed, "errors", [])) or None
    except Exception as exc:  # noqa: BLE001 - the lane stays stopped whether or not the kill worked
        # Fixed words and the type name, as `raised` writes: the entry is in the chain, and the text is not Knight's.
        killed, kill_error = [], f"the container sweep raised {_type_name(exc)}"
    return {"containers_killed": list(killed), "containers_swept": list(getattr(killed, "swept", [])), "containers_left": list(getattr(killed, "left", [])),
            "kill_error": kill_error, "stopped_error": "; ".join(getattr(killed, "stopped_errors", [])) or None}


def _kept(guard: threading.Lock, state: tuple[set[int], set[int], list[Any]], n: int, result: Any) -> bool:
    """A worker's answer to call `n`, under `guard`: taken unless settle gave up on `n` or on the run, else dropped, so
    the given-up answer stands and the worker touches nothing more; whether it
    was taken."""
    running, gave_up, results = state
    with guard:
        running.discard(n)
        if n in gave_up or GIVEN_UP in gave_up:
            return False
        results[n] = result
        return True


def _answered(guard: threading.Lock, gave_up: set[int], hooks: tuple[Any, Any, Any], lane: str, n: int, result: Any) -> None:
    """After a worker's answer was taken: the lane stop when it asks one, the pause count and the caller's on_result, in
    that order, each only while settle has not given the run up, asked under `guard` before each, since a worker can
    block in one past the bound. A hook given as None is skipped."""
    stop_lane, pause_if_due, on_result = hooks

    def live() -> bool:
        with guard:
            return GIVEN_UP not in gave_up

    if stop_lane is not None and result.stop_lane and live():
        stop_lane(lane, n, result)
    if pause_if_due is not None and live():
        pause_if_due(n, result)
    if on_result is not None and live():
        on_result(n, result)


class Results(list):
    """The results, in the order the calls were given, and `paused`: why the run paused, or None."""

    paused: str | None = None
    # The kinds of the entries this run ends without, since the audit chain did not take them (authorize.Prover.finish).
    unwritten: tuple[str, ...] = ()


def _drained(cred: credential.RunCredential | None, prover: authorize.Prover, drain: Callable[[], None], lane_stops: Callable[[float], list[str]]) -> tuple[str, ...]:
    """Run `drain` under the run's credential, then wait for a stop still at work and for the entries it owes, those of
    the lane stops (`lane_stops`, _owed_stops) behind it, both up to one limit; the kinds the chain still did not take."""
    missing: list[str] = []
    try:
        if cred is None:
            drain()
        else:
            with credential.Renewer(cred):
                drain()
    finally:
        until = time.monotonic() + credential.STOP_END_SECONDS
        try:
            missing = prover.finish(cred) if cred is not None else []
        except BaseException:
            until = 0.0  # Ctrl-C or a terminate signal: no second wait, since whoever sent it kills what stays
            raise
        finally:
            missing = [*missing, *lane_stops(until)]
    return tuple(missing)


# How often the end of a run looks whether a lane's kill is over.
KILL_LOOK_SECONDS = 0.1
# What a stopped lane's entry says while its kill is still under way: all it can say when the run ends before the kill.
STILL_KILLING = {"containers_killed": [], "containers_swept": [], "containers_left": [], "stopped_error": None,
                 "kill_error": "the run ended while the kill of this lane was still under way, so what it reached is not known"}


def _lane_stopped(engagement: str, lane: Any, n: int, call: dict[str, Any], result: Any, swept: dict[str, Any]) -> None:
    """Write a stopped lane's `lane_stopped` entry, which sets the legal hold."""
    audit.append(engagement, "lane_stopped", {"lane": lane, "call": n, "run_id": call.get("run_id"), "target": loot.entry_text(call, "target"),
                                              "reasons": loot.withhold(result.reasons, call) if result is not None else [], **swept})


def _owed_stops(engagement: str, owed: dict[int, tuple[dict[str, Any], Exception | None]], calls: list[dict[str, Any]], results: list[Any], until: float) -> list[str]:
    """At a run's end, write the entry of each lane that was stopped and has none: its worker was given up on while the
    kill ran, or the chain did not take it the first time. The kind when one is still missing, said on the screen too.

    A kill still under way is waited for until `until`, a monotonic time. The wait is for the kill
    alone: the worker that began it stays given up on and calls no hook, and its call's
    failed answer ends the run red. A kill past the limit is named with what may still run, and so says its entry."""
    try:
        _await_kills(engagement, owed, calls, until)
    finally:
        # Written whatever ended the wait, Ctrl-C too: the entry sets the legal hold.
        missing = _write_stops(engagement, owed, calls, results)
    return missing


def _await_kills(engagement: str, owed: dict[int, tuple[dict[str, Any], Exception | None]], calls: list[dict[str, Any]], until: float) -> None:
    """Wait for the kill of each lane in `owed` until `until`, and name on the screen each that is not over by then."""
    def killing() -> list[str]:
        return sorted({str(calls[n].get("lane")) for n, (swept, _) in list(owed.items()) if swept is STILL_KILLING})

    if lanes := killing():
        authorize._say(f"the run is over, and the kill of lane {', '.join(lanes)} is still under way: waiting for it, up to {credential.STOP_END_SECONDS:g} seconds")
        try:
            while killing() and time.monotonic() < until:
                time.sleep(KILL_LOOK_SECONDS)
        finally:
            for lane in killing():
                authorize._say(f"warning: the kill of lane {lane} is still under way and this run no longer waits for it, so what it reached is not known. {authorize.halt_ends(engagement)}")
                authorize._say(authorize.may_still_run(engagement, lane))


def _write_stops(engagement: str, owed: dict[int, tuple[dict[str, Any], Exception | None]], calls: list[dict[str, Any]], results: list[Any]) -> list[str]:
    """Write each entry in `owed`; the kind when the chain did not take one."""
    missing: list[str] = []
    for n, (swept, _) in sorted(owed.items()):
        if not swept:
            continue
        lane = calls[n].get("lane")
        try:
            _lane_stopped(engagement, lane, n, calls[n], results[n], swept)
        except Exception as exc:  # noqa: BLE001 - the lane is stopped; the run says what is missing and ends red
            missing = ["lane_stopped"]
            authorize._say(f"warning: lane {parse.clean(str(lane))} was stopped at a decoy and the audit chain did not take its entry, lane_stopped "
                           f"({exc}), so no legal hold stands for it: keep the evidence of {engagement} yourself, and close or shred nothing of it")
    return missing


# Why a call the caller's hold stopped, once it held its target's slot or as its lane prepared it, was not run.
HELD_BACK = "not run: the caller held the batch after this call was taken"


class HeldBack(run.Result):
    """A call handed back not run: the caller's hold, asked again once the call held its target's slot or by its lane
    up to the call's first chain write, said stop.
    Nothing Knight checks refused it and nothing records it, so the caller may run it later."""


def _raised(call: dict[str, Any], exc: Exception, scope: dict[str, Any]) -> run.Result | osint.Result:
    """A call that raised out of its lane: refused, and recorded under `scope` as infra_fatal (infra_transient for a chain lock wait) when it names an engagement and a run id.

    The reason is fixed words and the exception's type name, Knight's or Python's own word, since its text can
    quote what a tool, a target or a source wrote and the chain outlives the engagement's evidence. A call keeps
    the text, cleaned and capped (parse.clean), in its sealed run record alone, under run.LANE_RAISED; a lookup,
    whose refusal has no sealed record, hands the text to osint.record_refusal, which seals it for the key holder
    once the call is checked and names the object in its query (osint._keep_raised). A type name without a name's form
    (_type_name) is written as UNNAMED, in the reason and the detail alike. An exception whose text cannot be read
    (its __str__ raises) leaves the type name alone as the detail, so the worker lives."""
    name = _type_name(exc)
    why = f"the call raised {name} out of its lane"
    # A chain lock that stayed held carries infra_transient; anything else is infra_fatal.
    cls = failure.of_error(exc, failure.INFRA_FATAL)
    result = run.Result("refused", dict(call), reasons=[why], failure_class=cls)
    if call.get("lane") != osint.LANE:
        try:
            detail = parse.clean(f"{name}: {exc}") or name
        except Exception:  # noqa: BLE001 - a text that cannot be read is no reason to kill the worker
            detail = name
        result.detail, result.reason_code = [detail], run.LANE_RAISED
    if isinstance(call.get("engagement"), str) and isinstance(call.get("run_id"), str):
        try:
            if call.get("lane") == osint.LANE:
                return osint.record_refusal(_lookup(call), scope, [why], failure_class=cls, raised=_said(name, exc))
            return _recorded(result, scope)
        except Exception:  # noqa: BLE001 - the record is best effort; the call is refused either way
            pass
    return result


def _named_at_decoy(call: dict[str, Any]) -> Any:
    """The target a lane stop names: loot.TYPED when its text holds a secret. Every later call of the lane is refused in
    these words, and the entry of each withholds only what that call typed itself. Never raises, since the kill comes after."""
    try:
        return loot.entry_text(call, "target")
    except Exception:  # noqa: BLE001 - the stop and its kill come first, whatever the call holds
        return loot.TYPED


def execute_many(
    calls: list[dict[str, Any]],
    verified_scope: dict[str, Any],
    public_key: Path,
    workers: int = DEFAULT_WORKERS,
    per_target: int = DEFAULT_PER_TARGET,
    ledger_path: Path | None = None,
    allow_rootful: bool = False,
    recheck: Callable[[], dict[str, Any]] | None = None,
    batch_doc: dict[str, Any] | None = None,
    prover: authorize.Prover | None = None,
    reader: records.Reader | None = None,
    *,
    call_ids: list[str] | None = None,
    hold: Callable[[], bool] | None = None,
    on_take: Callable[[int], None] | None = None,
    on_result: Callable[[int, run.Result | osint.Result], None] | None = None,
    pick: Callable[[], int | None] | None = None,
    on_died: Callable[[str], None] | None = None,
    lane_stop: Callable[[str], str | None] | None = None,
    on_lane_stop: Callable[[str, str], None] | None = None,
    settle_by: datetime | None = None,
    statuses: tuple[str, ...] = findings.CANDIDATE,
) -> Results:
    """Run the calls, in priority order unless `pick` is given, when the caller chooses which call each worker takes
    next; results come back in the order the calls were given.

    One `prover` serves the whole run, so an owner's proof is checked before the first call to its
    target and reused for `Prover.after(scope)`; `recheck` should check it again (Prover.recheck).
    `recheck` reads and verifies the scope file again. Each call asks it as it starts, once it holds its target's slot, and
    runs under the scope it returns, so one signed again during the run reaches every call that has not started,
    one still getting ready too, which asks once more when its images are ready (RunCredential.moved); a call already
    started keeps the scope it read. With no `recheck` there is no file to read, and `verified_scope` stands.
    `reader` is the engagement's reader the command unlocked for the run's replay calls (run.replay_reader), and
    `statuses` the finding statuses they may replay, which only knight verify --retest widens (run.execute).
    `call_ids`, when given, holds one id per call, in the calls' order: 32 lowercase hex digits each, no two the
    same, checked before the anchor is asked, else RunError. Each call's run.execute or osint.execute gets its
    id. `hold`, `on_take` and `on_result` are the caller's hooks (module docstring); a `hold` that blocks keeps its
    worker until it returns, an interrupt included, and one asked again by a call holding its slot keeps that slot
    until it returns. `on_result` is told of a call handed back (`HeldBack`) as of any other. `pick`, when given,
    names the place of the call each worker takes next in place of the rank order, or None to take no more (module
    docstring). `on_died` is told why each worker that dies died. `lane_stop` and `on_lane_stop` carry a lane stop between
    the caller's batches (module docstring). With all eight None the run is the one it always was.

    `settle_by` (settle_deadline) bounds the wait for the workers (settle); every command path passes it, and only
    tests call without it.
    """
    if not 1 <= workers <= MAX_WORKERS:
        raise run.RunError(f"workers must be 1 to {MAX_WORKERS}")
    if not 1 <= per_target <= workers:
        raise run.RunError("per_target must be at least 1 and no more than workers")
    if call_ids is not None:
        if not isinstance(call_ids, list) or len(call_ids) != len(calls):
            raise run.RunError("call_ids must hold one id for each call")
        if not all(isinstance(i, str) and re.fullmatch(r"[0-9a-f]{32}", i) for i in call_ids):
            raise run.RunError("call_ids must each be 32 lowercase hex digits")
        if len(set(call_ids)) != len(call_ids):
            raise run.RunError("call_ids must not repeat")
    if calls:
        # Decision B2: every call knight run starts needs the anchor. Asked once before any call, so a run on a host with
        # none is refused whole and writes nothing, as a single knight run --call is. Asked for recon, the class with the
        # least reach, so a run is refused here only when no call in it could start. Each call asks again as it starts
        # (run._execute, and `one` below for a lookup): an anchor removed while the run goes on refuses the calls after
        # it, and each of those is recorded as refused, class infra_fatal.
        anchor.require("recon")
    limits: dict[str, threading.Semaphore] = defaultdict(lambda: threading.Semaphore(per_target))
    guard = threading.Lock()
    stopped: dict[str, str] = {}
    refusals: list[dict[str, Any]] = []
    paused: list[str] = []
    # The run stop an interrupt set, once: held in memory alone, so the run id is not paused for the next run.
    interrupted: list[str] = []
    engagement = str(verified_scope.get("engagement", ""))
    # Every entry of the run itself (its credential's, a pause's) names these, and the chain can never be purged.
    run_ids = {_sound_run(c) or MALFORMED_RUN for c in calls}
    prover = prover or authorize.Prover(public_key=public_key)
    cred = credential.RunCredential(engagement, run_ids, recheck or (lambda: verified_scope), verified_scope) if calls and engagement else None
    if cred is not None:
        # A call that sees an owner's proof stop holding revokes the credential, so no worker starts another call.
        prover.on_revoke = cred.revoke
        # A scope file that ends the run is no reason to leave the owner's side unasked, whatever command runs it.
        cred.owners_side = prover.ask_behind
        # A renewal's retries of a proof Knight could not check wait on the credential, so the run's end wakes them,
        # and once the run is over no proof goes stale for it.
        prover.wait = cred.wait
        prover.ended = cred.ended

    running, gave_up = set[int](), set[int]()  # the places a worker runs now, and those settle gave up on, under the guard
    def run_stopped() -> str | None:
        with guard:
            if interrupted or paused:
                return (interrupted or paused)[0]
        return cred.stopped() if cred is not None else None

    def lane_stopped(lane: str) -> Callable[[], str | None]:
        def why() -> str | None:
            with guard:
                here = stopped.get(lane)
            # A stop the caller holds for the lane, read outside the guard, counts as this run's own.
            return here if here is not None or lane_stop is None else lane_stop(lane)

        return why

    def latest() -> dict[str, Any]:
        """The scope last read, which a refusal is recorded under."""
        return cred.scope if cred is not None and cred.scope is not None else verified_scope

    def refused(call: dict[str, Any], why: str, **marks: bool) -> run.Result | osint.Result:
        """A call refused before it runs. A lookup is recorded even so, marked with the stop it follows."""
        if call.get("lane") == osint.LANE:
            try:
                return osint.record_refusal(_lookup(call), latest(), [why], **marks)
            except osint.OsintError:
                # A lookup of the wrong shape that names no sound engagement and run too: nothing can stand for it in the
                # chain, and it is still refused.
                pass
        return run.Result("refused", dict(call), reasons=[why], failure_class=failure.of(marks))

    def raised(call: dict[str, Any], exc: Exception) -> run.Result | osint.Result:
        return _raised(call, exc, latest())

    def one(call: dict[str, Any], n: int, call_id: str | None) -> run.Result | osint.Result:
        call = run.cloud_target(call, verified_scope)  # a cloud call's subject's host from here on: its slot, result, record and chain entry
        # An id is passed on only when the caller gave one, so a run without call_ids calls each lane as it always did.
        given: dict[str, Any] = {"at_decoy": lambda: at_decoy(str(call.get("lane", "")), n), **({} if call_id is None else {"call_id": call_id})}
        if _sound_run(call) is None:
            return run.Result("refused", dict(call), reasons=[MALFORMED_RUN_REASON], failure_class=failure.INFRA_FATAL)
        with guard:
            slot = limits[_key(call, verified_scope)]
        approval_doc = call.get("approval")
        check = lane_stopped(str(call.get("lane", "")))
        # With a hold given, a call that finds its target's slot taken notes that it waited; with none, it waits as before.
        queued_for_slot = hold is not None and not slot.acquire(blocking=False)
        if hold is None or queued_for_slot:
            slot.acquire()
        try:
            # The lane may have stopped while this call waited for its target's slot.
            waited = check()
            if waited:
                return refused(call, waited, lane_stopped=True)
            # The caller may have held the batch since its worker asked, while on_take ran (knightd's lease, through
            # its commit thread) or while this call waited for its slot: asked again, it may say stop, and the call is
            # handed back not run, recorded nowhere, for the caller to put back in its queue. Asked only once the lane
            # check passed, so a call in a lane a decoy stopped is refused for it, never handed back.
            if hold is not None and not hold():
                return HeldBack("refused", dict(call), reasons=[HELD_BACK], failure_class=failure.OPERATOR)
            # The lane asks the hold once more at each of its checks up to the call's first chain write, after its own
            # stops, so a hold that lands while the call prepares hands it back too, with nothing written for it.
            held = (lambda: not hold()) if hold is not None else None
            in_force = verified_scope
            if cred is not None:
                try:
                    cred.may_start()
                    if recheck is not None:
                        in_force = cred.in_force()
                        given["scope_moved"] = functools.partial(cred.moved, in_force)
                except credential.CredentialError as exc:
                    return refused(call, str(exc), run_stopped=True)
            if call.get("lane") == osint.LANE:
                try:
                    # Decision B2: every call knight run starts needs the anchor, a lookup too. Every osint source is
                    # recon class (catalog, check_repo and gate). knight osint run never comes here, and stays free.
                    # The lookup is held to this read: under admin mode its start says so, as a call's commit does.
                    pinned = anchor.require("recon")
                    # The run's stops, asked by the lane before it resolves, after its rate wait and around its guard.
                    looked = osint.execute(_lookup(call), in_force, lane_stopped=check, run_stopped=run_stopped, public_key=public_key, pinned=pinned, held=held, prover=prover, **given)
                except Exception as exc:  # noqa: BLE001 - one bad call must not stop the batch
                    return raised(call, exc)
                return HeldBack("refused", dict(call), reasons=[HELD_BACK], failure_class=failure.OPERATOR) if looked.held_back else looked
            if batch_doc is not None and approval_doc is not None:
                return run.Result("refused", dict(call), reasons=["the call carries its own approval and the run has a batch approval; give one"], failure_class=failure.POLICY)
            try:
                ran = run.execute(
                    call,
                    in_force,
                    public_key,
                    approval_doc=approval_doc if isinstance(approval_doc, dict) else None,
                    batch_doc=batch_doc,
                    ledger_path=ledger_path,
                    allow_rootful=allow_rootful,
                    lane_stopped=check,
                    prover=prover,
                    run_stopped=run_stopped,
                    run_killed=cred.killed if cred is not None else None,
                    per_target=per_target,
                    reader=reader,
                    statuses=statuses,
                    held=held,
                    **given,
                )
            except Exception as exc:  # noqa: BLE001 - one bad call must not stop the batch
                return raised(call, exc)
            return HeldBack("refused", dict(call), reasons=[HELD_BACK], failure_class=failure.OPERATOR) if ran.held_back else ran
        finally:
            slot.release()

    queue = [(_rank(c), n) for n, c in enumerate(calls)]
    heapq.heapify(queue)
    results: list[run.Result | osint.Result | None] = [None] * len(calls)

    # What a stopped lane owes the chain until its entry is in, by its decoy call's place: what the kill did, and what
    # on_lane_stop raised.
    owed: dict[int, tuple[dict[str, Any], Exception | None]] = {}

    def at_decoy(lane: str, n: int) -> None:
        """Stop `lane` for call `n`, once: called from inside the call's refusal, before that is written, and never raises."""
        with guard:
            if lane in stopped or n in gave_up or GIVEN_UP in gave_up:
                return
            why = stopped[lane] = f"lane {lane} stopped: call {n} reached a flagged decoy ({_named_at_decoy(calls[n])})"
            owed[n] = (STILL_KILLING if engagement else {}, None)
        told: Exception | None = None
        if on_lane_stop is not None:
            # Told before the sweep and the entry, so every batch the caller runs reads the stop before it is written.
            try:
                on_lane_stop(lane, why)
            except Exception as exc:  # noqa: BLE001 - the sweep and the entry come first; the worker dies after them
                told = exc
        swept = _lane_sweep(engagement, lane) if engagement else {}
        with guard:
            owed[n] = (swept, told)

    def stop_lane(lane: str, n: int, result: run.Result | osint.Result) -> None:
        at_decoy(lane, n)
        swept, told = owed.get(n, ({}, None))
        if swept:
            # If this write fails the worker dies, and the run's end tries it again: owed until it is in, so written twice before lost.
            _lane_stopped(engagement, lane, n, result.call, result, swept)
        owed.pop(n, None)
        if told is not None:
            raise told

    def pause_if_due(n: int, result: run.Result | osint.Result) -> None:
        """Count a target_caused gate refusal or a withheld lookup; at the threshold, revoke the run credential and record why, once."""
        withheld = isinstance(result, osint.Result) and result.withheld
        # Only a target_caused refusal counts. Every refusal the lanes return carries its class; one with none (a
        # stand-in in a test) is read by its flags, as every refusal was before failure classes.
        if result.status != "refused" or result.failure_class not in (None, failure.TARGET_CAUSED):
            return
        if not (result.gate_refused or withheld) or result.stop_lane or result.run_wide:
            return
        if cred is not None and cred.revoked_reason is not None:
            # The run already stopped for another reason; what follows is not a target's doing.
            return
        with guard:
            refusals.append({"call": n, "lane": result.call.get("lane"), "tool": result.call.get("tool"), "target": loot.entry_text(result.call, "target"), "reasons": loot.withhold(result.reasons, result.call), **_asked_for(result.call)})
            if len(refusals) < PAUSE_AFTER_REFUSALS or paused:
                return
            why = f"{PAUSED}: the gate refused or withheld {len(refusals)} of this run's calls; read the reasons with knight audit attempts, then acknowledge the pause with knight audit acknowledge or start a new run"
            paused.append(why)
            seen = list(refusals)
        if cred is not None:
            cred.revoke(why)
        if engagement:
            audit.append(engagement, "injection_suspected", {"run_ids": sorted(run_ids), "threshold": PAUSE_AFTER_REFUSALS, "refusals": seen})

    # Why a worker died, which stops every worker (named apart from the failure module).
    died: list[str] = []

    def worker(finished: threading.Event) -> None:
        try:
            pull()
        except Exception as exc:  # noqa: BLE001 - fail closed: every worker stops and the rest are refused
            # Fixed words and the type name, as `raised` writes: the reason reaches every call left unanswered and the
            # caller's on_died, and the text is not Knight's.
            why = f"a worker raised {_type_name(exc)}"
            with guard:
                died.append(why)
            if on_died is not None:
                try:
                    # Outside the guard: a caller whose pick blocks learns here that no worker should wait on it.
                    on_died(why)
                except Exception:  # noqa: BLE001 - the worker is already dead; the death is in `died` either way
                    pass
        finally:
            finished.set()

    def stop_for(lane: str) -> tuple[str | None, str]:
        """Why a call in `lane` must not start, and its mark; read under the guard."""
        stop = interrupted or paused
        return (stop[0] if stop else stopped.get(lane)), ("run_stopped" if stop else "lane_stopped")

    # The places a pick hook has named, read and written under the guard.
    picked: set[int] = set()

    def take(chosen: object) -> int:
        """The place a pick hook named, marked taken; one outside the batch or named before kills its worker."""
        if type(chosen) is not int or not 0 <= chosen < len(calls) or chosen in picked:
            raise run.RunError(f"pick named {chosen!r}, which is no call of the batch left to take")
        picked.add(chosen)
        return chosen

    def pull() -> None:
        while True:
            # The caller's hold, outside the guard, since it may block; False takes no more calls.
            if hold is not None and not hold():
                return
            chosen: int | None = None
            if pick is not None:
                with guard:
                    if died:
                        return
                # The caller's pick, outside the guard too, since it may block; None takes no more calls.
                chosen = pick()
                if chosen is None:
                    return
            with guard:
                if pick is None:
                    if not queue or died:
                        return
                    _, n = heapq.heappop(queue)
                else:
                    # A worker died while this one waited on the pick: the call is not taken, and is answered not run.
                    if died:
                        return
                    n = take(chosen)
                lane = str(calls[n].get("lane", ""))
                if on_take is None:
                    why, mark = stop_for(lane)
            if on_take is not None:
                # Told before the stops are read, outside the guard, which is taken again to read them.
                on_take(n)
                with guard:
                    why, mark = stop_for(lane)
            if why is None and lane_stop is not None:
                # The caller's stop for the lane, outside the guard, since the caller takes its own lock to read it.
                why, mark = lane_stop(lane), "lane_stopped"
            if why is not None:
                answer = refused(calls[n], why, **{mark: True})
                if not _kept(guard, (running, gave_up, results), n, answer):
                    return
                _answered(guard, gave_up, (None, None, on_result), lane, n, answer)
                continue
            with guard:
                running.add(n)
            result = one(calls[n], n, call_ids[n] if call_ids is not None else None)
            # A call that met a decoy and then raised stopped its lane all the same.
            result.stop_lane = result.stop_lane or n in owed
            if not _kept(guard, (running, gave_up, results), n, result):
                return
            _answered(guard, gave_up, (stop_lane, pause_if_due, on_result), lane, n, result)

    def settle(begun: list[threading.Event]) -> None:
        """Wait for every worker in `begun`, until settle_by at most (_settle_until). The interrupt reaches the main thread
        alone, waiting here: it sets the run stop and waits for every worker to finish its call, guard removal and outcome
        included, since daemon threads run no `finally` at exit. A second interrupt ends the wait. Past the bound: _give_up."""
        until, late = _settle_until(settle_by), False
        try:
            late = not _waited(begun, until)
        except KeyboardInterrupt as exc:
            with guard:
                interrupted.append(f"{INTERRUPTED} by {exc}" if str(exc) else INTERRUPTED)
            late = not _waited(begun, until)
            raise
        finally:
            if late and until is not None:
                _give_up(until, guard, (running, calls, results, gave_up), (interrupted, died), on_died)

    def drain() -> None:
        # Each worker says when it is done. Thread.join is not used: an interrupt that lands in a join marks the
        # joined thread finished while it still runs, so a second join would not wait for it.
        finished = [threading.Event() for _ in range(min(workers, len(calls)))]
        for started, done in enumerate(finished):
            try:
                threading.Thread(target=worker, args=(done,), daemon=True).start()
            except RuntimeError as exc:
                # The host gave no thread. The run stops and no worker takes another call, so a worker blocked in the
                # caller's pick is told, as of a death; the error goes up only once every worker already started has
                # finished its call, so the caller never frees a slot or settles a row while its tool still runs. An
                # interrupt in that wait waits again, as the wait below does.
                why = f"a worker thread could not start ({exc})"
                with guard:
                    interrupted.append(f"run stopped: {why}")
                    died.append(why)
                if on_died is not None:
                    try:
                        on_died(why)
                    except Exception:  # noqa: BLE001 - the run is stopped either way, and the error goes up below
                        pass
                settle(finished[:started])
                raise
        settle(finished)

    unwritten = _drained(cred, prover, drain, lambda until: _owed_stops(engagement, owed, calls, results, until))
    # A call no worker answered is refused with the reason, never dropped.
    why = f"not run: the dispatcher stopped ({died[0]})" if died else "not run: the dispatcher stopped"
    done = Results(r if r is not None else run.Result("refused", dict(calls[n]), reasons=[why], failure_class=failure.INFRA_FATAL) for n, r in enumerate(results))
    done.paused, done.unwritten = paused[0] if paused else None, unwritten
    return done
