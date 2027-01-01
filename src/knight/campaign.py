"""The campaign loop: its ledger, read from the audit chain, and its supervisor, `knight campaign start`.

The ledger, every function before the supervisor's section at the end, is a function of a list of verified chain
entries (audit.read, or the list audit.append hands a check under the chain lock) and of what its caller passes in.
None of those keeps a figure between calls and none writes, so a loop that starts again counts what the loop before
it counted. The supervisor (Supervisor) is the one writer of the loop's entries. A figure the loop wrote about itself is never the
source of a count where the chain holds the fact: calls are counted again from the entries that close them and from
the call starts nothing closes yet, tool seconds from the times of those entries, and progress from the calls,
verdicts and plans a turn left behind (the campaign loop's decision record, point 4).

The loop writes seven entry kinds (KINDS). The ledger reads these fields of their data, all of them the loop's own:

- every kind: `loop`, the loop's id.
- `loop_started`: `rule_sets`, the rule sets the operator named at the start, a list of distinct ids, and
  `scope_sha256`, the hash of the scope the loop started under (decision.scope_sha256, as a plan entry records it);
  the goal check for exhausted rules reads one pass over those rule sets, by the plans made under that scope.
- `loop_turn`: `turn`, its number; `rules`, the rule set it plans with; `run_id`, the run id of its run step.
- `loop_reserve`: `turn`; `run_id`, the run id of its step, which for a verify step is another than the turn's; and
  the step's worst case, charged before the step starts: `calls`, `seconds` (the sum over
  its calls of most_seconds of each call's timeout) and `requests` (what its profiles declare), each a whole number of
  0 or more, with `requests_bound`, `cap` when every figure behind `requests` is a cap and `floor` otherwise.
- `loop_turn_end`: `turn`; `outcome`, one of CLOSED for a turn that gives its unspent reserve back. SETTLED marks a
  turn closed after a crash, and it and every other outcome count at the reserve.

There is one budget per engagement, across every loop. A turn is charged when its `loop_turn` is written. A closed
turn counts the calls its run ids made, each charged the tool seconds _call_seconds reads for it; when one of them
cannot be read, its seconds count at the reserve or at what was read, whichever is more. A call is counted from its
`call_started` entry on, so one that started and has no closing entry yet, as after its runner was killed, is a call
all the same. An open turn, one settled after a crash and one whose end holds no outcome in CLOSED count at their
reserves, or at what their calls already come to when that is more. No entry holds a call's measured seconds (run.execute keeps them in the sealed run record,
which this module never opens), so a call is charged the time from its `call_started` entry to the entry that closes
it. That figure includes Knight's own work on the tool's output, so it is an upper bound on the
tool's seconds for as long as the machine's clock runs forward: both times are the harness's own wall clock, and a
clock set back during a call by less than the call took shortens the figure unseen (clock_problem sees only a clock
behind the latest entry). The call's guard drops its traffic only GUARD_GRACE_SECONDS after the hard deadline the
start records (commit.guard_until), so a call is never charged more than the span from the start to that deadline and
that grace, whatever its closing entry's status, and one whose closing time cannot be read is charged all of it. A
call nothing closed yet and one whose kill was not confirmed may still run past that deadline, so each is charged the
span and that grace whenever it closed. That fails toward spending: the guard stops at the window end when that is earlier, which this module does not
read. The span holds what was left of the call's budget at its commit, its timeout and its grace, so a reserve counts
each call at most_seconds of its timeout, the longest that span can be and the guard's grace on top (way
B), and a turn that ran its reserved calls alone never counts more than its reserve, whether their kills were
confirmed or not. Requests are never measured, so they always count at the reserve.

The two goal checks are functions of the chain too (rules_exhausted, verified_finding). A goal the loop's child
reports is only a list of entry numbers to look up: the chain read here must itself hold each one as the verdict that
verified that finding after the loop started, with no later entry that moved the finding again, and as holding a
severity at or above the signed one, which the verifier wrote there, so a child's word alone reaches no goal (the
decision record, point 6).

The supervisor, `knight campaign start` (Supervisor, at the end of the module), is a small parent process over
today's commands: it starts each step of a turn as a child with a fixed argument list, a fixed environment and no
shell, writes each state change as a loop entry before the step it allows, and reads back only the chain, the
estimate child's and the verify dry run's numbers and the goal child's ids and entry numbers, which it looks up in
the chain. The module imports the chain, the failure classes, the scope verifier, the home folder and
the standard library. It must load no parser, plan, findings, verifier, dispatch, run, evidence or model module, since
the supervisor reads no text a target wrote. The constants it needs from such modules are copied below (the model
call kinds of consult and the canary words of the steering rule among them), and tests/test_campaign_ledger.py,
tests/test_campaign_goal.py, tests/test_campaign_turn.py, tests/test_campaign_stops.py and tests/test_campaign_verify.py hold
each copy equal to its source.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import math
import os
import re
import secrets
import signal
import subprocess
import sys
import threading
import time
import tomllib
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import knight
from knight import audit, failure, paths, scope

STARTED, TURN, RESERVE, TURN_END = "loop_started", "loop_turn", "loop_reserve", "loop_turn_end"
PAUSED, RESUMED, STOPPED = "loop_paused", "loop_resumed", "loop_stopped"
# The loop's seven entry kinds, each of them in decision.NO_FACT: none makes a plan stale. The loop writes one more
# entry, the pause INJECTION for its run ids (after_turn), which is the run credential's kind, not one of these.
KINDS = (STARTED, TURN, RESERVE, TURN_END, PAUSED, RESUMED, STOPPED)
# A loop's states, as its own entries leave it.
RUNNING, HELD, ENDED = "running", "paused", "stopped"
# The outcome of a turn the resume closed after a crash. Its calls may have been cut short, so it counts at least its reserve.
SETTLED = "settled: after_crash"
# The outcomes of a turn that closed with its steps at their ends, the only ones that give an unspent reserve back.
# The set is closed: a turn end with any other outcome, or none, counts at its reserve, as a settled one does.
CLOSED = ("done", "plan_failed", "nothing_to_plan")
CAP = "cap"
# The signed limit each budget is held to (scope.LOOP_BUDGETS).
LIMITS = {"turns": "loop_turns_max", "calls": "loop_calls_max", "seconds": "loop_tool_seconds_max", "requests": "loop_requests_max"}
# The kinds audit.halt and audit.resume write. A resume lifts a halt, and it is the only trace of one whose own entry
# could not be written: audit.halt keeps the halt file then, and an older Knight's audit.resume lifted such a halt.
HALT = "halt"
LIFT = "resume"
# Copies, each held equal to its source by a test: decision.PLAN; the entry kinds that close a call or a lookup
# (reconcile.OSINT_QUERY), which the run credential counts refusals over; and the verdict kinds that move a finding
# (the verifier's rows of findings.TRANSITIONS: a verify's two, and a retest's two, which a loop never
# writes). An inconclusive verdict or a retest that cannot confirm moves nothing and is no progress.
PLAN = "plan"
CALL_KINDS = ("call", "osint_query")
PROGRESS_VERDICTS = ("finding_replayed", "finding_dropped", "finding_retest_fixed", "finding_retest_reproduced")
# Copies of commit.CALL_BUDGET_SECONDS and commit.TOOL_GRACE_SECONDS: how long a call may wait before its commit, and
# how long past its timeout its hard deadline falls.
CALL_BUDGET_SECONDS = 180
TOOL_GRACE_SECONDS = 30
# What a goal check answers: the two goal kinds a scope may sign (scope.GOAL_KINDS), and the pass that planned
# nothing while one of its plans skipped jobs, which is never the plain goal.
EXHAUSTED, FOUND = "rules_exhausted", "verified_finding"
GAPS = "exhausted_with_gaps"
# Copies, each held equal to its source by a test: the entry kinds that move a finding (the kinds of
# findings.TRANSITIONS, the verifier's and the tester's; a retest that shows a fix moves a finding, so a finding a loop
# verified and a later retest showed fixed no longer meets the goal) and the one of them that makes a candidate verified.
# A retest that reproduces a fixed finding moves it back to verified, and is not a finding the loop found.
FINDING_MOVES = audit.FINDING_MOVES
VERIFIED = "finding_replayed"
# The one of them that ends no goal by itself: of a verified finding it says what already stands, and a finding it moved
# back had been shown fixed first, by an entry that ended the goal.
BACK = "finding_retest_reproduced"
# The one of them a person signs (findings.REJECTED): it moves its finding only when its statement verifies (_rejection_signed).
# The two of them a person signs, each with the kind of document its statement is signed as (findings.SIGNED_AS): one moves
# its finding only when its statement verifies (_rejection_signed).
REJECTED = "finding_rejected"
# knight verify's verdict kinds, and the block one on a business logic finding holds (findings.VERDICTS, findings.WORKFLOW_KIND).
VERDICTS, VARIANT = ("finding_replayed", "finding_dropped", "finding_replay_inconclusive"), "variant"
SIGNED_AS = {REJECTED: "reject", "finding_confirmed": "confirm"}
# A copy of scope.GOAL_SEVERITIES, ZAP's risk words, lowest first: the severity a `verified_finding` goal signs and
# the one the verifier writes into a `finding_replayed` entry are compared by their places here.
GOAL_SEVERITIES = ("informational", "low", "medium", "high")
# A copy of commit.GUARD_GRACE_SECONDS: how long past its call's hard deadline a guard still passes traffic.
GUARD_GRACE_SECONDS = 120
# A copy of records.OSINT_FACTS: the entry a lookup writes for the record of what it found, after its closing
# `osint_query` entries, which name no record. A lookup writes it only once it asked its source.
OSINT_FACTS = "osint_facts"
# A copy of consult.CALLS: the entry kinds of a model call, the advisor's, a tool's model pipe's and the quarantined
# reader's, which the scope's model_calls_max bounds together. The loop counts them by kind (model_calls) and reserves
# a run step's model calls at most, as the estimate child gives them, beside its calls, seconds and requests.
MODEL_CALLS = ("advisor_call", "model_pipe_call", "reader_call")
# The one of them a turn's reserve holds: its run step's model pipe (model_calls_spent).
PIPE_CALL = MODEL_CALLS[1]
# Copies of rules/steer.py's CANARY_LANE, CANARY_TOOL, PLANT_PROFILE, REMOVE_PROFILE and CALL_ID, and of the words
# parse.CANARY_PLANT_DONE gives a remove that did what it was asked: what plants_in_place and plants_unconfirmed read
# of a canary plant and its remove in a call entry. Only REMOVED takes a plant out; GONE, a 404 or a 410, removes no
# plant (report.Plant), so the plant stays in place and is counted as unconfirmed too.
CANARY_LANE, CANARY_TOOL = "ai", "canary-plant"
PLANT_PROFILE, REMOVE_PROFILE = "plant", "remove"
REMOVED_WORDS = ("removed", "gone")
REMOVED, GONE = REMOVED_WORDS
PLANT_CALL_ID = re.compile(r"[0-9a-f]{32}")


class CampaignError(Exception):
    """The chain holds a loop entry the ledger cannot count, so nothing more may be spent on its word."""


def most_seconds(timeout: int) -> int:
    """The most one call with this timeout can be charged: the longest span from its call start to its hard deadline
    (commit.hard_deadline), which is what is left of its budget at the commit (all of CALL_BUDGET_SECONDS at most),
    its timeout and its grace, and on top of it GUARD_GRACE_SECONDS, which any call may be charged up to and a call
    whose tool may still run is charged whole (_call_seconds). A reserve's `seconds` is the sum of this over its calls, so the budget check and the charge count
    in one unit, no charge passes the reserve held for it and a signed limit is never passed."""
    return CALL_BUDGET_SECONDS + timeout + TOOL_GRACE_SECONDS + GUARD_GRACE_SECONDS


# The shortest timeout, in seconds, the supervisor reads from a child for one call: a job of the estimate child
# (estimate_jobs) or a replay call of the verify dry run (verify_groups). A reserve counts each call at most_seconds
# of the timeout a child printed, while the call is charged up to its own span, so a shorter timeout than the call's
# would reserve too little. The floor is the shortest `timeout_seconds` of the shipped catalog: profiles web
# replay.send, ai canary-plant.plant and ai canary-plant.remove give 60, and no profile gives less
# (tests/test_campaign_turn.py holds it to the catalog). The scope signs no timeout of a call's own.
TIMEOUT_FLOOR_SECONDS = 60


def _data(entry: dict[str, Any]) -> dict[str, Any]:
    data = entry.get("data")
    return data if isinstance(data, dict) else {}


def _under(entry: dict[str, Any], run_ids: set[str]) -> bool:
    """Whether the entry's data names one of these run ids. A run id that is no text names none."""
    run_id = _data(entry).get("run_id")
    return isinstance(run_id, str) and run_id in run_ids


def _moment(text: Any) -> datetime | None:
    """An aware moment from the text Knight writes for a time, with a trailing Z or an offset, or None."""
    if not isinstance(text, str):
        return None
    try:
        at = datetime.fromisoformat(text)
    except ValueError:
        return None
    return at if at.tzinfo is not None else None


@dataclass
class Turn:
    """One turn as the chain holds it: its `loop_turn` entry, the reserves written for it and its `loop_turn_end`, if any."""

    entry: dict[str, Any]
    reserves: list[dict[str, Any]] = field(default_factory=list)
    end: dict[str, Any] | None = None

    @property
    def name(self) -> tuple[Any, Any]:
        return _data(self.entry).get("loop"), _data(self.entry).get("turn")

    @property
    def run_id(self) -> str | None:
        """The run id of the turn's run step, which its `loop_turn` names."""
        run_id = _data(self.entry).get("run_id")
        return run_id if isinstance(run_id, str) else None

    @property
    def run_ids(self) -> set[str]:
        """The run ids the turn's entry and its reserves name: its run step's and its verify step's."""
        named = [_data(e).get("run_id") for e in (self.entry, *self.reserves)]
        return {i for i in named if isinstance(i, str)}

    @property
    def counted_again(self) -> bool:
        """Whether the turn is counted from the chain alone, its unspent reserve given back: it closed with one of
        the outcomes in CLOSED. Any other turn counts its reserve or what the chain holds for it, whichever is more:
        an open one, one a crash closed, and one whose end holds an outcome this module does not know or none at all,
        so a new or misspelled outcome fails toward spending."""
        if self.end is None:
            return False
        outcome = _data(self.end).get("outcome")
        return isinstance(outcome, str) and outcome in CLOSED


def turns(entries: list[dict[str, Any]]) -> list[Turn]:
    """Every turn of every loop in the chain, oldest first.

    A reserve and a turn end belong to the newest open turn of their loop and number. One that names no open turn is
    an entry no loop writes, and CampaignError says so, since a reserve nobody can place is spend nobody can count.
    """
    found: list[Turn] = []
    for e in entries:
        kind = e.get("kind")
        if kind == TURN:
            found.append(Turn(e))
        elif kind in (RESERVE, TURN_END):
            named = (_data(e).get("loop"), _data(e).get("turn"))
            still_open = [t for t in found if t.name == named and t.end is None]
            if not still_open:
                raise CampaignError(f"audit entry {e.get('seq')} ({kind}) names a turn the chain holds no open loop_turn for, so the loop's spend cannot be counted")
            if kind == RESERVE:
                still_open[-1].reserves.append(e)
            else:
                still_open[-1].end = e
    return found


@dataclass(frozen=True)
class Loop:
    """The newest loop in a chain: its id, its `loop_started` entry, its state, the entry its stop checks read from
    (`loop_started`, or the newest `loop_resumed` that answered more than knight pause), its turns, and the
    `loop_paused` entry that holds it, None while nothing does."""

    id: str
    started: dict[str, Any]
    state: str
    since: int
    turns: tuple[Turn, ...]
    held_by: int | None = None

    @property
    def run_ids(self) -> set[str]:
        return {i for t in self.turns for i in t.run_ids}

    @property
    def open_turn(self) -> Turn | None:
        return self.turns[-1] if self.turns and self.turns[-1].end is None else None


def loop(entries: list[dict[str, Any]]) -> Loop | None:
    """The newest loop the chain holds, or None when it holds none.

    A loop is `stopped` once its `loop_stopped` is written and nothing after that changes it; otherwise it is `paused`
    after a `loop_paused` no `loop_resumed` follows, and `running` if not.

    A resume of the loop's own hold (`reason` OPERATOR_PAUSE) leaves `since` where it was: the pause may have come in the
    middle of a turn, and what went wrong in that turn, or in the one before, still counts toward every stop as if nobody
    had paused. Nothing old is held against the loop by that: each stop that stood was asked under the chain lock before
    that resume was written. Any other resume is a person's fresh start and moves it.
    """
    started = None
    for e in entries:
        if e.get("kind") == STARTED and isinstance(_data(e).get("loop"), str):
            started = e
    if started is None:
        return None
    name = _data(started)["loop"]
    state, since, held_by = RUNNING, started["seq"], None
    for e in entries:
        if e["seq"] <= started["seq"] or _data(e).get("loop") != name or state == ENDED:
            continue
        if e.get("kind") == STOPPED:
            state = ENDED
        elif e.get("kind") == PAUSED:
            state, held_by = HELD, e["seq"]
        elif e.get("kind") == RESUMED:
            state, held_by = RUNNING, None
            if _data(e).get("reason") != OPERATOR_PAUSE:
                since = e["seq"]
    return Loop(name, started, state, since, tuple(t for t in turns(entries) if t.name[0] == name and t.entry["seq"] > started["seq"]), held_by)


@dataclass(frozen=True)
class Spent:
    """What every loop of an engagement has spent. `floor` says the request figure is a floor: a profile behind it
    declares only the least it sends."""

    turns: int = 0
    calls: int = 0
    seconds: float = 0.0
    requests: int = 0
    floor: bool = False


def _figure(entry: dict[str, Any], key: str) -> int:
    """A reserve's figure, a whole number of 0 or more, or CampaignError: a reserve that cannot be read charges nothing
    it can be held to."""
    value = _data(entry).get(key)
    if type(value) is not int or value < 0:
        raise CampaignError(f"audit entry {entry.get('seq')} ({entry.get('kind')}) holds no whole number of 0 or more under {key!r}, so the loop's spend cannot be counted")
    return value


def _call_seconds(entry: dict[str, Any], starts: dict[int, dict[str, Any]]) -> float | None:
    """The tool seconds one call is charged, by the entry calls_of gives for it, or None when they cannot be read; its
    turn then counts its seconds at the reserve or at what was read, whichever is more.

    A closing entry that names no call start is charged nothing: its tool never started. A call that reached its
    commit is charged the time from its `call_started` entry to its closing entry, both read from the chain,
    and never more than the span from the start to the hard deadline the start recorded and
    GUARD_GRACE_SECONDS on top, whatever the closing entry's status: the call's guard passes its traffic for that
    grace after the deadline, and a runner stalled past the deadline, or `knight reconcile` closing a call whose
    runner was gone, may write the closing entry inside it. It is
    charged that span and that grace when the closing entry's time cannot be read and when that time is before the
    start (fail toward spending), and when nothing closes it yet or its closing entry says a
    container of the call may still run (`unstopped`), since its tool may outlive the deadline.
    Only a closing entry with no `unstopped` at all, or with a plain false there, says the kill was confirmed: any
    other value is read as not stopped.
    With no start time or no deadline that can be read there is no span to hold a charge to, and the answer is None.
    No figure an entry holds about its own seconds is read.
    """
    data = _data(entry)
    begun = entry.get("kind") == audit.CALL_STARTED
    if not begun and type(data.get("start_entry")) is not int:
        return 0.0
    start = entry if begun else starts.get(data["start_entry"], {})
    began, deadline = _moment(start.get("time")), _moment(_data(start).get("deadline"))
    if began is None or deadline is None or deadline < began:
        return None
    most = (deadline - began).total_seconds()
    held_to = most + GUARD_GRACE_SECONDS
    if begun or data.get("unstopped", False) is not False:
        return held_to
    # Whatever its status: a runner stalled past the deadline may close its call late, and the guard passed traffic
    # until the grace ran out, so the charge may run that far and no further.
    ended = _moment(entry.get("time"))
    if ended is None or ended < began:
        return held_to
    return min((ended - began).total_seconds(), held_to)


def step_calls(entries: list[dict[str, Any]], after: int, run_id: str) -> int:
    """How many calls the chain holds under one step's run id, written after its turn's `loop_turn` entry `after`,
    counted as calls_of counts them. A step that made more than its reserve's `calls` was not bounded by it."""
    return len(calls_of(entries, Turn({"seq": after, "data": {"run_id": run_id}})))


def calls_of(entries: list[dict[str, Any]], turn: Turn) -> list[dict[str, Any]]:
    """One entry for each call or lookup under one of the turn's run ids, written after its `loop_turn`, in the
    chain's order: the entry that closes it, or its `call_started` entry while none does.

    A lookup writes one `osint_query` entry per question it asked, each naming the one call start the lookup
    committed, so the entries that name one start are one call. The one that stands for it is the one _call_seconds
    charges most, so the call ends at its latest answer, and one answer that cannot be timed is not hidden by another.
    A closing entry that names no start, a refusal before any commit, is a call of its own, whatever another entry
    names as its start. A call start that no closing entry of the turn names is a call too: its tool started, and its runner may have been killed before it
    wrote the outcome, so leaving it out would give the turn's reserve back while the tool may still run.
    """
    ids, starts = turn.run_ids, {e["seq"]: e for e in entries if e.get("kind") == audit.CALL_STARTED}
    closing: dict[int, dict[str, Any]] = {}
    found = []
    for e in entries:
        if e["seq"] <= turn.entry["seq"] or not _under(e, ids):
            continue
        if e.get("kind") == audit.CALL_STARTED:
            found.append(e)
        elif e.get("kind") in CALL_KINDS:
            start = _data(e).get("start_entry")
            if type(start) is not int:
                found.append(e)
            # The entries of one start share its span, so their charges are all figures or all None, and None reads
            # as nothing here: the first entry then stands, and the call is unreadable whichever stands.
            elif start not in closing or (_call_seconds(e, starts) or 0.0) > (_call_seconds(closing[start], starts) or 0.0):
                closing[start] = e
    # Only a call start gives way to the entry that closes it. A closing entry of its own, a refusal that names no
    # start, stays a call even when another entry names its number as a start: that entry points at no call start.
    still_open = [e for e in found if e.get("kind") != audit.CALL_STARTED or e["seq"] not in closing]
    return sorted([*still_open, *closing.values()], key=lambda e: e["seq"])


def spent(entries: list[dict[str, Any]]) -> Spent:
    """What the loops of this chain have spent, counted from the chain alone (the module's words say how)."""
    starts = {e["seq"]: e for e in entries if e.get("kind") == audit.CALL_STARTED}
    every = turns(entries)
    calls, seconds, requests, floor = 0, 0.0, 0, False
    for turn in every:
        reserved_calls = sum(_figure(r, "calls") for r in turn.reserves)
        reserved_seconds = sum(_figure(r, "seconds") for r in turn.reserves)
        requests += sum(_figure(r, "requests") for r in turn.reserves)
        floor = floor or any(_data(r).get("requests_bound") != CAP for r in turn.reserves)
        made = calls_of(entries, turn)
        charges = [_call_seconds(e, starts) for e in made]
        read = sum(c for c in charges if c is not None)
        # Fail toward spending. A turn gives its seconds reserve back only when it closed, with an outcome in CLOSED,
        # and every call's seconds were read: an open turn, one a crash closed, one whose end holds another outcome
        # and one with a call nobody can read count the seconds reserve or what was read, whichever is more. The
        # calls reserve is given back by any turn that closed with an outcome in CLOSED, since its calls can always
        # be counted.
        calls += len(made) if turn.counted_again else max(reserved_calls, len(made))
        seconds += read if turn.counted_again and None not in charges else max(reserved_seconds, read)
    return Spent(len(every), calls, seconds, requests, floor)


def model_calls_spent(entries: list[dict[str, Any]]) -> int:
    """The model calls this chain counts against limits.model_calls_max: every entry of a kind in MODEL_CALLS, as
    consult counts them, and for each turn not counted again (Turn.counted_again) the model calls its reserves hold
    that its own calls have not made yet, so two turns cannot both reserve the last ones.

    A turn's own model calls are the PIPE_CALL entries after its `loop_turn` whose `call_id` is the call id of a
    `call_started` entry after it under one of the turn's run ids: a reserve holds what the turn's model pipe may make,
    and a reader_call under the same call id is knight read's, which the total counts once and the reserve never held.
    A reserve with no `model_calls` reserved none; one
    whose figure is no whole number of 0 or more is CampaignError, as spent reads the other figures."""
    total = sum(1 for e in entries if e.get("kind") in MODEL_CALLS)
    for turn in turns(entries):
        reserved = sum(_figure(r, "model_calls") for r in turn.reserves if "model_calls" in _data(r))
        if turn.counted_again or not reserved:
            continue
        after = turn.entry["seq"]
        ids = {_data(e).get("call_id") for e in entries if e["seq"] > after and e.get("kind") == audit.CALL_STARTED and _under(e, turn.run_ids)}
        made = sum(1 for e in entries if e["seq"] > after and e.get("kind") == PIPE_CALL and isinstance(_data(e).get("call_id"), str) and _data(e)["call_id"] in ids)
        total += max(0, reserved - made)
    return total


def budget_problem(entries: list[dict[str, Any]], limits: Mapping[str, int], *, turns: int = 0, calls: int = 0, seconds: float = 0, requests: int = 0,
                   model_calls: int = 0) -> str | None:
    """Why spending this much more would pass a signed loop limit, or None when every limit holds it.

    `limits` is what scope.loop_limits gives for the verified scope. Given to audit.append as the `check` of a
    `loop_turn` or a `loop_reserve`, it reads the chain under the write lock, so two reserves cannot both pass a
    limit: the second one counts the first.

    Limits that cannot be read hold nothing, so they raise CampaignError, the refusal a caller of this check must
    catch in any case since spent raises it, before the chain is counted: `limits` that is no mapping, as scope.loop_limits gives None for a scope
    with no campaign block, and a budget that is missing or no whole number.

    `model_calls_max`, when `limits` holds it, bounds the chain's model calls (model_calls_spent) and the `model_calls`
    more, after the four loop budgets; with none, model calls hold nothing here, as consult reads the same limits.
    """
    if not isinstance(limits, Mapping):
        raise CampaignError("the budget check was handed no mapping of the loop limits, so nothing more may be spent on its word")
    for name in (*LIMITS.values(), *(("model_calls_max",) if "model_calls_max" in limits else ())):
        if type(limits.get(name)) is not int:
            raise CampaignError(f"the budget check was handed no whole number under {name}, so nothing more may be spent on its word")
    had = spent(entries)
    for word, used, more in (("turns", had.turns, turns), ("calls", had.calls, calls), ("seconds", had.seconds, seconds), ("requests", had.requests, requests)):
        limit = limits[LIMITS[word]]
        if used + more > limit:
            return f"limits.{LIMITS[word]} is {limit}: {used} spent and {more} more would pass it"
    if "model_calls_max" in limits:
        limit, used = limits["model_calls_max"], model_calls_spent(entries)
        if used + model_calls > limit:
            return f"limits.model_calls_max is {limit}: {used} spent and {model_calls} more would pass it"
    return None


def _plants(entries: list[dict[str, Any]]) -> tuple[dict[str, Any], dict[str, Any]]:
    """The canary plants of this chain no remove took out (in place), by plant call id with its endpoint id in the
    chain's order, and those of them a remove the target answered GONE named (unconfirmed), in the order of those
    removes.

    A plant is a `call` entry of lane CANARY_LANE, tool CANARY_TOOL and profile PLANT_PROFILE with a `plants` mapping,
    a whole number `start_entry` and a call id of 32 lower hex digits, whatever its status: knight run gives a call
    entry its pairing field only once the plant started, and a plant that wrote its document and then failed, cut by
    its deadline or refused by the parser, may have left the document (run.started_plant counts it the same way). A
    later `call` entry with status done of the remove profile whose `removes` names that call id takes it out only when
    its status is REMOVED. One whose status is GONE leaves it in place and marks it unconfirmed too: a 404 or a 410 says
    only that the target did not show the document. Nothing but these entries of the chain is read."""
    def canary(e: dict[str, Any], profile: str, key: str) -> dict[str, Any] | None:
        data = _data(e)
        same = (e.get("kind") == "call" and data.get("lane") == CANARY_LANE and data.get("tool") == CANARY_TOOL
                and data.get("profile") == profile and isinstance(data.get(key), dict))
        return data if same else None

    found: dict[str, Any] = {}
    gone: dict[str, Any] = {}
    for e in entries:
        plant, remove = canary(e, PLANT_PROFILE, "plants"), canary(e, REMOVE_PROFILE, "removes")
        if plant is not None and type(plant.get("start_entry")) is int and isinstance(plant.get("call_id"), str) and PLANT_CALL_ID.fullmatch(plant["call_id"]):
            found.setdefault(plant["call_id"], plant["plants"].get("endpoint"))
        elif remove is not None and remove.get("status") == "done" and isinstance(remove["removes"].get("call_id"), str):
            named, word = remove["removes"]["call_id"], remove["removes"].get("status")
            if word == REMOVED:
                found.pop(named, None)
                gone.pop(named, None)
            elif word == GONE and named in found:
                gone.setdefault(named, found[named])
    return found, gone


def plants_in_place(entries: list[dict[str, Any]]) -> list[tuple[str, Any]]:
    """The canary plants still on a target in this chain, as (plant call id, endpoint id) in the chain's order: every
    started plant no remove answered REMOVED (_plants)."""
    return list(_plants(entries)[0].items())


def plants_unconfirmed(entries: list[dict[str, Any]]) -> list[tuple[str, Any]]:
    """The plants in place a remove the target answered GONE (a 404 or a 410) named, as (plant call id, endpoint id)
    in the order of those removes: a subset of plants_in_place, whose document may still be there (_plants)."""
    return list(_plants(entries)[1].items())


def answered(entries: list[dict[str, Any]], public_key: Path | None, *, verified_scope: dict[str, Any] | None = None) -> dict[int, list[dict[str, Any]]]:
    """Each pause entry that an acknowledgement signed with the operator's key names, by its entry number, with every
    such acknowledgement, oldest first.

    audit.paused judges each one, so an acknowledgement counts here exactly when it would lift the pause for the run
    id it names, and for that run id alone: a pause that names several run ids takes one acknowledgement per run id
    (audit.acknowledge signs for one), and `unanswered` and `refusals` hold it unanswered until each has its own.
    Without the operator's key none counts, nor without the passkey `verified_scope`, the scope in force, asks for.

    Each pause and acknowledgement is judged as a pair of entries, by the place of the whole chain `entries`
    (`audit.place_for`), so the chain's signer_pair entry decides what counts as it does for audit.paused; when that
    entry does not hold, none counts.
    """
    place = audit.place_for(entries, public_key)
    key = public_key if place is not None else None
    by_seq = {e["seq"]: e for e in entries}
    found: dict[int, list[dict[str, Any]]] = {}
    for ack in entries:
        named, run_id = _data(ack).get("pause_entry"), _data(ack).get("run_id")
        if ack.get("kind") != audit.ACKNOWLEDGED or not isinstance(named, dict) or type(named.get("seq")) is not int or not isinstance(run_id, str):
            continue
        pause = by_seq.get(named["seq"])
        # The entry it names must be a pause that names this run id: audit.paused answers None for one that is not,
        # which would read as answered.
        if pause is None or audit.paused([pause], run_id, None) is not pause:
            continue
        if audit.paused([pause, ack], run_id, key, place, verified_scope=verified_scope) is None:
            found.setdefault(pause["seq"], []).append(ack)
    return found


def unanswered(entries: list[dict[str, Any]], public_key: Path | None, *, verified_scope: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Every pause entry in the engagement that still holds a run id, whatever run id it names: a pause under an old
    run id stops a turn under a new one.

    A pause is answered only when every run id it names is answered, and audit.paused is
    the judge of each: while it would still hold one of the pause's run ids, the pause is here. So the ledger is
    never looser than audit.paused, and never stricter either, since a pause that a newer, answered pause of the same
    run id replaced holds nothing. A pause that names no run id can be answered by nobody and is always here.
    """
    held: dict[str, bool] = {}
    found = []
    for e in entries:
        if e.get("kind") not in audit.PAUSES:
            continue
        ids = audit._paused_ids(e)
        for run_id in ids:
            if run_id not in held:
                held[run_id] = audit.paused(entries, run_id, public_key, verified_scope=verified_scope) is not None
        if not ids or any(held[run_id] for run_id in ids):
            found.append(e)
    return found


def refusals(entries: list[dict[str, Any]], public_key: Path | None, *, verified_scope: dict[str, Any] | None = None) -> int:
    """How many refusals counted_refusals finds."""
    return len(counted_refusals(entries, public_key, verified_scope=verified_scope))


def counted_refusals(entries: list[dict[str, Any]], public_key: Path | None, *, verified_scope: dict[str, Any] | None = None) -> list[int]:
    """The entry numbers of the refusals the run credential counts (failure.counted) across every run id of the
    newest loop, since it started or since a pause that names one of its run ids was last answered whole; none when
    no loop exists.

    The count restarts at a signed acknowledgement of such a pause only when, as that acknowledgement lands,
    audit.paused holds none of the run ids the pause names. So `unanswered` and this count
    have one judge: an acknowledgement that leaves a run id of its pause held restarts nothing, and one that frees
    the last of them does, whichever pause last held it. A new run id each turn starts no new count, so a target
    cannot spend two refusals a turn for as long as the loop runs.
    """
    current = loop(entries)
    if current is None:
        return []
    ids, by_seq = current.run_ids, {e["seq"]: e for e in entries}
    # Each slice is judged by the place of the whole chain, which a slice may not reach.
    place = audit.place_for(entries, public_key)
    key = public_key if place is not None else None
    lifts = {ack["seq"]: seq for seq, acks in answered(entries, public_key, verified_scope=verified_scope).items() for ack in acks}
    floor = current.started["seq"]
    for at, e in enumerate(entries):
        if e["seq"] not in lifts:
            continue
        named = audit._paused_ids(by_seq[lifts[e["seq"]]])
        if set(named) & ids and all(audit.paused(entries[: at + 1], run_id, key, place, verified_scope=verified_scope) is None for run_id in named):
            floor = max(floor, e["seq"])
    return [e["seq"] for e in entries if e["seq"] > floor and e.get("kind") in CALL_KINDS and _under(e, ids) and failure.counted(_data(e))]


def halts(entries: list[dict[str, Any]], since: int) -> list[dict[str, Any]]:
    """Every `halt` entry and every `resume` entry after entry `since` (Loop.since), in the chain's order.

    A halt lifted before the loop's next check is still here. So is one the chain never recorded: a halt whose entry
    could not be written leaves only its file, and its lift by an older Knight was a `resume` that names none. A
    resume means a halt stood, so each one after `since` is reported, whichever halt it lifted.
    """
    return [e for e in entries if e.get("kind") in (HALT, LIFT) and e["seq"] > since]


def clock_problem(entries: list[dict[str, Any]], now: datetime) -> str | None:
    """Why the clock cannot be trusted against the chain, or None: `now` is earlier than the latest time an entry
    holds, an entry holds no time that can be read, or `now` itself is no time with a zone. That last one is a
    caller's mistake, and it is answered as a problem and never raised, even for an empty chain, so a check that
    could not run is never read as a check that passed."""
    if not isinstance(now, datetime):
        return f"the clock was read as {now!r}, which is no time, so it cannot be checked against the chain"
    if now.utcoffset() is None:
        return f"the clock was read as {now.isoformat()}, a time with no zone, so it cannot be checked against the chain"
    latest = None
    for e in entries:
        at = _moment(e.get("time"))
        if at is None:
            return f"audit entry {e.get('seq')} holds no time that can be read, so the clock cannot be checked against the chain"
        if latest is None or at > latest[0]:
            latest = (at, e)
    if latest is not None and now < latest[0]:
        return (f"the clock reads {now.isoformat()}, earlier than audit entry {latest[1].get('seq')}, written at {latest[1].get('time')}; "
                "the loop takes no step while the clock is behind its own record")
    return None


def _jobs(plan: dict[str, Any]) -> list[str]:
    """The jobs a plan entry proposes, by their keys, whatever their order."""
    candidates = _data(plan).get("candidates")
    return sorted(json.dumps(c.get("key") if isinstance(c, dict) else None, sort_keys=True) for c in (candidates if isinstance(candidates, list) else []))


def progress(entries: list[dict[str, Any]], turn: Turn) -> bool:
    """Whether a turn moved the engagement on: a call of its run step finished as done, a verdict of its run ids moved
    a finding (PROGRESS_VERDICTS), or the plan made in it for its rule set proposes other jobs than the plan before it
    for that rule set did.

    Counted from the chain and never from the turn end's own word. A replay call of the verify step is no progress by
    finishing: its tool ends as done whatever the verdict, and an inconclusive verdict moves nothing. A rule set's
    first plan has none before it to differ from, so it is progress only by its calls and verdicts.
    """
    ids, first = turn.run_ids, turn.entry["seq"]
    run_step = {i for i in (turn.run_id,) if i is not None}
    last = turn.end["seq"] if turn.end is not None else math.inf
    rules = _data(turn.entry).get("rules")
    before = mine = None
    for e in entries:
        kind, data = e.get("kind"), _data(e)
        if e["seq"] > first and ((kind in CALL_KINDS and data.get("status") == "done" and _under(e, run_step)) or (kind in PROGRESS_VERDICTS and _under(e, ids))):
            return True
        if kind == PLAN and data.get("rules") == rules:
            if e["seq"] < first:
                before = e
            elif e["seq"] < last:
                mine = e
    return before is not None and mine is not None and _jobs(before) != _jobs(mine)


def idle_turns(entries: list[dict[str, Any]]) -> int:
    """How many closed turns in a row, counted back from the newest loop's last closed one, made no progress. A turn a
    pause cut short (`held`) and that made none is passed over: a person held it, so it says nothing of the engagement."""
    current = loop(entries)
    count = 0
    for turn in reversed(current.turns if current is not None else ()):
        if turn.end is None:
            continue
        if progress(entries, turn):
            break
        count += _data(turn.end).get("held") is not True
    return count


@dataclass(frozen=True)
class Goal:
    """What a goal check found in the chain: `reason`, one of EXHAUSTED, GAPS and FOUND; `entries`, the numbers of the
    entries that prove it, the plan entries of the pass or the verdicts; `gaps`, for GAPS, how many rows the `skipped`
    lists of the pass's plans hold, how many targets they name under `silent` or `part_swept` and how many ports under `passed_over`."""

    reason: str
    entries: tuple[int, ...]
    gaps: int = 0


def _left_a_fact(entry: dict[str, Any], starts: dict[int, dict[str, Any]]) -> bool:
    """Whether an entry says a call or a lookup may have left a fact: a closing entry of a call (CALL_KINDS) whose
    call started, as the `call_started` entry it names on the chain shows, and that names a record, whatever its
    status, since a failed or a killed call's vouched record is read too; or the
    `osint_facts` entry of a lookup, which names the record of what it found (a lookup's closing `osint_query`
    entries name none), and which a lookup writes only once it asked its source. A call the gate refused before it
    started left no fact, whatever record its entry names, so a refusal every turn cannot hold a pass open."""
    data = _data(entry)
    if entry.get("kind") == OSINT_FACTS:
        return data.get("record") is not None
    start = data.get("start_entry")
    return entry.get("kind") in CALL_KINDS and type(start) is int and start in starts and data.get("record") is not None


def rules_exhausted(entries: list[dict[str, Any]], *, public_key: Path | None = None, verified_scope: dict[str, Any] | None = None) -> Goal | None:
    """Whether one full pass over the newest loop's rule sets planned nothing, or None when the chain does not show it.

    The pass is the loop's newest turns since it started or was last resumed, one for each rule set its `loop_started`
    names, every one of them closed. Each turn's plan is the newest `plan` entry for its rule set, made under the
    scope the loop started under (`scope_sha256`), written between its `loop_turn` and its `loop_turn_end`, and it
    must hold no candidate and no rank under `needs_signature`: a rank that waits for a signature is work left,
    never an exhausted rule. A plan a person made beside the loop under another scope is not the loop's plan. When a
    plan of the pass holds rows under `skipped`, capped jobs and the scope's own exclusions among them, the answer is
    GAPS with the count of those rows, each plan's counted, and never the plain EXHAUSTED. So it is when a plan of the
    pass names a target under `silent`, one a finished port sweep found nothing open on (decision.silent_targets): no rule
    plans more work for it, and nothing shows it was up; or one under `part_swept`, which answered and whose wider sweep
    left ports untried (decision.part_swept). Each such target counts once, whichever plans name it. And so
    does each port a plan names under `passed_over`, one a finished service scan ended on and no rule took (decision.passed_over).

    None is the answer for everything else: no loop, rule sets or a scope hash that cannot be read, a pass that is
    short, holds an open turn or a rule set twice, a turn that left no plan entry, as after a plan child that failed,
    and a plan entry whose three lists are not lists, or whose `silent`, `part_swept` or `passed_over`, when it holds one, is no list of names or of ports. So the answer is None for as long as the newest turn is open:
    the check has something to say only between a turn's end and the next `loop_turn`. A turn before the newest
    `loop_resumed` that moved the loop's mark (Loop.since) is no part of a pass, since what a person did before that
    resume may have changed what its rule set would plan. A call or a lookup that started and names a record, whatever its status (_left_a_fact), or an entry
    that moves a finding, written after the first plan of the pass reopens it, whoever wrote it, a finding rejection
    only when its statement verifies with the operator's pair in `public_key` (_rejection_signed; with no key none
    does), as the goal child reads it: a rule set that planned before that fact landed has not planned since. The
    loop then makes one more pass, which the budgets bound. A call the gate
    refused before it started reopens nothing. A replay call that finished reopens it whatever its verdict was, an
    inconclusive one too; the verify step leaves a finding out after INCONCLUSIVE_TIMES inconclusive verdicts but for ASKS_ON's, so one
    that stays inconclusive stops holding the pass open.
    """
    plans = _pass(entries)
    if plans is None:
        return None
    gaps = 0
    unfinished: set[str] = set()
    over: set[tuple[str, int]] = set()
    for made in plans:
        # A plan with no such target, and one recorded before this was read, names none.
        for key in ("silent", "part_swept"):
            targets = _data(made).get(key, [])
            if not isinstance(targets, list) or any(not isinstance(target, str) for target in targets):
                return None
            unfinished.update(targets)
        ports = _passed_over(_data(made).get("passed_over", []))
        if ports is None:
            return None
        over |= ports
        candidates, waiting, skipped = (_data(made).get(key) for key in ("candidates", "needs_signature", "skipped"))
        if not isinstance(candidates, list) or not isinstance(waiting, list) or not isinstance(skipped, list) or candidates or waiting:
            return None
        gaps += len(skipped)
    gaps += len(unfinished) + len(over)
    if _reopened(entries, plans[0]["seq"], _rejection_signed(entries, public_key, verified_scope)):
        return None
    return Goal(GAPS if gaps else EXHAUSTED, tuple(p["seq"] for p in plans), gaps)


def _passed_over(rows: Any) -> set[tuple[str, int]] | None:
    """Each target and port a plan entry's `passed_over` list names, or None when the list is not one decision.record_plan writes."""
    if not isinstance(rows, list):
        return None
    out: set[tuple[str, int]] = set()
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"target", "ports"} or not isinstance(row["target"], str) or not isinstance(row["ports"], list):
            return None
        if any(type(p) is not int for p in row["ports"]):
            return None
        out |= {(row["target"], p) for p in row["ports"]}
    return out


def _pass(entries: list[dict[str, Any]]) -> list[dict[str, Any]] | None:
    """The plan entries of the newest loop's newest full pass over its rule sets, one for each turn of the pass, in
    its order; or None when the chain holds no such pass (rules_exhausted says which pass and which plan)."""
    current = loop(entries)
    if current is None:
        return None
    named, signed = _data(current.started).get("rule_sets"), _data(current.started).get("scope_sha256")
    if not isinstance(signed, str) or not isinstance(named, list) or not named or any(not isinstance(rules, str) for rules in named) or len(set(named)) != len(named):
        return None
    newest = [turn for turn in current.turns if turn.entry["seq"] > current.since][-len(named):]
    planned = [_data(turn.entry).get("rules") for turn in newest]
    # The rule sets are distinct, so turns that plan exactly those are as many as they are: a short pass fails here too.
    if any(not isinstance(rules, str) for rules in planned) or set(planned) != set(named):
        return None
    plans = []
    for turn in newest:
        if turn.end is None:
            return None
        rules = _data(turn.entry).get("rules")
        made = [e for e in entries if e.get("kind") == PLAN and turn.entry["seq"] < e["seq"] < turn.end["seq"]
                and _data(e).get("rules") == rules and _data(e).get("scope_sha256") == signed]
        if not made:
            return None
        plans.append(made[-1])
    return plans


def _reopened(entries: list[dict[str, Any]], first: int, signed: Callable[[dict[str, Any]], bool]) -> bool:
    """Whether a fact landed after entry `first`, the first plan of a pass, that reopens it (rules_exhausted). A finding
    rejection counts only when `signed` holds for it (_moves)."""
    starts = {e["seq"]: e for e in entries if e.get("kind") == audit.CALL_STARTED}
    return any(e["seq"] > first and (_moves(e, signed) or _left_a_fact(e, starts)) for e in entries)


def _rejection_signed(entries: list[dict[str, Any]], public_key: Path | None, verified_scope: dict[str, Any] | None = None) -> Callable[[dict[str, Any]], bool]:
    """A copy of findings._operator_signed, which this module may not import: whether a `finding_rejected` or a
    `finding_confirmed` entry's statement is signed by the operator as the document its kind is (SIGNED_AS), judged with the pair in `public_key` at the place
    `audit.place_for` gives for `entries`, the whole verified chain, by one who might (audit.borne_out). With no key, a key file that does not load, or no
    place, nothing is signed, so the supervisor counts a rejection exactly when the goal child does.
    tests/test_campaign_goal.py holds the two equal."""
    if public_key is None:
        return lambda entry: False
    try:
        pair = scope.public_pair(public_key)
    except Exception:  # noqa: BLE001 - loading the key, as in findings._operator_signed: without the operator's pair no rejection counts
        return lambda entry: False
    place = audit.place_for(entries, public_key)
    if place is None:
        return lambda entry: False

    # The findings of the one newer kind, as the chain alone names them: by a verdict on a variant call (findings.newer_kind).
    newer = {str(_data(e).get("finding")) for e in entries if e.get("kind") in VERDICTS and VARIANT in _data(e)}

    def signed(entry: dict[str, Any]) -> bool:
        if not audit.statement_signed(SIGNED_AS[entry["kind"]], entry, pair, place):
            return False
        if verified_scope is None:
            return entry["kind"] != "finding_confirmed" and (audit.carries_policy(entry) or entry["data"].get("finding") not in newer)
        return audit.borne_out(entry, place, verified_scope, entries, newer) is not None

    return signed


def _moves(entry: dict[str, Any], signed: Callable[[dict[str, Any]], bool]) -> bool:
    """Whether `entry` moves the finding it names: a kind of FINDING_MOVES, and for one a person signs a statement `signed` holds for."""
    kind = entry.get("kind")
    return kind in FINDING_MOVES and (kind not in SIGNED_AS or signed(entry))


def waiting_only(entries: list[dict[str, Any]], *, public_key: Path | None = None,
                 verified_scope: dict[str, Any] | None = None) -> list[dict[str, Any]] | None:
    """The plan entries of the newest full pass (_pass) when only ranks that wait for a signature are left in it:
    every candidate of each plan is a rank its `needs_signature` lists, one plan at least lists one, and no fact
    reopened the pass since its first plan, a rejection read with `public_key` as rules_exhausted reads it. None
    otherwise. A rank that waits is never submitted, so a pass like this is all the loop can do until a person signs
    those ranks and runs them (the decision record, point 7)."""
    plans = _pass(entries)
    if plans is None:
        return None
    for made in plans:
        candidates, waiting = _data(made).get("candidates"), _data(made).get("needs_signature")
        if not isinstance(candidates, list) or not isinstance(waiting, list) or any(not isinstance(c, dict) or c.get("rank") not in waiting for c in candidates):
            return None
    if not any(_data(made)["needs_signature"] for made in plans) or _reopened(entries, plans[0]["seq"], _rejection_signed(entries, public_key, verified_scope)):
        return None
    return plans


def verified_finding(entries: list[dict[str, Any]], said: Any, severity: Any, *, public_key: Path | None = None,
                     verified_scope: dict[str, Any] | None = None) -> Goal | None:
    """Whether the chain itself holds what the goal child said, at or above the signed `severity`, or None: a child's
    word alone reaches no goal.

    `said` is the one object the goal child prints (findings.goal_check): `met`, the finding ids under `findings` and,
    beside each, the number of its verdict entry under `entries`. The goal is reached only when `met` is true, the two
    lists are lists of one length that name at least one finding, each finding and each entry number once, and for
    every pair the chain read here holds that entry number as a `finding_replayed` entry, written after the newest
    loop's `loop_started`, that names that finding, with no later entry that moves the same finding (FINDING_MOVES
    but BACK, which follows one of the others whenever it moves a finding):
    a drop or a signed rejection after it means the chain no longer holds the finding verified, whatever the child
    read. A rejection is signed only when its statement verifies with the operator's pair in `public_key`
    (_rejection_signed; with no key none is), the test the goal child reads it by. One pair that fails reaches
    nothing, and so does a word that names a finding or an entry twice, which the child never prints.

    `severity` is the scope's signed `campaign.goal.severity_at_least`, which the caller takes from the scope it
    verified. The child's word is not trusted for it: the verifier writes the finding's scale and risk word into the
    `finding_replayed` entry (verifier._severity), and each entry named must hold ZAP's scale and a risk word at or
    above the signed one in GOAL_SEVERITIES. An entry that holds no severity, as one written before the verifier
    recorded it or for a finding on another scale, meets no severity goal, and a signed severity that is none of the
    four words reaches nothing. So what the chain proves is that each finding
    named was verified after the loop started, at that severity or above, and still is.

    The start counts and not the newest resume: a finding verified before a pause is verified after the start.
    """
    current = loop(entries)
    if current is None or not isinstance(said, dict) or said.get("met") is not True:
        return None
    if not isinstance(severity, str) or severity not in GOAL_SEVERITIES:
        return None
    floor = GOAL_SEVERITIES.index(severity)
    ids, numbers = said.get("findings"), said.get("entries")
    if not isinstance(ids, list) or not isinstance(numbers, list) or not ids or len(ids) != len(numbers):
        return None
    if any(not isinstance(finding, str) for finding in ids) or any(type(number) is not int for number in numbers):
        return None
    # A finding named twice is refused here. An entry number named twice under two findings needs no check of its
    # own: one entry names one finding, so one of the two pairs fails below.
    if len(set(ids)) != len(ids):
        return None
    # One pass over the chain: each entry by its number, and for each finding the number of the newest entry that
    # moves it, so a long word costs no more than its length.
    by_seq: dict[Any, dict[str, Any]] = {}
    moved: dict[str, int] = {}
    signed = _rejection_signed(entries, public_key, verified_scope)
    for e in entries:
        by_seq[e["seq"]] = e
        named = _data(e).get("finding")
        if isinstance(named, str) and _moves(e, signed) and e.get("kind") != BACK:
            moved[named] = max(e["seq"], moved.get(named, e["seq"]))
    for at, finding in enumerate(ids):
        number = numbers[at]
        entry = by_seq.get(number)
        if entry is None or entry.get("kind") != VERIFIED or number <= current.started["seq"] or _data(entry).get("finding") != finding:
            return None
        if moved[finding] != number:
            return None
        held = _data(entry).get("severity")
        risk = held.get("risk") if isinstance(held, dict) and held.get("scale") == "zap" else None
        if not isinstance(risk, str) or risk not in GOAL_SEVERITIES or GOAL_SEVERITIES.index(risk) < floor:
            return None
    return Goal(FOUND, tuple(numbers))


# --- the supervisor: the loop lock and `knight campaign start` -------------------------------------------------
#
# The loop is a small parent process over today's commands. Each step of a turn is one of them started as a child
# with a fixed argument list, a fixed environment and no shell (Runner, real_runner). The supervisor trusts no child's
# word: what it accepts it reads from the verified chain, and from a child's standard output it reads only the one
# object the estimate prints and the one the verify dry run prints, by their numbers, and the one object the goal
# child prints, as numbers to look up. It opens no evidence, loads no parser and no model client and builds no
# call: the calls the run child makes are the plan child's own, filtered by rank.

# A copy of keystore.KEY and its two custody kinds: the chain entry that names the evidence key's custody, and the
# one kind that never prompts. tests/test_campaign_turn.py holds each equal.
KEY_ENTRY = "evidence_key"
FILE_CUSTODY = "file"
PASSPHRASE_CUSTODY = "passphrase"
# The folder of an engagement's call leases, which every reader skips or refuses for a name that is no call id
# (close._live_call, reconcile.lease_path), and the loop's own file in it.
LEASES = "leases"
LOOP_FILE = "loop"
# A copy of records.engagement_dir and records.PLANS: where a plan entry's `file` is kept, for the estimate child.
ENGAGEMENTS, ENGAGEMENT_SUFFIX, PLANS = "engagements", ".noindex", "plans"
# Where the supervisor keeps the calls files it hands its children, one folder per loop, readable by its owner only.
WORK = "campaign"
# The exits the supervisor reads from its children, named here once; cli.py returns each by its name here, and
# tests/test_campaign_supervisor.py holds both sides to these names. The plan child: a plan with candidates, a plan
# with none, and any other exit a plan that failed. The estimate child: its object printed. The goal child (knight
# findings --goal-check): the goal met, the goal not met.
PLAN_MADE, PLAN_EMPTY = 0, 1
ESTIMATE_MADE = 0
GOAL_MET, GOAL_UNMET = 0, 1
# The pacings a start may name, as the run child's --workers and --per-target.
PACINGS = {"quiet": (1, 1), "balanced": (4, 1), "loud": (8, 2)}
PACING = "balanced"
# The outcomes of a turn.
RUN = "run"
# The stop of a loop that met an error of its own after it started, and the outcome of a turn such an error cut
# short: outside CLOSED, so the turn counts at its reserve. An interrupt at the terminal is the operator's stop.
STOP_ERROR, STOP_OPERATOR = "supervisor_error", "operator_stop"
CUT_SHORT = "cut_short"
# The loop's own entries say it does not run: another writer wrote its `loop_paused` or its `loop_stopped`, or the
# newest loop in the chain is another.
STOP_LOOP_PAUSED, STOP_LOOP_STOPPED, STOP_NOT_MINE = "loop_paused", "loop_stopped", "not_this_loop"
# The words of the loop's stops (Supervisor.stops holds their order). The goal checks' reasons are stops too:
# FOUND and EXHAUSTED when the signed goal is reached, and EXHAUSTED or GAPS when the rule sets are exhausted.
STOP_RECORD, STOP_CLOCK, STOP_HALT, STOP_PAUSE, STOP_BUDGET, STOP_WAITING, STOP_PLAN, STOP_INFRA = (
    "record_unwritable", "clock_behind", "halt", "injection_suspected", "budget_spent", "awaiting_signature", "plan_failed", "infrastructure")
STOP_SCOPE, STOP_UNVERIFIED, STOP_WINDOW, STOP_CLOSED = "scope_changed", "scope_unverified", "window_ended", "engagement_closed"
STOP_DECOY, STOP_IDLE = "decoy", "no_progress"
# The reason `loop_stopped` gives when every stop it was to name was a goal the chain no longer proves under the
# chain lock, as after a signed rejection or a new fact landed since the last check (Supervisor.stopped). No stop
# check returns it.
STOP_WITHDRAWN = "goal_withdrawn"
# The reason of the `loop_stopped` a start writes for an earlier loop whose supervisor is gone: its lock is free and it
# left no reserve that may still run, nor a call open (Supervisor.started_problem). No stop check returns it.
STOP_LOST = "supervisor_lost"
GOAL_WORDS = (FOUND, EXHAUSTED, GAPS)
# The counted refusals across a loop's run ids that stop it, as dispatch.PAUSE_AFTER_REFUSALS stops one run, and the
# pause the loop writes then for every run id it holds. The entry that stops a lane at a decoy.
REFUSALS_TO_STOP = 3
INJECTION = "injection_suspected"
LANE_STOPPED = "lane_stopped"
# The names of the parent's environment a child gets, and no other; KNIGHT_HOME is set to the supervisor's own home.
CHILD_ENV = ("PATH", "HOME", "LANG", "LC_ALL", "TZ", "DOCKER_HOST", "DOCKER_CONFIG", "DOCKER_CONTEXT", "XDG_RUNTIME_DIR")
# The folder the supervisor's own Knight package was imported from, so each child runs the same Knight.
KNIGHT_SRC = str(Path(knight.__file__).resolve().parents[1])
SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
SHA256 = re.compile(r"[0-9a-f]{64}")


# Copies of control.PAUSE_FOLDER and control.SUFFIX, where knight pause keeps an engagement's flag, and of
# commitsvc.SCHED, the kind of the entry knight continue leaves; tests/test_campaign_pause.py holds each equal.
PAUSE_FOLDER, PAUSE_SUFFIX, SCHED = "pause", ".json", "sched"
# The reason the loop's own loop_paused gives; how often a held loop looks at the flag and the halt file, and how often it
# runs every stop check, the scope's own window among them.
OPERATOR_PAUSE = "operator_pause"
HOLD_LOOK_SECONDS = 1.0
HOLD_CHECK_SECONDS = 30.0


def flagged(engagement: str) -> bool:
    """Whether knight pause holds this engagement, by its flag alone, which holds with knightd down too. It is looked at
    as audit.halted looks at a halt file (audit._there): only its absence reads as no pause, so a flag that cannot be
    read, a link, a folder in its place and a pause folder that cannot be looked into all hold. Nothing is opened, so
    it may be asked under the chain lock."""
    return audit._there(paths.home() / PAUSE_FOLDER / f"{engagement}{PAUSE_SUFFIX}")[0]


def flag_mark(engagement: str) -> tuple[int, int, int] | None:
    """Which flag stands, so a pause written over or after another is told from it: the file's own numbers, looked at and
    never opened (knight pause writes each flag as a new file). None when none stands or no look gives them."""
    try:
        found = os.lstat(paths.home() / PAUSE_FOLDER / f"{engagement}{PAUSE_SUFFIX}")
    except OSError:
        return None
    return found.st_dev, found.st_ino, found.st_mtime_ns


def continued(entries: list[dict[str, Any]], after: int) -> dict[str, Any] | None:
    """The newest knight continue written after entry `after`: the `sched` entry knightd writes before it clears the flag."""
    said = [e for e in entries if e["seq"] > after and e.get("kind") == SCHED and _data(e).get("op") == "continue"]
    return said[-1] if said else None


class StartError(CampaignError):
    """`knight campaign start` refused before it wrote anything."""


class Unwritten(CampaignError):
    """A loop entry could not be written, or the chain read: the loop takes no further step and exits."""


class Refused(CampaignError):
    """The check of a loop entry refused it under the chain lock: a stop that landed since the last check. The chain
    can be written, so the loop ends the turn and stops with the check's word (`word`)."""

    def __init__(self, kind: str, word: str) -> None:
        super().__init__(f"{kind} was refused: {word}")
        self.word = word


@dataclass(frozen=True)
class Child:
    """What a child left the supervisor: its exit code, when the step reads it its standard output, whether the
    supervisor stopped it at the timeout it held for it, and whether it stopped it at a halt it saw while the child
    ran (real_runner)."""

    code: int
    out: bytes | None = None
    timed_out: bool = False
    halted: bool = False


# Starts one child: its argument list after the Knight command, whether its standard output is read, and the seconds
# the supervisor gives it before it is stopped.
Runner = Callable[[list[str], bool, float], Child]
# How long each child may run, held by the supervisor and never read from a child: the plan child, the estimate
# child, the goal child and the verify dry run (SIZE_SECONDS) a fixed time; the run child and the verify child the
# seconds their reserve holds, which already count every call at the longest it may be charged, one image build a
# call (BUILD_SECONDS) and CHILD_SLACK_SECONDS for its own start and end. A child past its time is sent SIGTERM with
# its process group, and SIGKILL KILL_GRACE_SECONDS later. While a child runs, the supervisor looks for a halt of
# the engagement every HALT_LOOK_SECONDS and stops a child it finds one for the same way.
PLAN_SECONDS, ESTIMATE_SECONDS, CHILD_SLACK_SECONDS, KILL_GRACE_SECONDS = 1800, 300, 300, 300
HALT_LOOK_SECONDS = 1.0
# How often real_runner looks whether its child has ended.
CHILD_LOOK_SECONDS = 0.05
GOAL_SECONDS = 300
# The exits of `knight run --calls`: every call done; a call failed and none was refused or halted; a call refused and
# none halted, whether or not one failed, and also a refusal before any call (main's catch, and an argument list
# argparse refused); a call halted. A refusal outranks a failure so that a run whose refusals the chain does not hold
# says it refused (run_step reads that as injection suspected). RUN_ERROR: a worker of the dispatcher died, so the
# calls it left were refused unrecorded as `not run: the dispatcher stopped` and no exit above says what they did;
# run_step reads it as a failed step, and the stop check stops the loop at once. The exits of `knight verify`: every verdict settled, and the dry run's plan
# printed; a verdict inconclusive or unrecorded; a call halted, or the engagement halted.
# RUN_HELD and VERIFY_HELD: under --heed-pause the command handed back calls it had not started, since knight pause holds
# the engagement, and nothing above outranks that; what it did start is in the chain. 5 stays an exit nobody gives.
RUN_DONE, RUN_FAILED, RUN_REFUSED, RUN_HALTED, RUN_ERROR, RUN_HELD = 0, 1, 2, 3, 4, 6
VERIFY_DONE, VERIFY_UNSETTLED, VERIFY_HALTED, VERIFY_HELD = 0, 1, 3, 6
# The verify step: its reserve's step, the time the supervisor holds for its dry run, and how
# many inconclusive verdicts since the loop started leave a finding out until a person replays it by hand. Copies,
# each held equal to its source by a test: the verdict kind that leaves a finding as it was (sarif.INCONCLUSIVE), the
# most replay calls a group makes (verify.web.SENDS, one send each, the first with one control send), and the shape
# of a finding id Knight mints (profile.FINDING_ID). A verdict of three short nuclei calls that did not name their finding
# (verify.infra.SMALL) is no such verdict: it asks for the longer calls, and counted it could keep them from ever being made.
VERIFY = "verify"
SIZE_SECONDS = 300
INCONCLUSIVE_TIMES = 2
INCONCLUSIVE = "finding_replay_inconclusive"
ASKS_ON = ("none of the three fresh nuclei calls names the template, and they asked for the matched templates alone, which may confirm a finding "
           "and never drop it: three calls with the finding's whole list come next, in this knight verify or the next one")
REPLAY_CALLS = 3
FINDING_ID = re.compile(r"F-[0-9a-f]{24}")
# A copy of images.BUILD_SECONDS: the longest one image build may take. A run builds or checks a call's image before
# the call's budget starts (run.execute), so the run child's time holds one build for each call on top of its
# reserve; the reserve, which counts tool seconds, does not.
BUILD_SECONDS = 1800
# The command each child runs before its arguments: this Python with -P, which keeps the working folder off its
# import path, and Knight's command line module.
CHILD_COMMAND = (sys.executable, "-P", "-m", "knight.cli")
# The turn outcome of a child the supervisor stopped at its time, and of one it stopped at a halt: outside CLOSED,
# so the turn counts at its reserve.
TIMED_OUT, HALTED = "timed_out", "halted"


def child_env() -> dict[str, str]:
    """The fixed environment of every child: the names in CHILD_ENV the supervisor has, the folder of its own Knight
    package as the child's import path, and its own Knight home."""
    return {**{name: os.environ[name] for name in CHILD_ENV if name in os.environ}, "PYTHONPATH": KNIGHT_SRC, **paths.home_env(paths.home())}


def _signal_group(group: int, sig: int) -> None:
    """Send `sig` to the process group `group`. A group with no process left raises ProcessLookupError, and on macOS
    one whose only member is an unreaped zombie raises PermissionError; either means nothing there runs."""
    try:
        os.killpg(group, sig)
    except (ProcessLookupError, PermissionError):
        pass


def _ended(proc: subprocess.Popen[bytes]) -> bool:
    """Whether a stopped child need not be given the rest of its grace, seen without reaping it: with os.waitid,
    whether the child has ended (or was reaped already); without it, as on macOS before Python 3.13, whether its
    group holds no process that runs, which signal 0 tells there by refusing a group of zombies with EPERM. Where
    signal 0 reaches an ended leader, as on Linux, the group is given the whole grace."""
    waitid = getattr(os, "waitid", None)
    if waitid is None:
        try:
            os.killpg(proc.pid, 0)
        except (ProcessLookupError, PermissionError):
            return True
        return False
    try:
        return waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None
    except ChildProcessError:
        return True


def _exited(proc: subprocess.Popen[bytes]) -> bool:
    """Whether a running child has ended. With os.waitid it is seen without reaping the child (or found reaped
    already), so its process id, and with it its group's, is not free for another process before the group's kill.
    Without it, as on macOS before Python 3.13, nothing tells a child that ended
    from one that runs while a process it started lives on in its group, so proc.poll reaps it, and the kill comes
    just after the reap, as before."""
    waitid = getattr(os, "waitid", None)
    if waitid is None:
        return proc.poll() is not None
    try:
        return waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None
    except ChildProcessError:
        return True


def _stop_group(proc: subprocess.Popen[bytes]) -> None:
    """Stop a child and every process of its group: SIGTERM to the group, KILL_GRACE_SECONDS for the child to end,
    then SIGKILL to the group whether the child ended or not, since a process of its group may ignore SIGTERM (the
    osint parse child does), and only then reap the child. The child is watched during the grace without being
    reaped (_ended), so its process id, and with it the group's, is not free for another process before the kill.
    A second interrupt at any point before the kill cuts the grace short and never the kill."""
    try:
        _signal_group(proc.pid, signal.SIGTERM)
        ends = time.monotonic() + KILL_GRACE_SECONDS
        while time.monotonic() < ends:
            if _ended(proc):
                break
            time.sleep(0.05)
    except KeyboardInterrupt:
        pass
    finally:
        _signal_group(proc.pid, signal.SIGKILL)
    proc.wait()


def real_runner(argv: list[str], capture: bool, seconds: float, hold: tuple[int, ...] = (), halted: Callable[[], bool] | None = None) -> Child:
    """Start `knight <argv>` (CHILD_COMMAND) as a child of this Python, with no shell, the fixed environment and its
    standard input read from the null device, in a process group of its own, and wait for it at most `seconds`. Its standard error goes to the
    operator's terminal and is never read; its standard output is read only when the step reads it.

    `hold` is the loop lock's descriptor: the child, and any process it starts that keeps the descriptor, holds it
    open, so the lock stays held for as long as such a child lives, a supervisor killed outright included. Calls a
    stopped run child started may still run in containers outside it; the start's check refuses a second loop while
    any of them has no closing entry (Supervisor.started_problem). A child still running at `seconds`, and every child when the supervisor itself is interrupted, is stopped
    with its whole group (_stop_group). With `halted`, the child is waited for in slices of HALT_LOOK_SECONDS, and
    `halted` is asked after each one; a child it says is halted is stopped with its group as at its time, and its
    Child says `halted`. The output a step reads is read to its end by a thread of its own while the child runs, so a
    child never waits on a full pipe, and the child has ended once it has ended (_exited) and its output has. A child
    that ended by itself or by a signal from outside may leave processes it started in its group, so the group is
    sent SIGKILL then, before the child is reaped where os.waitid lets it be seen unreaped (_exited); the group's id
    is not given to a new process while any process of the group lives."""
    proc = subprocess.Popen([*CHILD_COMMAND, *argv], shell=False, env=child_env(), stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE if capture else None, close_fds=True, pass_fds=hold, start_new_session=True)
    began = time.monotonic()
    ends, look = began + seconds, began + HALT_LOOK_SECONDS
    read: list[bytes] = []
    reader = None
    stop: str | None = None
    try:
        # Inside the stop: an interrupt, or a thread that cannot start, while the reader starts stops the child too.
        if proc.stdout is not None:
            stdout = proc.stdout
            reader = threading.Thread(target=lambda: read.append(stdout.read()), daemon=True)
            reader.start()
        while not (_exited(proc) and (reader is None or not reader.is_alive())):
            now = time.monotonic()
            if halted is not None and now >= look:
                if halted():
                    stop = HALTED
                    break
                look = now + HALT_LOOK_SECONDS
            if now >= ends:
                stop = TIMED_OUT
                break
            time.sleep(min(CHILD_LOOK_SECONDS, max(ends - now, 0.0)))
    except BaseException:
        _stop_group(proc)
        raise
    if stop is not None:
        _stop_group(proc)
        return Child(proc.returncode, None, timed_out=stop == TIMED_OUT, halted=stop == HALTED)
    _signal_group(proc.pid, signal.SIGKILL)
    proc.wait()
    return Child(proc.returncode, (read[0] if read else b"") if capture else None)


def custody_problem(entries: list[dict[str, Any]], home: Path) -> str | None:
    """Why the engagement's evidence key is not under file custody, or None: the custody kind the chain's evidence_key
    entry names, or for an engagement with no key yet the kind `[evidence] custody` names in knight.toml, passphrase
    when it names none (keystore.custody_of, keystore.configured). The supervisor holds no secret, so a start under
    passphrase custody, under a kind this check does not know, or with a knight.toml it cannot read is refused before
    it writes anything."""
    kind: Any = None
    for e in entries:
        if e.get("kind") == KEY_ENTRY:
            kind = _data(e).get("custody")
            break
    else:
        path = home / "knight.toml"
        try:
            doc = tomllib.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
        except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
            return f"{path} cannot be read, so the evidence key's custody is not known"
        table = doc.get("evidence", {})
        kind = table.get("custody", PASSPHRASE_CUSTODY) if isinstance(table, dict) else None
    if kind == FILE_CUSTODY:
        return None
    if kind == PASSPHRASE_CUSTODY:
        return (f"the engagement's evidence key is kept under {kind!r} custody, which asks for a passphrase, and the loop holds "
                "no secret; a campaign starts only under file custody")
    return f"the engagement's evidence key names custody {kind!r}, which is not file custody; a campaign starts only under file custody"


class LoopLock:
    """The loop lock: `$KNIGHT_HOME/leases/<engagement>/loop`, an exclusive lock held for the life of the process
    and of every child it starts (real_runner hands each child the descriptor).

    The file is never unlinked. After locking, the open file is compared with the path, so a file replaced between
    the open and the lock is not taken. A file replaced while another loop holds it is caught by the start's check
    under the chain lock (Supervisor.started_problem), which compares the file this lock holds with the one the
    earlier loop's `loop_started` recorded. The holder writes its process id and loop id into it, which a second
    start names. A name that is no call id is skipped or refused by every reader of the leases folder.
    """

    path: Path
    fd: int | None

    def __init__(self, engagement: str, home: Path) -> None:
        self.path = home / LEASES / engagement / LOOP_FILE
        self.fd = None

    def take(self, loop_id: str) -> None:
        paths.private_dir(self.path.parent)
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                held = os.pread(fd, 256, 0).decode("utf-8", "replace").strip()
                raise StartError(f"another campaign loop holds {self.path} ({held or 'no holder written'}); one loop runs per engagement") from None
            if not self.held_by(fd):
                raise StartError(f"{self.path} was replaced while it was locked, so it is not the lock the other loop holds; start again")
            os.ftruncate(fd, 0)
            os.pwrite(fd, f"pid {os.getpid()} loop {loop_id}\n".encode(), 0)
        except BaseException:
            os.close(fd)
            raise
        self.fd = fd

    def identity(self) -> dict[str, int]:
        """The device and inode of the file this lock holds, which `loop_started` records."""
        assert self.fd is not None
        mine = os.fstat(self.fd)
        return {"dev": mine.st_dev, "ino": mine.st_ino}

    def held_by(self, fd: int | None = None) -> bool:
        """Whether the path names the very file this lock holds open."""
        fd = self.fd if fd is None else fd
        if fd is None:
            return False
        try:
            at, mine = os.stat(self.path, follow_symlinks=False), os.fstat(fd)
        except OSError:
            return False
        return (at.st_dev, at.st_ino) == (mine.st_dev, mine.st_ino)

    def release(self) -> None:
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


# The stops that outrank budget_spent, in Supervisor.stops' order: the loop's own state, the clock, a halt, a pause,
# the scope word, a closed engagement and a decoy.
ABOVE_BUDGET = (STOP_NOT_MINE, STOP_LOOP_PAUSED, STOP_LOOP_STOPPED, STOP_CLOCK, STOP_HALT, STOP_PAUSE, STOP_SCOPE, STOP_UNVERIFIED,
                STOP_WINDOW, STOP_CLOSED, STOP_DECOY)


def _reason(stop: str, found: list[str]) -> tuple[str, list[str]]:
    """The reason and the `also` of `loop_stopped`, from the stop a turn met and the stops the last check found, in
    order. The last check's first word is the reason, with one exception: a budget a step's own size met, which a
    check for one more turn does not see, keeps its place below the stops that outrank a budget and stays the reason
    above the others. Any other stop of the turn's that the last check no longer finds goes under `also`, and a goal
    word there is withdrawn when the chain does not prove it (Supervisor.stopped). Only when the last check finds
    nothing is the turn's stop the reason."""
    reason = found[0] if found and (stop != STOP_BUDGET or stop in found or found[0] in ABOVE_BUDGET) else stop
    return reason, [word for word in found if word != reason] + ([stop] if stop != reason and stop not in found else [])


def verify_groups(out: bytes | None) -> list[tuple[list[str], int, list[int]]] | None:
    """The groups `knight verify --dry-run --json` printed, in its order, each as its finding ids, its calls and each
    call's timeout in seconds; or None when its object cannot be read by those numbers, names a finding twice or
    names an id of another shape than Knight mints, or a group says more calls than a group makes (REPLAY_CALLS),
    another number of timeouts than calls, or a timeout below TIMEOUT_FLOOR_SECONDS. So the step's size is bounded by a count the supervisor holds and never
    by the child's word alone. Only those fields are read: no text of the dry run is."""
    try:
        said = json.loads(out or b"")
    except (ValueError, RecursionError):
        return None
    if not isinstance(said, dict) or not isinstance(said.get("groups"), list):
        return None
    groups: list[tuple[list[str], int, list[int]]] = []
    seen: set[str] = set()
    for g in said["groups"]:
        if not isinstance(g, dict):
            return None
        ids, calls, seconds = g.get("findings"), g.get("calls"), g.get("timeout_seconds")
        if (not isinstance(ids, list) or not ids or any(not isinstance(f, str) or FINDING_ID.fullmatch(f) is None or f in seen for f in ids)
                or len(set(ids)) != len(ids) or type(calls) is not int or not 1 <= calls <= REPLAY_CALLS
                or not isinstance(seconds, list) or len(seconds) != calls or any(type(t) is not int or t < TIMEOUT_FLOOR_SECONDS for t in seconds)):
            return None
        seen.update(ids)
        groups.append((list(ids), calls, list(seconds)))
    return groups


def _plan_failed(turn: Turn) -> bool:
    """Whether a closed turn's plan could not be made: its end says the plan failed, or its plan child ran past its time."""
    data = _data(turn.end) if turn.end is not None else {}
    return data.get("outcome") == STOP_PLAN or (data.get("outcome") == TIMED_OUT and data.get("step") == "plan")


def _steps(turn: Turn) -> dict[str, bool]:
    """The steps a closed turn ran, each with whether it failed: RUN, with the estimate child that sizes it, and
    VERIFY. A step the turn never reached (nothing to plan, a failed plan, a stop met before it, a verify step skipped
    or with nothing to replay) or one stopped at a halt is left out, so the count of failed steps passes over it."""
    data = _data(turn.end) if turn.end is not None else {}
    outcome, failed, verify = data.get("outcome"), data.get("infrastructure") is True, data.get("verify")
    out: dict[str, bool] = {}
    if (outcome == TIMED_OUT and data.get("step") in ("estimate", RUN)) or data.get("failed") in ("estimate", "calls"):
        out[RUN] = True
    elif "run_exit" in data:
        # A failed run step is followed by no verify step, so a turn's mark belongs to its verify step when it has one.
        out[RUN] = failed and not isinstance(verify, dict)
    if isinstance(verify, dict):
        if verify.get("failed") == "size" or (outcome == TIMED_OUT and verify.get("step") == VERIFY):
            out[VERIFY] = True
        elif "exit" in verify:
            out[VERIFY] = failed
    return out


def _failing(closed: list[Turn]) -> bool:
    """Whether a step failed twice since the last turn whose step of that kind succeeded, counted over the closed
    turns `closed`, passing over the turns that ran no step of that kind."""
    ran = [_steps(t) for t in closed]
    return any([s[kind] for s in ran if kind in s][-2:] == [True, True] for kind in (RUN, VERIFY))


def _plan_file(home: Path, engagement: str, name: Any) -> Path | None:
    """The sealed plan file a plan entry names, in the engagement's plans folder, or None for a name that is no file name."""
    if not isinstance(name, str) or not name or name in (".", "..") or "/" in name or "\x00" in name:
        return None
    return home / ENGAGEMENTS / f"{engagement}{ENGAGEMENT_SUFFIX}" / PLANS / name


def estimate_jobs(out: bytes | None, plan_sha256: str, ranks: list[int]) -> dict[int, tuple[int, bool, int, int]] | None:
    """What the estimate child printed for these ranks, by rank: the requests its profile declares, whether that is a
    cap, its timeout in seconds, and its model calls at most (`model_pipe.model_calls_at_most`, 0 for a job with no
    `model_pipe`, as only a profile that declares a model pipe gives one); or None when its object is not for this plan, holds a job it cannot read by its
    whole numbers or with a timeout below TIMEOUT_FLOOR_SECONDS, names a rank twice, or holds no job for one of these ranks. `knight plan --estimate` prints a job
    for every candidate of the plan, the ranks that wait for a signature among them, so the jobs of other ranks are
    read and left out. Only those numbers are read: no text of the estimate is."""
    try:
        est = json.loads(out or b"")
    except (ValueError, RecursionError):
        return None
    if not isinstance(est, dict) or est.get("plan_sha256") != plan_sha256 or not isinstance(est.get("jobs"), list):
        return None
    found: dict[int, tuple[int, bool, int, int]] = {}
    for job in est["jobs"]:
        if not isinstance(job, dict):
            return None
        rank, requests, bound, timeout = (job.get(k) for k in ("rank", "requests", "requests_bound", "timeout_seconds"))
        if type(rank) is not int or rank in found or type(requests) is not int or requests < 0 or bound not in ("at_most", "at_least") or type(timeout) is not int or timeout < TIMEOUT_FLOOR_SECONDS:
            return None
        pipe = job.get("model_pipe", {"model_calls_at_most": 0})
        most = pipe.get("model_calls_at_most") if isinstance(pipe, dict) else None
        if type(most) is not int or most < 0:
            return None
        found[rank] = (requests, bound == "at_most", timeout, most)
    if any(rank not in found for rank in ranks):
        return None
    return {rank: found[rank] for rank in ranks}


@dataclass
class Supervisor:
    """One loop of `knight campaign start`: the verified scope, its hash and limits, the lock, and the children.

    Write first, act second: each state change is a chain entry before the step it allows, and an append that fails
    ends the loop with no further step (Unwritten). Every check that decides a write runs under the chain lock, as
    that append's `check`, against the chain the lock holds; the custody check also runs once before the lock is
    taken, so a start under passphrase custody is refused before it takes anything.
    """

    engagement: str
    scope_path: Path
    pub: Path
    rule_sets: list[str]
    pacing: str = PACING
    runner: Runner | None = None
    now: Callable[[], datetime] = lambda: datetime.now(UTC)
    say: Callable[[str], None] = print
    loop_id: str = field(default_factory=lambda: "L" + secrets.token_hex(6))

    def __post_init__(self) -> None:
        if not isinstance(self.engagement, str) or SAFE_ID.fullmatch(self.engagement) is None:
            raise StartError(f"engagement {self.engagement!r} must be letters, digits, dot, dash or underscore")
        if not self.rule_sets or any(not isinstance(r, str) or SAFE_ID.fullmatch(r) is None for r in self.rule_sets):
            raise StartError("name each rule set the loop plans with by its id, with --rules, at least once")
        if len(set(self.rule_sets)) != len(self.rule_sets):
            raise StartError("each rule set is named once; the loop takes them in turn")
        if self.pacing not in PACINGS:
            raise StartError(f"pacing {self.pacing!r} is none of {', '.join(PACINGS)}")
        self.home = paths.home()
        self.run_child: Runner = self.runner if self.runner is not None else self.held_runner
        self.lock = LoopLock(self.engagement, self.home)
        self.work = self.home / WORK / self.engagement / self.loop_id

    def held_runner(self, argv: list[str], capture: bool, seconds: float) -> Child:
        """real_runner, with the loop lock's descriptor handed to the child, and the engagement's halt file or closed
        marker (audit.halted) looked for while the child runs, so a halt stops the child within HALT_LOOK_SECONDS."""
        return real_runner(argv, capture, seconds, () if self.lock.fd is None else (self.lock.fd,), halted=lambda: audit.halted(self.engagement))

    # --- writing -----------------------------------------------------------------------------------------------

    def append(self, kind: str, data: dict[str, Any], check: Callable[[list[dict[str, Any]]], str | None] | None = None,
               lead: list[tuple[str, dict[str, Any]]] | None = None) -> dict[str, Any]:
        """One loop entry; Refused when its check refused it under the chain lock, with the check's word; or
        Unwritten when the chain could not be written or read, or the check could not count it, so the loop takes
        no step. audit.append raises one AuditError for a check's refusal and for a chain it cannot write, so the
        word the check returned is kept here to tell the two apart. `lead` is audit.append's: entries the check may
        fill, written just ahead of this one in the same write."""
        said: list[str] = []

        def judged(entries: list[dict[str, Any]]) -> str | None:
            assert check is not None
            word = check(entries)
            if word:
                said.append(word)
            return word

        try:
            return audit.append(self.engagement, kind, data, check=None if check is None else judged, lead=lead)
        except (audit.AuditError, CampaignError, OSError) as exc:
            if said and type(exc) is audit.AuditError and str(exc) == said[-1]:
                raise Refused(kind, said[-1]) from exc
            raise Unwritten(f"{kind} was not written: {exc}") from exc

    def entries(self) -> list[dict[str, Any]]:
        try:
            return audit.entries(self.engagement)
        except (audit.AuditError, OSError, UnicodeDecodeError) as exc:
            raise Unwritten(f"the audit chain cannot be read: {exc}") from exc

    # --- the start -------------------------------------------------------------------------------------------

    def start(self) -> int:
        """Verify the scope, refuse what the loop cannot run under, take the lock, write `loop_started`, and run turns,
        taking the rule sets in turn, until a stop stands (stops); then write `loop_stopped`. 0 once `loop_stopped` is written, or another writer's stop
        of this loop stands; StartError before anything is written; Refused when the check of `loop_started` refused
        it; Unwritten when an entry could not be written. After `loop_started` any exception is raised again once
        cut_short has written what it can."""
        verified = scope.verify(self.scope_path, self.pub)
        if verified.get("engagement") != self.engagement:
            raise StartError(f"{self.scope_path} is for another engagement than {self.engagement}")
        if "campaign" not in verified:
            raise StartError(f"{self.scope_path} holds no campaign block, so it signs no goal and no loop limits; a loop starts only under one")
        limits = scope.loop_limits(verified)
        assert limits is not None  # a scope with the block verified, so campaign_problem passed it
        self.limits, self.verified = limits, verified
        # What budget_problem holds the loop to: its own limits, and the scope's model_calls_max when it sets one,
        # which bounds the model calls a run step reserves (run_step) as consult bounds the advisor's.
        signed = verified.get("limits")
        self.budgets = {**limits, **({"model_calls_max": signed["model_calls_max"]} if isinstance(signed, dict) and "model_calls_max" in signed else {})}
        # The hash the supervisor's own verify gives (decision.scope_sha256), never one a child or a file names.
        self.scope_sha256 = hashlib.sha256(scope.canonical_bytes(verified)).hexdigest()
        problem = custody_problem(self.entries(), self.home)
        if problem is not None:
            raise StartError(problem)
        self.lock.take(self.loop_id)
        self.open_turn: tuple[int, dict[str, Any]] | None = None
        self.ended = False
        # The entry of the loop's own loop_paused while knight pause holds it (hold).
        self.held_at: int | None = None
        # The one object the goal child printed after the newest turn, which verified_finding looks up in the chain.
        self.said: Any = None
        try:
            paths.private_dir(self.work.parent)
            self.work.mkdir(mode=0o700, exist_ok=False)
            block = verified["campaign"]
            lead: list[tuple[str, dict[str, Any]]] = []
            self.append(STARTED, {
                "loop": self.loop_id, "scope_sha256": self.scope_sha256, "goal": block.get("goal"), "verify": block.get("verify"),
                "limits": dict(limits), "rule_sets": list(self.rule_sets), "pacing": self.pacing,
                "level": (verified.get("autonomy") or {}).get("level", "ask"), "version": knight.__version__,
                "lock": self.lock.identity(),
            }, check=lambda entries: self.started_problem(entries, lead), lead=lead)
            try:
                self.say(f"campaign loop {self.loop_id} started for {self.engagement}: rule sets {', '.join(self.rule_sets)}, pacing {self.pacing}")
                number, stop = 0, None
                # Each turn is charged before its plan, so the signed turn budget bounds this.
                while stop is None:
                    number += 1
                    stop = self.turn(number, self.rule_sets[(number - 1) % len(self.rule_sets)])
                    if stop is None:
                        # The pause for counted refusals, then a stop check, then the goal child when no stop above a
                        # budget stands (after_turn).
                        self.after_turn()
                found = self.stops(self.entries(), self.scope_problem(), turns=1)
                self.stopped(*_reason(stop, found))
            except BaseException as exc:
                self.cut_short(exc)
                raise
            return 0
        finally:
            try:
                self.work.rmdir()
            except OSError:
                pass  # absent, or a turn whose end was not written left its files for the operator to see
            self.lock.release()

    def started_problem(self, entries: list[dict[str, Any]], lead: list[tuple[str, dict[str, Any]]] | None = None) -> str | None:
        """Under the chain lock: why `loop_started` must not be written, or None.

        An earlier loop with no `loop_stopped` whose lock may still be held: this process holds the lock file the
        path names, so the earlier loop's lock is free only when that is the file the earlier loop recorded locking.
        One that recorded another file, as after the file was replaced while it was held, or none, may still run, and
        a second loop is refused. An earlier loop with a turn open after its reserve, whose step may still run. The
        evidence key's custody, read again here (custody_problem). And a clock behind the chain.

        When none of those stands and the newest loop has no `loop_stopped`, its supervisor is gone: its lock is free,
        and it left no reserve or call that may still run, as after a kill during a plan child. Its `loop_stopped`,
        with reason STOP_LOST, goes into `lead`, after the `loop_turn_end` of a turn it left open (outcome STOP_LOST)
        and the pause its counted refusals call for (owed_pause),
        so both are written just ahead of this loop's `loop_started` in the same write, and the chain never shows two loops that run.
        """
        current = loop(entries)
        if current is not None and current.state != ENDED and (not self.lock.held_by() or _data(current.started).get("lock") != self.lock.identity()):
            return f"loop {current.id} has no loop_stopped and its lock may still be held: the loop file is not the one it locked; one loop runs per engagement"
        if current is not None and current.open_turn is not None and current.open_turn.reserves:
            # Its supervisor is gone, but the step it reserved may still run (its child outlived it, or was stopped
            # unseen): no second loop starts beside it until that turn is settled.
            return (f"loop {current.id} has turn {current.open_turn.name[1]} open with a reserve and no loop_turn_end, so the step it reserved "
                    "may still run; one loop runs per engagement")
        still = [e["seq"] for e in audit.open_starts(entries) if current is not None and _under(e, current.run_ids)]
        if current is not None and still:
            # A call the earlier loop started that may still run, its containers under the Docker daemon and outside
            # any child the loop stopped: audit.open_starts, the one judge of that, which `knight reconcile` acts on.
            # A closing entry that says a container may still run (`unstopped`) leaves it open until reconcile
            # confirms the kill; a halt that reached the call's daemon closes it.
            return (f"loop {current.id} started calls nothing has closed (call_started entries {', '.join(map(str, still))}), which may still run; "
                    f"run knight reconcile {self.engagement} first")
        custody = custody_problem(entries, self.home)
        if custody is not None:
            return custody
        clock = clock_problem(entries, self.now())
        if clock is not None:
            return clock
        if lead is not None:
            lead.clear()
            if current is not None and current.state != ENDED:
                if current.open_turn is not None:
                    # Its open turn, which holds no reserve (refused above), gets its end first, so the chain never
                    # shows a stopped loop with a turn still open.
                    lost = current.open_turn
                    lead.append((TURN_END, {"loop": current.id, "turn": lost.name[1], "outcome": STOP_LOST, "first": lost.entry["seq"],
                                            "last": entries[-1]["seq"], "progress": progress(entries, lost)}))
                # The pause its counted refusals call for, when it was killed before writing it.
                owed = self.owed_pause(entries)
                if owed is not None:
                    lead.append((INJECTION, owed))
                lead.append((STOPPED, {"loop": current.id, "reason": STOP_LOST, "also": [], "by_loop": self.loop_id}))
        return None

    def cut_short(self, exc: BaseException) -> None:
        """After `loop_started`, an error of the loop's own, or an interrupt: the open turn's `loop_turn_end` with
        CUT_SHORT, an outcome outside CLOSED, so the turn counts at its reserve, the pause owed_pause names, and `loop_stopped`, each when the
        chain can still be written. A write that fails here is left: the error that brought the loop here is the one
        raised again."""
        reason = STOP_RECORD if isinstance(exc, Unwritten) else STOP_OPERATOR if isinstance(exc, KeyboardInterrupt) else STOP_ERROR
        if self.open_turn is not None:
            number, turn = self.open_turn
            try:
                self.turn_end(number, turn, CUT_SHORT, {"error": type(exc).__name__})
            except Exception:  # noqa: BLE001 - the error that brought the loop here is the one raised again
                pass
        # The pause the loop's counted refusals call for, which after_turn did not reach (owed_pause).
        try:
            owed = self.owed_pause(self.entries())
            if owed is not None:
                self.append(INJECTION, owed)
        except Exception:  # noqa: BLE001 - as above
            pass
        if not self.ended:
            try:
                self.stopped(reason, [])
            except Exception:  # noqa: BLE001 - as above
                pass

    def stopped(self, reason: str, also: list[str]) -> None:
        """`loop_stopped`, last: the reason, what else stood (`also`), the totals counted again from the chain, the rule
        sets still open (rules_open), the times a person was needed (people_needed), the proof of the first goal
        word among the reason and `also` (`goal`, with `gaps` for exhausted_with_gaps), the number of canary plants
        still on a target (plants_in_place) and how many of those a remove the target answered gone named
        (plants_unconfirmed), all read under the lock. Once it is written, one line for each plant still on a target
        says how the operator removes it with today's commands, and one more line for each unconfirmed plant says why
        it still counts.

        A goal word, as the reason or under `also`, stands only with its proof read under the lock (goal_proof): one
        the chain no longer proves, as after a signed rejection or a new fact landed since the last check, is left
        out and named under `withdrawn`. When it was the reason, the next word under `also` is, or STOP_WITHDRAWN when
        none is left."""
        def check(entries: list[dict[str, Any]]) -> str | None:
            mine = [e for e in entries if e.get("kind") == STOPPED and _data(e).get("loop") == self.loop_id]
            if mine:
                return f"loop {self.loop_id} already has its loop_stopped, entry {mine[0]['seq']}"
            proofs = {word: self.goal_proof(entries, word) for word in (reason, *also) if word in GOAL_WORDS}
            kept = [word for word in (reason, *also) if word not in proofs or proofs[word] is not None]
            withdrawn = [word for word in (reason, *also) if word not in kept]
            final = kept[0] if kept else STOP_WITHDRAWN
            data.pop("withdrawn", None)
            data.pop("goal", None)
            data.pop("gaps", None)
            data.update(reason=final, also=kept[1:], **({"withdrawn": withdrawn} if withdrawn else {}))
            had = spent(entries)
            data.update(totals={"turns": had.turns, "calls": had.calls, "seconds": had.seconds, "requests": had.requests, "requests_floor": had.floor},
                        rules_open=self.rules_open(entries), people_needed=self.people_needed(entries, final))
            placed[:] = plants_in_place(entries)
            unconfirmed[:] = plants_unconfirmed(entries)
            data.update(plants_in_place=len(placed), plants_unconfirmed=len(unconfirmed))
            goal = next((proofs[word] for word in kept if proofs.get(word) is not None), None)
            if goal is not None:
                data.update(goal=list(goal.entries), **({"gaps": goal.gaps} if goal.gaps else {}))
            return None

        data: dict[str, Any] = {"loop": self.loop_id, "reason": reason, "also": also}
        placed: list[tuple[str, Any]] = []
        unconfirmed: list[tuple[str, Any]] = []
        try:
            self.append(STOPPED, data, check=check)
        except Refused as exc:
            # Another writer stopped this loop first: its stop stands, and this one is said but not written.
            self.ended = True
            self.say(f"campaign loop {self.loop_id} stopped: {reason}; {exc.word}")
            return
        self.ended = True
        reason, also = data["reason"], data["also"]
        self.say(f"campaign loop {self.loop_id} stopped: {reason}" + (f" (also {', '.join(also)})" if also else "")
                 + (f" (withdrawn {', '.join(data['withdrawn'])}: the chain no longer shows it)" if data.get("withdrawn") else ""))
        if reason == STOP_WAITING:
            self.approve_lines()
        # The supervisor builds no call, so it never removes a plant itself: the operator signs and makes each remove.
        for call_id, endpoint in placed:
            self.say(f"campaign loop {self.loop_id}: a canary is still on the target: plant call {call_id} at endpoint {json.dumps(endpoint)}; to remove it, "
                     f"write a call of lane ai, tool canary-plant, profile remove at that endpoint, with the endpoint's port and plant {call_id}, sign it "
                     "with knight approve --call and make it with knight run --call and that approval")
        for call_id, endpoint in unconfirmed:
            self.say(f"campaign loop {self.loop_id}: a canary may still be on the target: the remove of plant call {call_id} at endpoint {json.dumps(endpoint)} "
                     "was answered gone (404 or 410), which does not show the document was taken out, so it still counts as on the target; check "
                     "the target, and if the document is there remove it as above")

    def goal_proof(self, entries: list[dict[str, Any]], word: str) -> Goal | None:
        """What proves a goal word in this chain, or None: for FOUND the signed goal reached (goal), for EXHAUSTED and
        GAPS the pass rules_exhausted finds, when it gives that same word."""
        found = self.goal(entries) if word == FOUND else rules_exhausted(entries, public_key=self.pub, verified_scope=self.verified)
        return found if found is not None and found.reason == word else None

    def approve_lines(self) -> None:
        """For a stop with only waiting ranks left: today's `knight approve --plan` line for each plan of the pass that
        holds them, the ranks named, for the operator to sign, run with today's commands and then resume."""
        for made in waiting_only(self.entries(), public_key=self.pub, verified_scope=self.verified) or []:
            if not _data(made)["needs_signature"]:
                continue
            ranks = ",".join(str(r) for r in sorted(_data(made)["needs_signature"]))
            self.say(f"knight approve --plan {_plan_file(self.home, self.engagement, _data(made).get('file'))} --scope {self.scope_path} --pub {self.pub} "
                     f"--ranks {ranks} --run-id <run id> --key <your key> --out <approval file>")

    def rules_open(self, entries: list[dict[str, Any]]) -> int:
        """How many of the loop's rule sets were still open as it stopped: each whose newest plan since the loop started,
        under its scope, holds a candidate or a rank that waits, and each with no such plan yet."""
        current = loop(entries)
        since = current.started["seq"] if current is not None else 0
        newest: dict[str, dict[str, Any]] = {}
        for e in entries:
            rules = _data(e).get("rules")
            if e["seq"] > since and e.get("kind") == PLAN and _data(e).get("scope_sha256") == self.scope_sha256 and isinstance(rules, str):
                newest[rules] = e
        return sum(1 for rules in self.rule_sets if rules not in newest or _data(newest[rules]).get("candidates") or _data(newest[rules]).get("needs_signature"))

    def people_needed(self, entries: list[dict[str, Any]], reason: str) -> int:
        """The times a person was needed since the loop started, as the chain shows them: each pause (audit.PAUSES),
        halt, lane stop and `loop_paused` entry, and the stop itself when it waits for a signature."""
        current = loop(entries)
        since = current.started["seq"] if current is not None else 0
        held = sum(1 for e in entries if e["seq"] > since and (e.get("kind") in (*audit.PAUSES, HALT, LANE_STOPPED)
                                                             or (e.get("kind") == PAUSED and _data(e).get("loop") == self.loop_id)))
        return held + (reason == STOP_WAITING)

    # --- the turns and their stops ---------------------------------------------------------------------------------

    def stops(self, entries: list[dict[str, Any]], scope_word: str | None, **more: int) -> list[str]:
        """Every stop that stands before a step, first the one that is the reason, in the plan's order of precedence:
        the loop's own entries no longer say it runs (another writer wrote its `loop_paused` or `loop_stopped`, or a
        newer loop started); the clock behind the chain; a halt since the loop's mark (`Loop.since`), lifted or not; a
        likely injection (injected); the scope on disk another or no longer verifying, or its window ended
        (`scope_word`, which scope_problem gives outside the chain lock), or the engagement closed; a decoy that
        stopped a lane; a budget the step's figures would pass; two failed plans in a row; infrastructure that failed
        twice running, or a run or verify step that failed twice with only turns that ran no such step between them, or a run child
        whose dispatcher worker died; the signed goal reached (goal); the signed number of turns in a row with no progress; the rule
        sets exhausted, when that is not the goal; and only ranks that wait for a signature left (waiting_only). A
        record that cannot be written and the operator's interrupt end the loop where they happen (cut_short)."""
        found = []
        current = loop(entries)
        mine = current if current is not None and current.id == self.loop_id else None
        if mine is None:
            found.append(STOP_NOT_MINE)
        elif mine.state != RUNNING and not (mine.state == HELD and self.held_at is not None and mine.held_by == self.held_at):
            found.append(STOP_LOOP_PAUSED if mine.state == HELD else STOP_LOOP_STOPPED)
        if clock_problem(entries, self.now()) is not None:
            found.append(STOP_CLOCK)
        if current is None or halts(entries, current.since) or audit.halted(self.engagement):
            found.append(STOP_HALT)
        if self.injected(entries, mine):
            found.append(STOP_PAUSE)
        found += [word for word in (scope_word, STOP_CLOSED if audit.closed_entry(entries) is not None else None) if word is not None]
        if current is not None and any(e["seq"] > current.since and (e.get("kind") == LANE_STOPPED or (e.get("kind") in CALL_KINDS and _data(e).get("decoy") is True))
                                       for e in entries):
            found.append(STOP_DECOY)
        if budget_problem(entries, self.budgets, **more) is not None:
            found.append(STOP_BUDGET)
        closed = [t for t in mine.turns if t.entry["seq"] > mine.since and t.end is not None] if mine is not None else []
        ended = closed[-2:]
        if len(ended) == 2 and all(_plan_failed(t) for t in ended):
            found.append(STOP_PLAN)
        # Infrastructure: two turns running that each failed a step; two failed steps of one kind with only turns that
        # ran no such step between them (_failing); a run child whose dispatcher worker died (RUN_ERROR), at once, as
        # the dispatcher failed closed; or a call of this loop that nothing has
        # closed, as after a child stopped at its time while the call ran on under the Docker daemon
        # (audit.open_starts, as the start judges).
        if ((len(ended) == 2 and all(_data(t.end).get("infrastructure") is True for t in ended if t.end is not None)) or _failing(closed)
                or any(_data(t.end).get("run_exit") == RUN_ERROR for t in closed if t.end is not None)
                or (mine is not None and any(_under(e, mine.run_ids) for e in audit.open_starts(entries)))):
            found.append(STOP_INFRA)
        goal = self.goal(entries)
        if goal is not None:
            found.append(goal.reason)
        # A rule set's first plan is never progress, so the count waits until every rule set has had a closed turn. A
        # closed turn, not a plan: a rule set whose plan child keeps failing must not hold the count off for good.
        tried = {_data(t.entry).get("rules") for t in mine.turns if t.entry["seq"] > mine.since and t.end is not None} if mine is not None else set()
        if mine is not None and tried >= set(self.rule_sets) and idle_turns(entries) >= self.limits.get(scope.LOOP_NO_PROGRESS, scope.LOOP_NO_PROGRESS_DEFAULT):
            found.append(STOP_IDLE)
        exhausted = rules_exhausted(entries, public_key=self.pub, verified_scope=self.verified)
        if exhausted is not None and (goal is None or exhausted.reason != goal.reason):
            found.append(exhausted.reason)
        if waiting_only(entries, public_key=self.pub, verified_scope=self.verified) is not None:
            found.append(STOP_WAITING)
        return found

    def hold(self) -> str | None:
        """Before each step that starts a call: None at once when knight pause holds nothing. While it does, the loop
        starts no child: it writes one `loop_paused`, says so, and waits. It goes on, after one `loop_resumed` naming
        the entry, only when the flag is gone and the chain holds a knight continue written after the loop first saw that
        flag, as knightd lets a hold go: a flag taken away by hand lets nothing go, and a continue that answered an
        older flag does not answer a newer one (flag_mark). A call that ran when the pause came has ended by then or is
        the run child's, which hands back what it has not started (--heed-pause).

        Every stop outranks the hold, and none is lost to it: the halt file is looked at each second, every stop check
        runs each HOLD_CHECK_SECONDS and once more under the chain lock with the `loop_resumed`, so a halt that came
        and was lifted while the loop was held still stops it; and the resume moves no stop's count (loop). The stop met,
        or None when the loop goes on."""
        if not flagged(self.engagement):
            return None
        # The chain's end is read before the flag is looked at once more, so a continue that answers this flag stands after it
        # though it lands before the loop_paused below.
        after, mark = self.entries()[-1]["seq"], flag_mark(self.engagement)
        if not flagged(self.engagement):
            return None
        word = self.scope_problem()
        try:
            held = self.append(PAUSED, {"loop": self.loop_id, "reason": OPERATOR_PAUSE, "turn": None if self.open_turn is None else self.open_turn[0]},
                               check=lambda e: next(iter(self.stops(e, word)), None))
        except Refused as exc:
            return exc.word
        self.held_at = held["seq"]
        self.say(f"campaign loop {self.loop_id} is held by knight pause: it starts no call until knight continue {self.engagement}")
        due, told = time.monotonic() + HOLD_CHECK_SECONDS, False
        while True:
            time.sleep(HOLD_LOOK_SECONDS)
            if audit.halted(self.engagement):
                return STOP_HALT
            still = flagged(self.engagement)
            if still and flag_mark(self.engagement) != mark:
                # Another pause than the one seen last: only a continue written from here on answers it.
                after, mark = self.entries()[-1]["seq"], flag_mark(self.engagement)
            told = told and not still
            # Once the loop has said that it stays held, it reads the chain no more often than under a flag.
            if (still or told) and time.monotonic() < due:
                continue
            due = time.monotonic() + HOLD_CHECK_SECONDS
            entries, word = self.entries(), self.scope_problem()
            found = self.stops(entries, word)
            if found:
                return found[0]
            go = continued(entries, after)
            if still:
                continue
            if go is None:
                if not told:
                    self.say(f"campaign loop {self.loop_id} stays held: the pause flag is gone and there is no knight continue after it; "
                             f"run knight pause {self.engagement}, then knight continue {self.engagement}")
                told = True
                continue
            try:
                self.append(RESUMED, {"loop": self.loop_id, "reason": OPERATOR_PAUSE, "paused_entry": held["seq"], "continue_entry": go["seq"]},
                            check=self.stop_or_pause(word))
            except Refused as exc:
                if exc.word == OPERATOR_PAUSE:
                    continue  # paused again before the resume was written: the loop_paused above still stands
                return exc.word
            self.held_at = None
            self.say(f"campaign loop {self.loop_id} goes on: knight continue is audit chain entry {go['seq']}")
            return None

    def stop_or_pause(self, word: str | None, **size: int) -> Callable[[list[dict[str, Any]]], str | None]:
        """The check of an entry that lets calls start, asked under the chain lock: the first stop, with `word` what
        scope_problem gave, or OPERATOR_PAUSE when only knight pause stands in the way."""
        return lambda entries: next(iter(self.stops(entries, word, **size)), None) or (OPERATOR_PAUSE if flagged(self.engagement) else None)

    def reserve(self, data: dict[str, Any], size: dict[str, int]) -> str | None:
        """`loop_reserve`, the last write before a step's calls: the stop that refused it, or None once it is written.
        The hold is asked first and the flag again under the chain lock, so a pause that lands between the two holds
        the step too, and the step then waits with its plan and starts it when the loop goes on."""
        while True:
            stop = self.hold()
            if stop is not None:
                return stop
            word = self.scope_problem()
            try:
                self.append(RESERVE, data, check=self.stop_or_pause(word, **size))
            except Refused as exc:
                if exc.word == OPERATOR_PAUSE:
                    continue
                return exc.word
            return None

    def injected(self, entries: list[dict[str, Any]], mine: Loop | None) -> bool:
        """A likely injection: a pause in the engagement no signed acknowledgement answered, whatever run id it names;
        and for this loop, since its mark (`Loop.since`), a refusal marked `run_stopped` under its run ids, or a turn whose
        run child said calls were refused when the chain held no refusal under its run id; and counted refusals across
        its run ids as many as REFUSALS_TO_STOP, counted as counted_refusals counts them (since the loop started, or
        since a pause naming one of its run ids was last answered whole)."""
        if unanswered(entries, self.pub, verified_scope=self.verified):
            return True
        if mine is None:
            return False
        ids = mine.run_ids
        if any(e["seq"] > mine.since and e.get("kind") in CALL_KINDS and _under(e, ids) and _data(e).get("run_stopped") for e in entries):
            return True
        if refusals(entries, self.pub, verified_scope=self.verified) >= REFUSALS_TO_STOP:
            return True
        return any(t.end is not None and t.entry["seq"] > mine.since and _data(t.end).get("refusals_unrecorded") is True for t in mine.turns)

    def goal(self, entries: list[dict[str, Any]]) -> Goal | None:
        """The signed goal, reached as the chain shows it: for `rules_exhausted` the plain pass (never GAPS); for
        `verified_finding` what the goal child said, looked up in the chain at the severity the verified scope signs."""
        block = self.verified["campaign"]["goal"]
        if block.get("kind") == EXHAUSTED:
            found = rules_exhausted(entries, public_key=self.pub, verified_scope=self.verified)
            return found if found is not None and found.reason == EXHAUSTED else None
        return verified_finding(entries, self.said, block.get("severity_at_least"), public_key=self.pub, verified_scope=self.verified)

    def scope_problem(self) -> str | None:
        """Outside the chain lock, before a step: the scope on disk verified again under the hash the loop started
        with, or why not (STOP_SCOPE for another scope, STOP_UNVERIFIED when it no longer verifies, for any reason), or
        its signed window ended by the loop's clock (STOP_WINDOW)."""
        try:
            verified = scope.verify(self.scope_path, self.pub, expected=self.scope_sha256)
        except scope.AnotherScope:
            return STOP_SCOPE
        except Exception:  # noqa: BLE001 - a scope that cannot be verified, for whatever reason, stops the loop
            return STOP_UNVERIFIED
        window = verified.get("window")
        ends = _moment(window.get("end")) if isinstance(window, dict) else None
        if ends is None or self.now() >= ends:
            return STOP_WINDOW
        return None

    def after_turn(self) -> None:
        """After a turn's end that met no stop, and before the next turn's stop check: first the pause for every run id
        of the loop once its counted refusals reach REFUSALS_TO_STOP, written before the goal child, so an interrupt or
        an error during that child cannot leave it unwritten; then a stop check, and only when no stop that outranks a budget stands
        (ABOVE_BUDGET: a halt among them), the goal child for a `verified_finding` goal, whose one object goal looks
        up. The stops below those still let the goal child run, so a goal reached in the same turn is named beside them."""
        owed = self.owed_pause(self.entries())
        if owed is not None:
            self.append(INJECTION, owed)
        block = self.verified["campaign"]["goal"]
        if block.get("kind") != FOUND or block.get("severity_at_least") not in GOAL_SEVERITIES:
            return
        entries = self.entries()
        if any(word in ABOVE_BUDGET for word in self.stops(entries, self.scope_problem())):
            return
        current = loop(entries)
        assert current is not None and current.id == self.loop_id
        said = self.run_child(["findings", self.engagement, "--goal-check", block["severity_at_least"], "--since", str(current.started["seq"]),
                               "--scope", str(self.scope_path), "--pub", str(self.pub)], True, GOAL_SECONDS)
        try:
            self.said = None if said.timed_out or said.halted or said.code != GOAL_MET else json.loads(said.out or b"")
        except (ValueError, RecursionError):
            self.said = None

    def owed_pause(self, entries: list[dict[str, Any]]) -> dict[str, Any] | None:
        """The pause INJECTION the newest loop owes, for every one of its run ids: once its counted refusals
        (counted_refusals) reach REFUSALS_TO_STOP and the loop has written no pause of its own after the newest of
        them (one the dispatcher wrote for a single run id, or one for another run, is not that); or None. Written by after_turn, by cut_short and, for a loop whose supervisor is gone, in the lead of
        the next start, and never twice for the same refusals."""
        current = loop(entries)
        counted = counted_refusals(entries, self.pub, verified_scope=self.verified)
        if current is None or len(counted) < REFUSALS_TO_STOP:
            return None
        if any(e.get("kind") == INJECTION and e["seq"] > max(counted) and _data(e).get("loop") == current.id for e in entries):
            return None
        return {"run_ids": sorted(current.run_ids), "threshold": REFUSALS_TO_STOP, "refusals": counted, "loop": current.id}

    def turn(self, number: int, rules: str) -> str | None:
        """One turn, from its stop check to its `loop_turn_end`: the stop it met, or None when the loop goes on. A failed
        plan and a failed step end the turn and are stops only twice (stops). A pause holds the loop before the turn is
        charged (hold)."""
        stop = self.hold()
        if stop is not None:
            return stop
        word = self.scope_problem()
        found = self.stops(self.entries(), word, turns=1)
        if found:
            return found[0]
        run_id = f"{self.loop_id}.t{number}"
        try:
            turn = self.append(TURN, {"loop": self.loop_id, "turn": number, "rules": rules, "run_id": run_id},
                               check=lambda e: next(iter(self.stops(e, word, turns=1)), None))
        except Refused as exc:
            return exc.word
        self.open_turn = (number, turn)
        plan_out = self.work / f"t{number}.plan.json"
        made = self.run_child(["plan", self.engagement, "--scope", str(self.scope_path), "--pub", str(self.pub), "--rules", rules,
                            "--calls-out", str(plan_out), "--run-id", run_id, "--expect-scope", self.scope_sha256], False, PLAN_SECONDS)
        if made.timed_out:
            self.turn_end(number, turn, TIMED_OUT, {"step": "plan", "seconds": PLAN_SECONDS, "infrastructure": True})
            return None
        if made.halted:
            # The supervisor stopped the child at a halt it saw: the turn ends here, and the next check names the halt.
            self.turn_end(number, turn, HALTED, {"step": "plan"})
            return None
        entry = self.plan_entry(self.entries(), turn["seq"], rules) if made.code in (PLAN_MADE, PLAN_EMPTY) else None
        if entry is None:
            self.turn_end(number, turn, STOP_PLAN, {"plan_exit": made.code})
            return None
        data = _data(entry)
        candidates, waiting = data.get("candidates"), data.get("needs_signature")
        ranks = [c.get("rank") for c in candidates] if isinstance(candidates, list) and all(isinstance(c, dict) for c in candidates) else None
        if (ranks is None or any(type(r) is not int for r in ranks) or not isinstance(waiting, list) or any(type(r) is not int for r in waiting)
                or (made.code == PLAN_EMPTY) != (not ranks)):
            self.turn_end(number, turn, STOP_PLAN, {"plan_exit": made.code, "plan_entry": entry["seq"]})
            return None
        if not ranks:
            self.turn_end(number, turn, "nothing_to_plan", {"plan_entry": entry["seq"]})
            return None
        eligible = sorted(r for r in ranks if r not in waiting)
        if not eligible:
            self.turn_end(number, turn, "done", {"plan_entry": entry["seq"], "waiting": sorted(waiting)})
            return None
        return self.run_step(number, turn, entry, eligible, sorted(waiting), plan_out)

    def plan_entry(self, entries: list[dict[str, Any]], after: int, rules: str) -> dict[str, Any] | None:
        """The newest `plan` entry after the turn's `loop_turn` for its rule set, made under the loop's scope."""
        made = [e for e in entries if e["seq"] > after and e.get("kind") == PLAN and _data(e).get("rules") == rules
                and _data(e).get("scope_sha256") == self.scope_sha256]
        return made[-1] if made else None

    def run_step(self, number: int, turn: dict[str, Any], entry: dict[str, Any], eligible: list[int], waiting: list[int], plan_out: Path) -> str | None:
        """Check the stops, size the run step from the estimate child, keep ranks 1 to k of the eligible ones for the
        largest k whose worst case fits the budgets, reserve it under the lock, and run the plan's own calls for those
        ranks. The stop met, or None; a step that failed (a child stopped at its time, a size it could not read, a
        run child whose exit gives no outcome of its calls, or one that made more calls under the turn's run id than
        its reserve holds, recorded under `over_reserve` with both numbers) ends the turn with `infrastructure` true,
        is followed by no verify step and is no stop alone."""
        data = _data(entry)
        plan_sha256 = data.get("sha256")
        plan_file = _plan_file(self.home, self.engagement, data.get("file"))
        workers, per_target = PACINGS[self.pacing]
        if not isinstance(plan_sha256, str) or SHA256.fullmatch(plan_sha256) is None or plan_file is None:
            self.turn_end(number, turn, STOP_PLAN, {"plan_entry": entry["seq"]})
            return None
        found = self.stops(self.entries(), self.scope_problem())
        if found:
            self.turn_end(number, turn, "done", {"plan_entry": entry["seq"], "refused": found[0], "left": eligible, "waiting": waiting})
            return found[0]
        est = self.run_child(["plan", "--estimate", str(plan_file), "--pub", str(self.pub), "--json", "--workers", str(workers), "--per-target", str(per_target)], True, ESTIMATE_SECONDS)
        if est.timed_out:
            self.turn_end(number, turn, TIMED_OUT, {"plan_entry": entry["seq"], "step": "estimate", "seconds": ESTIMATE_SECONDS, "infrastructure": True})
            return None
        if est.halted:
            self.turn_end(number, turn, HALTED, {"plan_entry": entry["seq"], "step": "estimate"})
            return None
        jobs = estimate_jobs(est.out, plan_sha256, eligible) if est.code == ESTIMATE_MADE else None
        calls = self.planned_calls(plan_out, plan_sha256, eligible, _data(turn)["run_id"])
        if jobs is None or calls is None:
            self.turn_end(number, turn, "done", {"plan_entry": entry["seq"], "failed": "estimate" if jobs is None else "calls", "infrastructure": True})
            return None
        try:
            estimate_sha256 = json.loads(est.out or b"").get("sha256")
        except (ValueError, AttributeError, RecursionError):
            estimate_sha256 = None
        # The estimate's own hash is kept only as the 64 lower hex digits it is; anything else is no hash.
        if not isinstance(estimate_sha256, str) or SHA256.fullmatch(estimate_sha256) is None:
            estimate_sha256 = None

        def worst(k: int) -> dict[str, int]:
            chosen = eligible[:k]
            # Seconds from the timeout by the supervisor's own most_seconds, and one call for each rank, as it counts
            # the calls it hands the run child itself: no figure of a child's is a count of seconds or calls. The model
            # calls at most each job's model pipe may make, kept only when some job has one, so a plan with no model
            # pipe job reserves as before.
            model = sum(jobs[r][3] for r in chosen)
            return {"calls": k, "seconds": sum(most_seconds(jobs[r][2]) for r in chosen), "requests": sum(jobs[r][0] for r in chosen),
                    **({"model_calls": model} if model else {})}

        entries = self.entries()
        k = next((k for k in range(len(eligible), 0, -1) if budget_problem(entries, self.budgets, **worst(k)) is None), 0)
        if k == 0:
            self.turn_end(number, turn, "done", {"plan_entry": entry["seq"], "left": eligible, "waiting": waiting})
            return STOP_BUDGET
        chosen, size = eligible[:k], worst(k)
        run_id = _data(turn)["run_id"]
        reserved = {"loop": self.loop_id, "turn": number, "step": RUN, "plan": plan_sha256, "plan_entry": entry["seq"], "ranks": chosen,
                   "run_id": run_id, **size, "requests_bound": CAP if all(jobs[r][1] for r in chosen) else "floor", "estimate_sha256": estimate_sha256}
        stop = self.reserve(reserved, size)
        if stop is not None:
            # A stop landed while the plan or the estimate child ran, or while a pause held the step. No reserve was
            # written, so the turn ends here.
            self.turn_end(number, turn, "done", {"plan_entry": entry["seq"], "refused": stop, "left": eligible, "waiting": waiting})
            return stop
        run_file = self.work / f"t{number}.run.json"
        with open(run_file, "x", encoding="utf-8") as fh:
            os.chmod(run_file, 0o600)
            json.dump([c for c in calls if c["rank"] in chosen], fh, indent=2)
        run_seconds = size["seconds"] + k * BUILD_SECONDS + CHILD_SLACK_SECONDS
        ran = self.run_child(["run", "--scope", str(self.scope_path), "--pub", str(self.pub), "--calls", str(run_file), "--workers", str(workers),
                           "--per-target", str(per_target), "--heed-pause", "--expect-scope", self.scope_sha256], False, run_seconds)
        if ran.timed_out:
            self.turn_end(number, turn, TIMED_OUT, {"plan_entry": entry["seq"], "step": "run", "seconds": run_seconds,
                                                    "ranks": chosen, "left": eligible[k:], "waiting": waiting, "infrastructure": True})
            return None
        if ran.halted:
            self.turn_end(number, turn, HALTED, {"plan_entry": entry["seq"], "step": "run", "ranks": chosen, "left": eligible[k:], "waiting": waiting})
            return None
        # Read against the chain: the counted refusals of the turn's run id, and a run child that says calls were
        # refused (RUN_REFUSED) while the chain holds no refusal under that run id, which stops the loop (injected).
        entries = self.entries()
        mine = [e for e in entries if e.get("kind") in (*CALL_KINDS, audit.CALL_STARTED) and _under(e, {run_id})]
        held = [e for e in mine if e.get("kind") in CALL_KINDS and _data(e).get("status") == "refused"]
        # A failed step, whose cause the next stop check names when it is a stop: an exit knight run --calls gives for
        # no outcome of its calls (a signal, a negative exit, or an error of its own, RUN_ERROR among them); RUN_REFUSED with nothing under the
        # run id, a refusal before any call (a scope signed again, a calls file it cannot read); and RUN_FAILED with
        # nothing under it, as a traceback before any call exits.
        # And a run child that made more calls than its reserve holds, which the reserve did not bound.
        counted = step_calls(entries, turn["seq"], run_id)
        over = {"over_reserve": {"counted": counted, "reserved": size["calls"]}} if counted > size["calls"] else {}
        failed = (ran.code not in (RUN_DONE, RUN_FAILED, RUN_REFUSED, RUN_HALTED, RUN_HELD)
                  or (ran.code in (RUN_FAILED, RUN_REFUSED) and not mine) or bool(over))
        more = {"plan_entry": entry["seq"], "ranks": chosen, "left": eligible[k:], "waiting": waiting, "run_exit": ran.code,
                "refusals": sum(1 for e in held if failure.counted(_data(e))), "refusals_unrecorded": ran.code == RUN_REFUSED and bool(mine) and not held,
                **over, **({"infrastructure": True} if failed else {}), **({"held": True} if ran.code == RUN_HELD else {})}
        outcome, stop = "done", None
        # The verify step follows a run that did not halt; a counted refusal ends the turn before it, and a pause the
        # run wrote is the stop check's (verify_step). A run a pause cut short is followed by none either: the next turn
        # waits for knight continue and plans what was left again.
        if (self.verified["campaign"].get("verify") is True and ran.code not in (RUN_HALTED, RUN_HELD) and not more["refusals"] and not more["refusals_unrecorded"]
                and not failed):
            outcome, stop = self.verify_step(number, turn["seq"], run_id, more)
        self.turn_end(number, turn, outcome, more)
        return stop

    def verify_step(self, number: int, after: int, run_id: str, more: dict[str, Any]) -> tuple[str, str | None]:
        """The verify step of a turn, under the run id `<run id>.verify`: the stop check; the size from the dry run
        child, read by verify_groups against the counts the supervisor holds; the groups left after leaving out each
        finding with INCONCLUSIVE_TIMES inconclusive verdicts since the loop started; groups 1 to k for the largest k
        whose worst case fits the budgets, reserved under the lock; and the verify child with exactly those finding ids
        and no approvals, so a replay that needs signed approvals is skipped as `knight verify` skips it. What it did
        goes into `more` under `verify`, and `infrastructure` true when the step failed: a dry run that sized nothing,
        a verify child stopped at its time or whose exit gives no outcome of its replays, or one that made more calls
        under the step's run id, after the turn's `loop_turn` entry `after`, than its reserve holds (`over_reserve`
        under `verify`, with both numbers). The turn's outcome and the stop it met are returned."""
        found = self.stops(self.entries(), self.scope_problem())
        if found:
            more["verify"] = {"refused": found[0]}
            return "done", found[0]
        check_id = f"{run_id}.verify"
        common = ["--scope", str(self.scope_path), "--pub", str(self.pub), "--run-id", check_id]
        dry = self.run_child([VERIFY, self.engagement, *common, "--dry-run", "--json", "--expect-scope", self.scope_sha256], True, SIZE_SECONDS)
        if dry.halted:
            more["verify"] = {"step": "size"}
            return HALTED, None
        groups = verify_groups(dry.out) if dry.code == VERIFY_DONE and not dry.timed_out else None
        if groups is None:
            more.update(verify={"failed": "size"}, infrastructure=True)
            return "done", None
        entries = self.entries()
        current = loop(entries)
        since = current.started["seq"] if current is not None else 0
        seen: dict[str, int] = {}
        for e in entries:
            if e["seq"] > since and e.get("kind") == INCONCLUSIVE and isinstance(_data(e).get("finding"), str) and _data(e).get("reason") != ASKS_ON:
                seen[_data(e)["finding"]] = seen.get(_data(e)["finding"], 0) + 1
        out = sorted(f for f, n in seen.items() if n >= INCONCLUSIVE_TIMES)
        kept = [([f for f in ids if f not in out], calls, seconds) for ids, calls, seconds in groups]
        kept = [g for g in kept if g[0]]
        note: dict[str, Any] = {"inconclusive": out} if out else {}

        def worst(k: int) -> dict[str, int]:
            # Each call at most_seconds of its timeout; a replay call's one send and the group's one control send
            # are the requests, a floor, since a second look at an MCP server sends more.
            return {"calls": sum(g[1] for g in kept[:k]), "seconds": sum(most_seconds(t) for g in kept[:k] for t in g[2]),
                    "requests": sum(g[1] + 1 for g in kept[:k])}

        k = next((k for k in range(len(kept), 0, -1) if budget_problem(entries, self.budgets, **worst(k)) is None), 0)
        ids, left = [f for g in kept[:k] for f in g[0]], [f for g in kept[k:] for f in g[0]]
        if not kept or k == 0:
            more["verify"] = {"findings": [], "left": left, **note}
            return "done", (STOP_BUDGET if kept else None)
        size = worst(k)
        stop = self.reserve({"loop": self.loop_id, "turn": number, "step": VERIFY, "run_id": check_id, "findings": ids, **size, "requests_bound": "floor"}, size)
        if stop is not None:
            more["verify"] = {"refused": stop, "left": ids + left, **note}
            return "done", stop
        workers, _ = PACINGS[self.pacing]
        # As for the run child: each replay call may build or check its image before its own budget starts.
        seconds = size["seconds"] + size["calls"] * BUILD_SECONDS + CHILD_SLACK_SECONDS
        ran = self.run_child([VERIFY, self.engagement, *common, *(x for f in ids for x in ("--finding", f)), "--workers", str(workers),
                              "--heed-pause", "--expect-scope", self.scope_sha256], False, seconds)
        if ran.timed_out:
            more.update(verify={"findings": ids, "left": left, "step": VERIFY, "seconds": seconds, **note}, infrastructure=True)
            return TIMED_OUT, None
        if ran.halted:
            more["verify"] = {"findings": ids, "left": left, "step": VERIFY, **note}
            return HALTED, None
        more["verify"] = {"findings": ids, "left": left, "exit": ran.code, **note}
        # A failed step, as in run_step: an exit knight verify gives for no outcome of its replays (a signal, or a refusal
        # main() catches, such as a finding named here that stopped being a candidate since the dry run), and
        # VERIFY_UNSETTLED with no call or call start under the step's run id, as a traceback before any call exits.
        entries = self.entries()
        mine = any(e.get("kind") in (*CALL_KINDS, audit.CALL_STARTED) and _under(e, {check_id}) for e in entries)
        if ran.code == VERIFY_HELD:
            more["held"] = True
        if ran.code not in (VERIFY_DONE, VERIFY_UNSETTLED, VERIFY_HALTED, VERIFY_HELD) or (ran.code == VERIFY_UNSETTLED and not mine):
            more["infrastructure"] = True
        # The verify child groups the ids it is handed again; more calls than the reserve holds were not bounded by it.
        counted = step_calls(entries, after, check_id)
        if counted > size["calls"]:
            more["verify"]["over_reserve"] = {"counted": counted, "reserved": size["calls"]}
            more["infrastructure"] = True
        return "done", None

    def planned_calls(self, plan_out: Path, plan_sha256: str, ranks: list[int], run_id: str) -> list[dict[str, Any]] | None:
        """The calls the plan child wrote, each with a whole number rank, this plan's hash, the turn's run id and the
        loop's engagement, one for each rank; or None. A call under another run id would fall outside the turn, be
        charged nothing and give its reserve back. The calls are passed on as written: the supervisor reads those four
        fields and nothing else."""
        try:
            calls = json.loads(plan_out.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, ValueError, RecursionError):
            return None
        if not isinstance(calls, list) or any(not isinstance(c, dict) or type(c.get("rank")) is not int or c.get("plan_sha256") != plan_sha256
                                              or c.get("run_id") != run_id or c.get("engagement") != self.engagement for c in calls):
            return None
        held = [c["rank"] for c in calls if c["rank"] in ranks]
        return calls if sorted(held) == sorted(ranks) and len(set(held)) == len(held) else None

    def turn_end(self, number: int, turn: dict[str, Any], outcome: str, more: dict[str, Any]) -> None:
        """`loop_turn_end`, once per turn: refused under the lock when the turn already has one, and holding the chain
        range of the turn and whether it made progress, both read under that lock."""
        data: dict[str, Any] = {"loop": self.loop_id, "turn": number, "outcome": outcome, **more}

        def check(entries: list[dict[str, Any]]) -> str | None:
            mine = [t for t in turns(entries) if t.entry["seq"] == turn["seq"]]
            if not mine or mine[0].end is not None:
                return f"turn {number} of loop {self.loop_id} already has its loop_turn_end"
            data.update(first=turn["seq"], last=entries[-1]["seq"], progress=progress(entries, mine[0]))
            return None

        self.append(TURN_END, data, check=check)
        self.open_turn = None
        # The turn's calls files hold a target's text and are spent: each goes once the turn's end is written.
        for name in (f"t{number}.plan.json", f"t{number}.run.json"):
            (self.work / name).unlink(missing_ok=True)
        self.say(f"turn {number}: {outcome}")
