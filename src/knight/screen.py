"""The live run screen: what an engagement's calls and its campaign loop are doing, read from its verified audit chain.

`view` is a function of the chain's verified entries (audit.entries) and of what its caller passes in: the loop limits
of a scope the caller verified, the operator's public key, whether the engagement is halted, and the time. It opens no
file, keeps nothing between two calls and writes nothing. The counts are the loop's own, made by the ledger in
campaign.py, so the screen and the loop's stops read one figure. `text` prints a view and `streamed` hides its names;
`knight campaign watch` (cli.py `_campaign_watch`) reads the chain and draws them.

What a target, a model or a person wrote stays out of it. A call shows its lane, tool, target, state and failure class,
and never why it was refused, its arguments, its record or its evidence. Every word that ought to come from a closed set
(a call's state, a failure class, a stop, a step) is shown only when it does, and as OTHER when it does not. The names
left, a target's above all, pass _name_shown in `text`, output.terminal and then plain ASCII, so none can move the cursor,
clear the screen or change what a line says. No Joust verdict and no answer of the gate is read, and no module that plans imports this one
(tests/test_screen.py holds both), so what a person sees here decides nothing.
"""

from __future__ import annotations

import math
import textwrap
from collections.abc import Callable, Mapping
from datetime import datetime
from pathlib import Path
from typing import Any

from knight import audit, campaign, failure
from knight.output import terminal as t

SCHEMA = "knight.screen/1"
# How many calls a view lists. Calls still open come first, so a long run never pushes one off the screen unseen, and
# the view counts all of them.
ROWS = 12
# How many waiting ranks of one plan and how many standing pauses the text names, and how wide a lane, a tool and a target may
# print. On a narrow terminal the target gives way first, down to TARGET_LEAST, then the tool.
RANKS = 10
PAUSES = 4
LANE_WIDTH = 8
TOOL_WIDTH, TOOL_LEAST = 16, 8
TARGET_WIDTH, TARGET_LEAST = 44, 20
# On a small terminal: the fewest calls the view keeps before it leaves out a part of its own words, and the narrowest
# window it draws for. SIZE is what it draws for when a terminal does not say how large it is.
LEAST_ROWS = 4
NARROWEST = 20
SIZE = (80, 24)
CUT = "..."
OTHER = "other"
# The states a closing entry gives a call (run.Result.status, osint.Result.status, and reconcile's), then the two of a
# start nothing closed: OPEN while its tool may still run, NO_OUTCOME once a halt or a release settled it.
STATES = ("done", "failed", "refused", "halted", "abandoned")
OPEN, NO_OUTCOME = "open", "no_outcome"
# The steps a turn's reserves name; before the first of them the turn is planning.
STEPS = ("run", "verify")
PLANNING = "plan"
# Every word campaign.py stops a loop with: its STOP_ names and the goal words, so a stop added there is known here.
REASONS = frozenset({word for name, word in vars(campaign).items() if name.startswith("STOP_") and isinstance(word, str)} | set(campaign.GOAL_WORDS))
# Why a view holds no limits.
NO_SCOPE, OTHER_SCOPE, NO_CAMPAIGN = "no_scope", "other_scope", "no_campaign"
LIMITS_WHY = {
    NO_SCOPE: "limits not shown: give --scope and --pub to see them",
    OTHER_SCOPE: "limits not shown: the loop started under another scope than the one given",
    NO_CAMPAIGN: "limits not shown: the scope given has no campaign block",
}


def _data(entry: dict[str, Any]) -> dict[str, Any]:
    data = entry.get("data")
    return data if isinstance(data, dict) else {}


def _word(value: Any, known: tuple[str, ...] | frozenset[str]) -> str:
    """`value` when it is one of the words `known`, and OTHER for anything else."""
    return value if isinstance(value, str) and value in known else OTHER


def _name(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def _seconds(began: Any, ended: datetime | None) -> int | None:
    """Whole seconds from the time text `began` to `ended`, 0 when the clock ran backwards, or None when either cannot be read."""
    start = campaign._moment(began)
    return None if start is None or ended is None else max(0, int((ended - start).total_seconds()))


def _calls(entries: list[dict[str, Any]], turns: Mapping[str, Any], now: datetime) -> list[dict[str, Any]]:
    """One row for each call or lookup of the chain, by the number of the entry that opened it: its `call_started`, or
    its closing entry when the call was refused before any start. A lookup that asked several questions closes with
    several entries, and its row holds the state of the newest. `turns` gives the loop's turn of a run id."""
    rows: dict[int, tuple[dict[str, Any], dict[str, Any] | None]] = {}
    for e in entries:
        if e.get("kind") == audit.CALL_STARTED:
            rows[e["seq"]] = (e, None)
        elif e.get("kind") in campaign.CALL_KINDS:
            start = _data(e).get("start_entry")
            opened = rows.get(start) if type(start) is int else None
            if type(start) is int and opened is not None and opened[0].get("kind") == audit.CALL_STARTED:
                rows[start] = (opened[0], e)
            else:
                rows[e["seq"]] = (e, e)
    open_ = {e["seq"] for e in audit.open_starts(entries)}
    found = []
    for seq, (first, closing) in rows.items():
        data, run_id = _data(first), _data(first).get("run_id")
        state = (OPEN if seq in open_ else NO_OUTCOME) if closing is None else _word(_data(closing).get("status"), STATES)
        cls = failure.of(_data(closing)) if closing is not None else None
        found.append({
            "entry": seq,
            "turn": turns.get(run_id) if isinstance(run_id, str) else None,
            "lane": _name(data.get("lane")),
            "tool": _name(data.get("tool")),
            "target": _name(data.get("target")),
            "state": state,
            "failure_class": None if cls is None else _word(cls, failure.NAMES),
            # A closed call whose kill its daemon did not confirm is open in the ledger's eyes too.
            "may_still_run": seq in open_,
            "seconds": _seconds(first.get("time"), now if closing is None else campaign._moment(closing.get("time"))) if first is not closing else None,
        })
    return found


def _listed(rows: list[dict[str, Any]], most: int) -> list[dict[str, Any]]:
    """The `most` calls a view lists, in the chain's order: those that may still run first, then the newest of the others.
    When more may still run than there is room for, the oldest half and the newest half are kept: a stuck call grows old,
    and the view says how many it does not list."""
    running = [r for r in rows if r["may_still_run"]]
    if len(running) > most:
        running = [*running[: (most + 1) // 2], *(running[-(most // 2):] if most > 1 else [])]
    others = [r for r in rows if not r["may_still_run"]]
    room = most - len(running)
    return sorted([*running, *(others[-room:] if room else [])], key=lambda r: r["entry"])


def _loop(current: campaign.Loop, entries: list[dict[str, Any]]) -> dict[str, Any]:
    """The newest loop: its state, its newest turn with the step that turn is at, and why it stopped."""
    turn = current.turns[-1] if current.turns else None
    step = None
    if turn is not None and turn.end is None:
        step = _word(_data(turn.reserves[-1]).get("step"), STEPS) if turn.reserves else PLANNING
    ends = [e for e in entries if e.get("kind") == campaign.STOPPED and e["seq"] > current.started["seq"] and _data(e).get("loop") == current.id]
    end = _data(ends[0]) if ends else None
    also = end.get("also") if end is not None else None
    number = _data(turn.entry).get("turn") if turn is not None else None
    return {
        "started_entry": current.started["seq"],
        "state": current.state,
        "turns": len(current.turns),
        "turn": number if type(number) is int else None,
        "rules": _name(_data(turn.entry).get("rules")) if turn is not None else None,
        "step": step,
        "stop": _word(end.get("reason"), REASONS) if end is not None else None,
        "also": [_word(word, REASONS) for word in also] if isinstance(also, list) else [],
    }


def _ranks(entries: list[dict[str, Any]], current: campaign.Loop) -> list[dict[str, Any]]:
    """The ranks that waited for a signature in the newest plan of each rule set the loop made under its own scope."""
    signed = _data(current.started).get("scope_sha256")
    newest: dict[str, dict[str, Any]] = {}
    for e in entries:
        rules = _data(e).get("rules")
        if e.get("kind") == campaign.PLAN and e["seq"] > current.started["seq"] and isinstance(rules, str) and _data(e).get("scope_sha256") == signed:
            newest[rules] = e
    found = []
    for rules, e in newest.items():
        waiting = _data(e).get("needs_signature")
        ranks = sorted({r for r in waiting if type(r) is int}) if isinstance(waiting, list) else []
        if ranks:
            found.append({"entry": e["seq"], "rules": rules, "ranks": ranks})
    return found


def view(entries: list[dict[str, Any]], *, engagement: str, now: datetime, limits: Mapping[str, int] | None = None, limits_why: str | None = NO_SCOPE,
         scope_sha256: str | None = None, public_key: Path | None = None, halted: bool = False, verified_scope: dict[str, Any] | None = None) -> dict[str, Any]:
    """What the chain `entries` says at `now`, as one object of schema SCHEMA.

    `limits` is what scope.loop_limits gives for a scope the caller verified and `scope_sha256` that scope's hash
    (decision.scope_sha256); `limits_why` says why there are none. A loop that started under another scope is held to
    that one's limits, so the ones given are then left out (OTHER_SCOPE). `public_key` judges the signed answers to a
    pause, as the loop judges them: with none, every pause that was ever answered still reads as waiting, and
    `answers_read` says so; and by the passkey `verified_scope` asks for (audit.touched). An entry the ledger cannot count raises campaign.CampaignError."""
    current = campaign.loop(entries)
    if limits is not None and current is not None and _data(current.started).get("scope_sha256") != scope_sha256:
        limits, limits_why = None, OTHER_SCOPE
    turns = {run_id: _data(turn.entry).get("turn") for turn in current.turns for run_id in turn.run_ids} if current is not None else {}
    rows = _calls(entries, {k: v for k, v in turns.items() if type(v) is int}, now)
    spent = campaign.spent(entries)
    used = {"turns": spent.turns, "calls": spent.calls, "seconds": math.ceil(spent.seconds), "requests": spent.requests}
    listed = _listed(rows, ROWS)
    running = [r["entry"] for r in rows if r["may_still_run"]]
    return {
        "schema": SCHEMA,
        "engagement": engagement,
        "entry": entries[-1]["seq"] if entries else None,
        "age_seconds": _seconds(entries[-1].get("time"), now) if entries else None,
        "halted": halted,
        "closed": audit.closed_entry(entries) is not None,
        "loop": _loop(current, entries) if current is not None else None,
        "spent": {**used, "requests_at_least": spent.floor},
        "limits": {word: limits[name] for word, name in campaign.LIMITS.items()} if limits is not None else None,
        "limits_why": None if limits is not None else limits_why,
        "waiting": _ranks(entries, current) if current is not None else [],
        "pauses": [{"entry": e["seq"], "kind": e["kind"]} for e in campaign.unanswered(entries, public_key, verified_scope=verified_scope)],
        "answers_read": public_key is not None,
        "calls": listed,
        "calls_total": len(rows),
        "open_total": len(running),
        "oldest_open": running[0] if running else None,
    }


def streamed(shown: dict[str, Any], entries: list[dict[str, Any]], alias: Callable[[str], str]) -> dict[str, Any]:
    """`shown` with the engagement as its alias and each target as `target N`, N its place among the chain's targets in
    the order they first appear, so a target keeps its number for as long as the chain grows and the number says
    nothing of its name. Lane and tool names are left as they are, as knight status leaves them."""
    order: dict[str, int] = {}
    for e in entries:
        name = _name(_data(e).get("target")) if e.get("kind") in (audit.CALL_STARTED, *campaign.CALL_KINDS) else None
        if name is not None:
            order.setdefault(name, len(order) + 1)
    calls = [{**row, "target": None if row["target"] is None else f"target {order[row['target']]}"} for row in shown["calls"]]
    return {**shown, "engagement": alias(shown["engagement"]), "calls": calls}


def _name_shown(value: Any) -> str:
    """A name as this screen prints it: output.terminal's escapes, then every letter left outside plain ASCII as its code,
    since a wide letter breaks a column and one read from right to left can trade places with what stands beside it."""
    return "-" if value is None else t(value).encode("ascii", "backslashreplace").decode("ascii")


def _cut(value: Any, width: int) -> str:
    """A name cut to `width` characters: the escapes are made first, so a name cannot grow past its column by being escaped."""
    shown = _name_shown(value)
    return shown if len(shown) <= width else shown[: max(0, width - len(CUT))] + CUT[: max(0, width)]


def _long(seconds: int | None) -> str:
    if seconds is None:
        return "-"
    minutes, rest = divmod(seconds, 60)
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h{minutes:02}m" if hours else f"{minutes}m{rest:02}s" if minutes else f"{rest}s"


def _loop_line(loop: dict[str, Any] | None) -> str:
    if loop is None:
        return "no campaign loop in this chain"
    said = f"loop {loop['state']} by the chain, {loop['turns']} turn{'' if loop['turns'] == 1 else 's'}"
    if loop["stop"] is not None:
        return f"{said}: {loop['stop']}" + (f", and {', '.join(loop['also'])}" if loop["also"] else "")
    if loop["step"] is not None:
        return f"{said}; turn {'-' if loop['turn'] is None else loop['turn']} of {_cut(loop['rules'], TOOL_WIDTH)} is at its {loop['step']} step"
    return said


def _spent_line(shown: dict[str, Any]) -> str:
    limits, parts = shown["limits"], []
    for word, label in (("turns", "turns"), ("calls", "calls"), ("seconds", "tool seconds"), ("requests", "requests")):
        least = "at least " if word == "requests" and shown["spent"]["requests_at_least"] else ""
        parts.append(f"{label} {least}{shown['spent'][word]}" + (f" of {limits[word]}" if limits is not None else ""))
    # The ledger holds an open turn to its reserve, so these figures can be higher than the calls listed below them.
    held = "; the open turn counts at what it reserved" if shown["loop"]["step"] is not None else ""
    return "spent by the loops: " + ", ".join(parts) + held


def _state(row: dict[str, Any]) -> str:
    """A call's state in one short column. A call that ended and may still run, its kill not confirmed, says open first."""
    if row["may_still_run"] and row["state"] != OPEN:
        return f"{OPEN} ({row['state']})"
    return str(row["state"]) + (f", {row['failure_class']}" if row["failure_class"] is not None else "")


def _call_lines(shown: dict[str, Any], count: int, width: int | None) -> list[str]:
    """The calls: how many there are, what is not listed, and `count` rows at most, each in `width` characters. The target
    is the last column and takes what is left, so its name can run into the edge and into nothing else."""
    rows = _listed(shown["calls"], count)
    lines = [f"calls: {shown['calls_total']}, of which {shown['open_total']} may still run; " + (f"{len(rows)} listed, the newest last" if rows else "none listed")]
    unlisted = shown["open_total"] - sum(1 for row in rows if row["may_still_run"])
    if unlisted:
        lines.append(f"NOT LISTED: {unlisted} more may still run; the oldest is entry {shown['oldest_open']}")
    if width is not None:
        lines = [piece for line in lines for piece in _wrapped(line, width)]
    if not rows:
        return lines
    cells = [(str(row["entry"]), "-" if row["turn"] is None else str(row["turn"]), _long(row["seconds"]), _state(row), row["lane"], row["tool"]) for row in rows]
    entry, turn, took, state = (max(len(head), *(len(cell[n]) for cell in cells)) for n, head in enumerate(("entry", "turn", "time", "state")))
    lane, tool = (max(4, *(min(most, len(_name_shown(cell[n]))) for cell in cells)) for n, most in ((4, LANE_WIDTH), (5, TOOL_WIDTH)))
    # Six gaps of two and the two characters every row starts with.
    left = TARGET_WIDTH if width is None else width - (2 + entry + turn + took + state + lane + tool + 12)
    if left < TARGET_LEAST:
        tool, left = min(tool, TOOL_LEAST), left + tool - min(tool, TOOL_LEAST)
    target = max(len(CUT), min(TARGET_WIDTH, left))
    lines.append(f"  {'entry':>{entry}}  {'turn':>{turn}}  {'time':>{took}}  {'state':<{state}}  {'lane':<{lane}}  {'tool':<{tool}}  target")
    for row, cell in zip(rows, cells, strict=True):
        lines.append(f"  {cell[0]:>{entry}}  {cell[1]:>{turn}}  {cell[2]:>{took}}  {cell[3]:<{state}}  {_cut(cell[4], lane):<{lane}}  {_cut(cell[5], tool):<{tool}}  {_cut(row['target'], target)}")
    return lines


def text(shown: dict[str, Any], commands_for: str | None = None, slow: float | None = None, size: tuple[int, int] | None = None) -> str:
    """The lines for a view. Every value that is no number and no word of a closed set passes _name_shown, and the only line
    breaks are the ones made here. `commands_for` is the engagement id the halt command names, or None for a
    placeholder, so an alias is never printed where a real id must be typed. `slow` is the seconds this view took to make,
    when that is longer than the wait asked for.

    `size` is a terminal's columns and lines. A terminal keeps the last lines printed and lets the first scroll away, so
    under a size the view is never longer than the window less the cursor's line and no line is wider than it. What gives
    way first is the calls down to LEAST_ROWS, then the parts of the highest rank below, then the last rows of the calls,
    then what stands, and last the lines that count the calls. A halt is the first line in any window, and the halt command
    never gives way: where even the two are too long, the halt keeps the lines the command leaves it, one at least. The view
    says when a part was left out, where it has a line for it."""
    named = "ENGAGEMENT" if commands_for is None else _name_shown(commands_for)
    # Each part in the order it prints, with its rank: the higher the rank, the sooner it gives way.
    parts: list[tuple[int, str]] = []
    if shown["halted"]:
        parts.append((0, "HALTED: no new call starts until knight resume"))
    head = _name_shown(shown["engagement"])
    if shown["closed"]:
        parts.append((3, "closed: this engagement takes no new call"))
    parts.append((3, f"{head}: no audit chain on this Knight home yet, so nothing has run" if shown["entry"] is None
                  else f"{head}: chain entry {shown['entry']}, written {_long(shown['age_seconds'])} ago"))
    parts.append((3, _loop_line(shown["loop"])))
    if len(shown["pauses"]) > PAUSES:
        parts.append((4, f"PAUSED: the newest {PAUSES} pauses are named here, and {len(shown['pauses']) - PAUSES} older pauses stand too"))
    for pause in shown["pauses"][-PAUSES:]:
        parts.append((4, f"PAUSED by entry {pause['entry']}, {_name_shown(pause['kind'])}: knight audit acknowledge lifts it"
                      + ("" if shown["answers_read"] else " (give --scope and --pub to leave out the ones already answered)")))
    for plan in shown["waiting"]:
        ranks = ", ".join(str(r) for r in plan["ranks"][:RANKS]) + (f" and {len(plan['ranks']) - RANKS} more" if len(plan["ranks"]) > RANKS else "")
        parts.append((5, f"waited for your signature when planned: ranks {ranks} of plan entry {plan['entry']} ({_cut(plan['rules'], TOOL_WIDTH)})"))
    if shown["loop"] is not None:
        parts.append((6, _spent_line(shown)))
        if shown["limits_why"] is not None:
            parts.append((8, f"  {LIMITS_WHY[shown['limits_why']]}"))
    at = len(parts)  # where the calls print
    parts.append((2, f"stop everything now: knight halt {named} --reason WHY"))
    if shown["loop"] is not None and shown["loop"]["state"] != campaign.ENDED:
        parts.append((7, f"hold the loop: knight pause {named}, until knight continue {named}; end it: Ctrl+C in the terminal knight campaign start runs in"))
    if slow is not None:
        parts.append((8, f"a view of this chain takes {math.ceil(slow)} seconds, so the next one waits as long"))
    parts.append((9, "this screen only reads: Ctrl+C here ends the screen and stops no call"))
    if size is None:
        calls = _call_lines(shown, ROWS, None) if shown["calls"] else []
        return "".join(line + "\n" for line in [*(line for _, line in parts[:at]), *calls, *(line for _, line in parts[at:])])

    width, room = max(size[0], NARROWEST), max(1, size[1] - 1)
    before = [(rank, _wrapped(line, width)) for rank, line in parts[:at]]
    after = [(rank, _wrapped(line, width)) for rank, line in parts[at:]]
    fewest = len(_call_lines(shown, LEAST_ROWS, width)) if shown["calls"] else 0

    def used() -> int:
        return sum(len(lines) for _, lines in [*before, *after])

    left_out, stands = False, True
    while used() + fewest + left_out > room and (fewest or any(rank > 2 for rank, _ in [*before, *after])):
        worst = max(rank for rank, _ in [*before, *after])
        if worst <= 3 and shown["calls"] and fewest > (bare := len(_call_lines(shown, 0, width))):
            fewest = bare  # what stands and how to stop it outrank the rows; the calls are still counted
            continue
        if worst <= 2 and fewest:
            fewest, left_out = fewest - 1, True
            continue
        # The last part of that rank goes, so the first pause named is the last to go.
        for group in (after, before):
            found = [n for n, (rank, _) in enumerate(group) if rank == worst]
            if found:
                del group[found[-1]]
                break
        left_out = left_out or worst < 7
        stands = stands and worst > 3
    calls = []
    # No row takes the lines of a part that outranks it.
    for count in range(ROWS if stands else 0, -1, -1) if shown["calls"] else ():
        calls = _call_lines(shown, count, width)
        if used() + len(calls) + left_out <= room:
            break
    first = [line for rank, group in before if rank == 0 for line in group]
    if used() + left_out > room:
        stop = _wrapped(f"knight halt {named} --reason WHY", width)
        return "".join(line + "\n" for line in [*first[:max(1, room - len(stop))], *stop][:room])
    calls = calls[:max(0, room - used() - left_out)]
    said = ["this window is too small for the whole view"] if left_out else []
    lines = [*first, *said, *(line for rank, group in before if rank != 0 for line in group), *calls, *(line for _, group in after for line in group)]
    return "".join(line[:width] + "\n" for line in lines[:room])


def _wrapped(line: str, width: int) -> list[str]:
    """`line` in pieces of `width` characters at most, broken between words where it can be."""
    return textwrap.wrap(line, width, subsequent_indent="  ", drop_whitespace=True) or [""]
