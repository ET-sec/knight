"""Defender exports (milestone M4): the Joust's verdicts as a MITRE Adversarial Tactics, Techniques, and Common
Knowledge (ATT&CK) Navigator layer, and the calls as an activity log in comma separated values (CSV).

`layer` reads a verified audit chain up to one head and nothing else: no record, no evidence, no key, no file, no
environment and no clock. Of each step it takes the newest `joust_verdict` entry (joust.newest, so a verdict a newer
one supersedes counts for nothing) and the technique ids of the `call` entry that verdict names, as the run loop
wrote them (`attack_ids`: the profile's, or an emulate call's test's own technique, run.tried).
Each technique gets one object, scored and colored by the least detected status among the steps that name it:
`invisible`, then `logged_silent`, then `alerted` (WORST_FIRST). A step with no
verdict adds nothing, so a technique no judged step names is absent. Its comment counts the steps by status and, when
above 0 over those steps, the counts a status alone would hide (`_hidden`): matched alerts another step also matched,
and alerts in a step's window that the status does not count, with the highest priority among them, in the words
section 5 of the report and `knight joust show` use, so a technique whose step such an alert fired during never reads
as plainly invisible, and a shared match never as a detection of its own.

A chain entry is verified by its hash, not by its shape, so every value is checked before use. A verdict whose status
is none of joust.STATUSES, or whose call entry is missing, newer than the verdict or no step the Joust judges
(joust.steps, which judges no call the gate refused), is dropped whole; an id that does not match ATTACK_ID is dropped
alone, and an `attack_ids` value that is not a list counts as one id dropped, its step counted with no technique.
`Layer` counts both, and the command prints the counts. A count beside the status that is not of the shape joust.py
writes is not said.

The document holds fixed words, whole numbers, ids that match ATTACK_ID, and the head's entry number and hash, which a
signed report's header names too. No host, address, path, engagement id or run id reaches it, so one layer serves
both report tiers. It names no ATT&CK release (`versions.attack` is absent), since Knight pins none, and no tactic, so
Navigator shows a technique under every tactic it belongs to. `layer_bytes` gives the one serialization, keys sorted,
so one chain and one head give the same bytes; `knight joust navigator` (cli.py) writes them through ci.write_bytes,
owner-only and outside the Knight home, and appends nothing to the chain.

`log_rows` reads the same chain up to the same kind of head and gives one row per `call` entry, and one per started
call with no outcome at that head (audit.no_outcome_starts) but an OSINT lookup's, in chain order, with
the LOG_COLUMNS: the entry number, the entry's own Coordinated Universal Time (UTC) time, and the call's lane, tool,
profile, target, resolved address, source address, technique ids, status and failure class, each read from that
entry, with the status word of the step's newest `joust_verdict` entry and the counts a status alone would hide from
the same entry (HIDDEN_COLUMNS: whole numbers and Falco priority names), and last, for a cloud-audit call alone, the
cloud account it asked for, whose target is the provider's one host for every account. A replay verdict, an open source
intelligence (OSINT) lookup and every other entry kind but such a start is no row, and the start of an OSINT lookup
(audit.is_lookup) is no row either, since it asked a public source and never the client's target. The row of a start
carries what its `call_started` entry records, its `address` as the resolved address, and the status STARTED_NO_OUTCOME; it has no
profile, technique id, failure class or verdict. A value of the wrong type gives an empty cell, an id
that does not match ATTACK_ID is left out and counted, an `attack_ids` value that is not a list counts as one, and a
verdict whose status is outside joust.STATUSES, or that names no judged step, gives no word and no counts. Every cell passes `cell`: the terminal escapes of output.terminal, the same
escape for half of a surrogate pair (SURROGATE), the parser field cap, then one apostrophe before a cell that starts
with a character a spreadsheet reads as a formula. `log_csv` writes the rows as UTF-8 with no byte order mark, a
header row, minimal quoting and the line endings of Request for Comments (RFC) 4180; `knight audit attempts --format
csv` writes it through ci.write_bytes and appends nothing to the chain.
"""

from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import dataclass
from typing import Any

from knight import actors, audit, failure, joust, output
from knight.parse import FALCO_PRIORITIES, FALCO_RANK, MAX_FIELD

# The Navigator layer format this module writes, and the oldest Navigator release that reads it (the layer format
# 4.5 specification of the mitre-attack/attack-navigator repository).
LAYER_VERSION = "4.5"
NAVIGATOR_VERSION = "4.9.0"
DOMAIN = "enterprise-attack"
NAME = "Knight detection verdicts"
DESCRIPTION = ("The newest Joust verdict of each step Knight ran, by technique. A technique takes the least detected "
               "status among the steps that name it: invisible, then logged_silent, then alerted. A verdict reports "
               "what one Falco file a person supplied showed in the step's window.")
# A technique id as the profiles spell it: the one shape scripts/check_repo.py check_attack_ids holds every profile
# to (a test holds the two patterns equal).
ATTACK_ID = re.compile(r"T[0-9]{4}(\.[0-9]{3})?")
# The Joust's statuses from least detected to most: a technique shared by several steps takes the first it finds.
WORST_FIRST = ("invisible", "logged_silent", "alerted")
SCORES = {"alerted": 100, "logged_silent": 50, "invisible": 0}
COLORS = {"alerted": "#31a354", "logged_silent": "#fdae6b", "invisible": "#de2d26"}
HEAD_SEQ, HEAD_HASH = "audit chain entry", "audit chain entry hash"
NO_ENTRY = "the audit chain has no entry at the --at given"
EMPTY = "the audit chain has no entry, so there is no head to pin the export at"
SHA256 = re.compile(r"[0-9a-f]{64}")


class DefenderError(Exception):
    """An export could not be built, in fixed words."""


@dataclass(frozen=True)
class Layer:
    """The layer document and what went into it: the techniques it holds, the steps whose newest verdict counted,
    the verdicts dropped whole and the ids dropped alone."""

    document: dict[str, Any]
    techniques: int
    steps: int
    dropped_verdicts: int
    dropped_ids: int


def head(entries: list[dict[str, Any]], at: int | None = None) -> dict[str, Any]:
    """The head `{"seq", "hash"}` of a verified chain at entry `at`, or at its last entry when `at` is None."""
    if not entries:
        raise DefenderError(EMPTY)
    if at is None:
        at = len(entries) - 1
    if type(at) is not int or not 0 <= at < len(entries):
        raise DefenderError(NO_ENTRY)
    entry = entries[at]
    seq, digest = entry.get("seq"), entry.get("hash")
    if type(seq) is not int or seq != at or not isinstance(digest, str) or SHA256.fullmatch(digest) is None:
        raise DefenderError(NO_ENTRY)
    return {"seq": seq, "hash": digest}


def _upto(entries: list[dict[str, Any]], pinned: dict[str, Any]) -> list[dict[str, Any]]:
    """The entries up to and including the head `pinned`, which must be an entry of `entries`."""
    seq = pinned.get("seq") if isinstance(pinned, dict) else None
    if type(seq) is not int or head(entries, seq) != {"seq": seq, "hash": pinned.get("hash")}:
        raise DefenderError(NO_ENTRY)
    return entries[: seq + 1]


def _ids(call: Any) -> tuple[set[str], int] | None:
    """The technique ids a `call` entry names and how many it names that fail ATTACK_ID, an `attack_ids` value that is
    not a list counting as one; None when it is no call entry."""
    if not isinstance(call, dict) or call.get("kind") != "call" or not isinstance(call.get("data"), dict):
        return None
    named = call["data"].get("attack_ids")
    if named is None:
        return set(), 0
    if not isinstance(named, list):
        return set(), 1
    kept = {i for i in named if isinstance(i, str) and ATTACK_ID.fullmatch(i) is not None}
    return kept, sum(1 for i in named if not (isinstance(i, str) and ATTACK_ID.fullmatch(i) is not None))


def _judged(cut: list[dict[str, Any]]) -> set[int]:
    """The call entries of the steps the Joust judges (joust.steps): a verdict entry naming any other entry, a call the
    gate refused among them, speaks for no step."""
    return {step["call_entry"] for step in joust.steps(cut)[0]}


# The counts a verdict holds beside its status that the status does not count, with the words a technique's comment
# says them in when above 0 over its steps: the words of section 5 of the report and `knight joust show`, for the
# windows of several steps.
SHARED = "matched alerts another step also matched"
COUNTED = (("unattributed", "alerts in its steps' windows that name no usable address"),
           ("one_address", "alerts in its steps' windows that name a step's address with another source, or its source with another destination"))
# The activity log's columns for the same counts of a row's verdict: a whole number, or a Falco priority name.
HIDDEN_COLUMNS = ("shared_matches", "unattributed_alerts", "unattributed_highest", "one_address_alerts", "one_address_highest")


def _count(value: Any) -> int | None:
    return value if type(value) is int and value >= 0 else None


def _hidden(data: dict[str, Any]) -> dict[str, Any]:
    """The counts a verdict's data holds beside its status, each None when it is not of the shape joust.py writes:
    `shared` a whole number, and `unattributed` and `one_address` each a count with the highest priority among them
    (a Falco priority name, or None for a count of 0)."""
    found: dict[str, Any] = {"shared": _count(data.get("shared"))}
    for key, _words in COUNTED:
        held = data.get(key)
        count = _count(held.get("count")) if isinstance(held, dict) else None
        highest = held.get("highest_priority") if isinstance(held, dict) else None
        well = count is not None and (highest in FALCO_PRIORITIES if count else highest is None)
        found[key] = (count, highest) if well else None
    return found


def _comment(counts: dict[str, int], hidden: list[dict[str, Any]]) -> str:
    """The technique's comment: its steps by status, then each count `_hidden` gives over those steps when above 0."""
    total = sum(counts.values())
    named = ", ".join(f"{counts[status]} {status}" for status in joust.STATUSES if counts[status])
    said = f"{total} {'step' if total == 1 else 'steps'}: {named}"
    shared = sum(h["shared"] or 0 for h in hidden)
    if shared:
        said += f"; {SHARED}: {shared}"
    for key, words in COUNTED:
        held = [h[key] for h in hidden if h[key] is not None and h[key][0] > 0]
        if held:
            highest = min((priority for _count_, priority in held), key=FALCO_RANK.__getitem__)
            said += f"; {words}: {sum(count for count, _priority in held)}, highest {highest}"
    return said


def _plan_of(data: dict[str, Any]) -> str | None:
    """The hash of the plan a call entry's data names (decision.plan_ref, as run.execute writes it), or None for a call that
    names none or names one out of its form."""
    ref = data.get("plan")
    sha = ref.get("sha256") if isinstance(ref, dict) else None
    return sha if isinstance(sha, str) and SHA256.fullmatch(sha) else None


def plan_of(data: Any) -> str | None:
    """`_plan_of` for any entry's data."""
    return _plan_of(data) if isinstance(data, dict) else None


def named_techniques(entry: Any) -> set[str]:
    """The technique ids a `call` entry names in the form of one; none for any other entry."""
    found = _ids(entry)
    return found[0] if found is not None else set()


def _counted_steps(cut: list[dict[str, Any]]) -> tuple[list[tuple[str, set[str], dict[str, Any], str, str | None]], int, int]:
    """The newest verdict of each step of `cut` that the Joust judges, as (status, the technique ids of its call entry,
    the counts its status alone would hide, its call entry's lane or NO_LANE, the plan its call names), in chain order; then the verdicts dropped whole (a status outside
    joust.STATUSES, or a call entry that is missing, newer than the verdict or no judged step) and the ids dropped
    alone. The one reading `layer` and `score` share."""
    judged = _judged(cut)
    counted: list[tuple[str, set[str], dict[str, Any], str, str | None]] = []
    dropped_verdicts = dropped_ids = 0
    for verdict in joust.newest(cut):
        data = verdict["data"]
        status, seq = data.get("status"), data["call_entry"]
        found = _ids(cut[seq]) if seq in judged and 0 <= seq < verdict["seq"] else None
        if status not in joust.STATUSES or found is None:
            dropped_verdicts += 1
            continue
        kept, bad = found
        dropped_ids += bad
        lane = cut[seq]["data"].get("lane")
        counted.append((str(status), kept, _hidden(data), lane if isinstance(lane, str) and actors.NAME_WORD.fullmatch(lane) else NO_LANE,
                        _plan_of(cut[seq]["data"])))
    return counted, dropped_verdicts, dropped_ids


def layer(entries: list[dict[str, Any]], pinned: dict[str, Any]) -> Layer:
    """The Navigator layer of a verified chain at the head `pinned` (`head`), from the newest verdict of each step."""
    cut = _upto(entries, pinned)
    by_technique: dict[str, dict[str, int]] = {}
    hidden_by: dict[str, list[dict[str, Any]]] = {}
    counted, dropped_verdicts, dropped_ids = _counted_steps(cut)
    steps = len(counted)
    for status, kept, hidden, _lane, _plan in counted:
        for technique in kept:
            counts = by_technique.setdefault(technique, dict.fromkeys(joust.STATUSES, 0))
            counts[str(status)] += 1
            hidden_by.setdefault(technique, []).append(hidden)
    techniques = []
    for technique in sorted(by_technique):
        counts = by_technique[technique]
        worst = next(status for status in WORST_FIRST if counts[status])
        techniques.append({"techniqueID": technique, "enabled": True, "score": SCORES[worst], "color": COLORS[worst], "comment": _comment(counts, hidden_by[technique])})
    document = {
        "name": NAME,
        "domain": DOMAIN,
        "versions": {"layer": LAYER_VERSION, "navigator": NAVIGATOR_VERSION},
        "description": DESCRIPTION,
        "techniques": techniques,
        "legendItems": [{"label": status, "color": COLORS[status]} for status in joust.STATUSES],
        "metadata": [{"name": HEAD_SEQ, "value": str(pinned["seq"])}, {"name": HEAD_HASH, "value": pinned["hash"]}],
    }
    return Layer(document, len(techniques), steps, dropped_verdicts, dropped_ids)


def layer_bytes(built: Layer) -> bytes:
    """The layer's one serialization: keys sorted, two space indent, ASCII only, one final newline."""
    return (json.dumps(built.document, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("ascii")


def summary(built: Layer) -> str:
    """What went into the layer, in fixed words and counts, for the line the command prints."""
    if built.steps == 0 and built.dropped_verdicts == 0:
        return "no step has a verdict at this head, so the layer holds no technique"
    return (f"{built.techniques} techniques from {built.steps} steps with a verdict; dropped {built.dropped_verdicts} verdicts "
            f"with a status Knight does not write or no judged step, and {built.dropped_ids} ids that are not technique ids")


# --- the per-profile Joust score --------------------------------------------------------
# An adversary profile's technique list scored against the chain: for each listed technique, in the list's order, the
# least detected status among the steps whose call entry names it (WORST_FIRST, as the layer colors it), or NO_VERDICT
# when no judged step with a verdict names it; and over the steps that name at least one listed technique, how many
# hold each status. It reads what `layer` reads, through the same checks (_counted_steps), and nothing else, and it is
# a read: no file, no chain entry. A technique matches by its id exactly, so a listed T1059 is not met by a step that
# names T1059.004 alone. This module is one no planning or advising module may import (scripts/check_repo.py
# check_joust_blind, a root of its blind_modules, in every import form; tests/test_joust_blind.py), so
# the score cannot rank the next plan's steps.
NO_VERDICT = "no_verdict"
PROFILE_EMPTY = "the profile lists no technique"
PROFILE_BAD_ID = "the profile lists an id that is not a technique id (T and four digits, then a dot and three digits or nothing)"
PROFILE_REPEATED = "the profile lists one technique twice"
PROFILE_MAX = 512
# The lane of a step whose call entry holds none that reads as a lane name; the parentheses keep it apart from every lane.
NO_LANE = "(no lane)"
# The adversary profile itself may give the list. It is read from the chain, where each
# `knight plan --emulate` entry holds the actor it planned under inputs.emulation.actor (its id, its file's SHA-256 and
# its steps), and never from actors/, so an actor file edited after the plan moves no score and whoever holds the chain
# can recompute one. These two words are decision.PLAN and plan.EMULATION, held equal by a test: this module imports no
# planning module.
PLAN_KIND, EMULATION = "plan", "emulation"
ACTOR_BAD_ID = "an actor id is a lower-case letter, then up to 47 lower-case letters, digits or dashes"
ACTOR_UNPLANNED = "no plan of this engagement recorded that actor by this head; plan it with knight plan --emulate, or list the techniques with --technique"
ACTOR_TWO_FORMS = ("this engagement's plans recorded that actor in two forms, from two versions of its file, so no one list is its "
                   "profile; read the score with --at before the second plan, or list the techniques with --technique")
ACTOR_FORM = ("the actor this engagement's plan recorded is not a file hash, steps that each name a technique and a lane, and "
              "techniques not run with a reason Knight knows")
# A step counts for the profile only when its call names one of the plans that recorded the profile: a test
# run by hand, or for another plan, shows nothing of a run of this one, so it is counted apart and said.
ELSEWHERE_WORDS = "steps with a verdict that name a listed technique are of no plan of this profile, so they are not counted"
# Steps another tool ran and Knight only imported hold no step of the Joust, so the score says so rather than count none. Those of a
# finished caldera-import are told apart as `derived`: counts its call entry holds
# (run.imported_steps), never mixed with a verdict, since a step, its host and its end are the server's word alone.
IMPORT = ("emulate", "caldera-import")
DERIVED = "derived"
DERIVED_WORDS = ("That is Caldera's word: Knight saw none of these steps, asked no sensor about them and ties none to a host or to a plan, so "
                 "none of them is a verdict")
IMPORTED = "not_scored"
IMPORTED_WORDS = "steps imported from another tool's run are not scored"


@dataclass(frozen=True)
class Actor:
    """The adversary profile an engagement's plans recorded: its id, its file's SHA-256, the techniques and the lanes its
    steps name, each once, in the order of the steps, each technique Knight never runs with its reason, and the hash of
    each plan that recorded it."""

    id: str
    sha256: str
    techniques: tuple[str, ...]
    lanes: tuple[str, ...]
    not_run: tuple[tuple[str, str], ...] = ()
    plans: tuple[str, ...] = ()


def recorded_actor(entries: list[dict[str, Any]], pinned: dict[str, Any], actor_id: str) -> Actor:
    """The one form of `actor_id` that the plans of a verified chain recorded up to the head `pinned` (`head`). An actor no
    plan recorded, one recorded in two forms and one out of its form are each refused in fixed words."""
    if not isinstance(actor_id, str) or actors.ID.fullmatch(actor_id) is None:
        raise DefenderError(ACTOR_BAD_ID)
    held: list[dict[str, Any]] = []
    plans: list[str] = []
    for entry in _upto(entries, pinned):
        if entry.get("kind") != PLAN_KIND:
            continue
        node = entry.get("data")
        for key in ("inputs", EMULATION, "actor"):
            node = node.get(key) if isinstance(node, dict) else None
        if isinstance(node, dict) and node.get("id") == actor_id:
            if node not in held:
                held.append(node)
            sha = entry["data"].get("sha256")
            if isinstance(sha, str) and SHA256.fullmatch(sha):
                plans.append(sha)
    if not held:
        raise DefenderError(ACTOR_UNPLANNED)
    if len(held) > 1:
        raise DefenderError(ACTOR_TWO_FORMS)
    sha256, steps = held[0].get("sha256"), held[0].get("steps")
    if not isinstance(sha256, str) or SHA256.fullmatch(sha256) is None or not isinstance(steps, list) or not steps:
        raise DefenderError(ACTOR_FORM)
    for step in steps:
        technique, lane = (step.get("technique"), step.get("lane")) if isinstance(step, dict) else (None, None)
        if (not isinstance(technique, str) or ATTACK_ID.fullmatch(technique) is None
                or not isinstance(lane, str) or actors.NAME_WORD.fullmatch(lane) is None):
            raise DefenderError(ACTOR_FORM)
    never = held[0].get("not_run", [])
    if not isinstance(never, list):
        raise DefenderError(ACTOR_FORM)
    not_run = []
    for entry in never:
        technique, reason = (entry.get("technique"), entry.get("reason")) if isinstance(entry, dict) else (None, None)
        if (not isinstance(technique, str) or ATTACK_ID.fullmatch(technique) is None
                or not isinstance(reason, str) or reason not in actors.NOT_RUN):
            raise DefenderError(ACTOR_FORM)
        not_run.append((technique, reason))
    return Actor(actor_id, sha256, tuple(dict.fromkeys(s["technique"] for s in steps)), tuple(dict.fromkeys(s["lane"] for s in steps)),
                 tuple(not_run), tuple(dict.fromkeys(plans)))


@dataclass(frozen=True)
class Score:
    """A profile's score at one head: each listed technique with its status and its steps' counts, the counts of each
    status over the steps that name a listed technique, the steps with a verdict that name none, what `layer` would
    drop, the counts of each status over the same steps by the lane of their call entries, one row a lane by name, and
    the steps that name a listed technique and are of none of the plans the score was asked for."""

    head: dict[str, Any]
    techniques: list[dict[str, Any]]
    counts: dict[str, int]
    steps: int
    outside: int
    dropped_verdicts: int
    dropped_ids: int
    lanes: list[dict[str, Any]]
    elsewhere: int = 0
    imported: dict[str, Any] | None = None


def _whole(value: Any) -> bool:
    return type(value) is int and value >= 0


def _import_held(held: Any) -> bool:
    """Whether an entry's `imported` is of the form run.imported_steps writes."""
    if (not isinstance(held, dict) or held.get("basis") != DERIVED or not isinstance(held.get("operation"), str)
            or not all(_whole(held.get(key)) for key in ("steps", "unnamed", "left_out"))):
        return False
    rows = held.get("techniques")
    if not isinstance(rows, list) or not all(isinstance(row, dict) and isinstance(row.get("technique"), str) and ATTACK_ID.fullmatch(row["technique"])
                                             and _whole(row.get("steps")) and _whole(row.get("succeeded")) and row["succeeded"] <= row["steps"] for row in rows):
        return False
    return len({row["technique"] for row in rows}) == len(rows) and sum(row["steps"] for row in rows) + held["unnamed"] <= held["steps"]


def _imported(cut: list[dict[str, Any]], techniques: list[str]) -> dict[str, Any] | None:
    """What the finished imports of `cut` say of the listed techniques, or None when there is none: how many operations and
    steps, each listed technique they name with its steps and those Caldera calls a success, and the steps that name another
    technique (`outside`), those with no technique id (`unnamed`), and how many techniques an entry had no room for (`left_out`),
    since a listed one may be among them. An operation imported again counts once, by its newest import. One off its form is `unread`."""
    newest: dict[tuple[str, str], dict[str, Any]] = {}
    unread = 0
    for entry in cut:
        data = entry.get("data")
        if entry.get("kind") != "call" or not isinstance(data, dict) or (data.get("lane"), data.get("tool")) != IMPORT or data.get("status") != "done":
            continue
        held = data.get("imported")
        if isinstance(held, dict) and _import_held(held):
            newest[(str(data.get("target")), held["operation"])] = held
        elif held is not None:
            unread += 1
    if not newest and not unread:
        return None
    rows = [row for held in newest.values() for row in held["techniques"]]
    told = [{"technique": t, **{key: sum(row[key] for row in rows if row["technique"] == t) for key in ("steps", "succeeded")}}
            for t in techniques if any(row["technique"] == t for row in rows)]
    return {"basis": DERIVED, "operations": len(newest), "steps": sum(held["steps"] for held in newest.values()), "techniques": told,
            "outside": sum(row["steps"] for row in rows if row["technique"] not in techniques),
            **{key: sum(held[key] for held in newest.values()) for key in ("unnamed", "left_out")}, "unread": unread}


def score(entries: list[dict[str, Any]], pinned: dict[str, Any], techniques: list[str], plans: tuple[str, ...] | None = None) -> Score:
    """The per-profile score of a verified chain at the head `pinned` (`head`) for the profile's `techniques`. With `plans`,
    the hashes of the plans that recorded the profile (Actor.plans), a step counts only when its call names one of them, and
    any other step that names a listed technique is counted in `elsewhere` alone. None counts every step."""
    if not techniques:
        raise DefenderError(PROFILE_EMPTY)
    if len(techniques) > PROFILE_MAX:
        raise DefenderError(f"the profile lists more than {PROFILE_MAX} techniques")
    if any(not isinstance(t, str) or ATTACK_ID.fullmatch(t) is None for t in techniques):
        raise DefenderError(PROFILE_BAD_ID)
    if len(set(techniques)) != len(techniques):
        raise DefenderError(PROFILE_REPEATED)
    cut = _upto(entries, pinned)
    counted, dropped_verdicts, dropped_ids = _counted_steps(cut)
    listed = set(techniques)
    by_technique = {technique: dict.fromkeys(joust.STATUSES, 0) for technique in techniques}
    counts = dict.fromkeys(joust.STATUSES, 0)
    by_lane: dict[str, dict[str, int]] = {}
    steps = outside = elsewhere = 0
    for status, kept, _hidden_counts, lane, plan in counted:
        named = kept & listed
        if not named:
            outside += 1
            continue
        if plans is not None and plan not in plans:
            elsewhere += 1
            continue
        steps += 1
        counts[status] += 1
        by_lane.setdefault(lane, dict.fromkeys(joust.STATUSES, 0))[status] += 1
        for technique in named:
            by_technique[technique][status] += 1
    rows = []
    for technique in techniques:
        held = by_technique[technique]
        worst = next((status for status in WORST_FIRST if held[status]), NO_VERDICT)
        rows.append({"technique": technique, "status": worst, "steps": sum(held.values()), "counts": held})
    return Score({"seq": pinned["seq"], "hash": pinned["hash"]}, rows, counts, steps, outside, dropped_verdicts, dropped_ids,
                 [{"lane": lane, "steps": sum(by_lane[lane].values()), "counts": by_lane[lane]} for lane in sorted(by_lane)], elsewhere, _imported(cut, techniques))


def _named(actor: Actor) -> int:
    """How many techniques the profile names, each once: its steps' and those Knight never runs."""
    return len({*actor.techniques, *(technique for technique, _reason in actor.not_run)})


def score_document(built: Score, actor: Actor | None = None) -> dict[str, Any]:
    """The score as data for `knight joust score --json`: fixed words, technique ids, lane names, whole numbers and the
    head, with the actor's id, file hash, lanes and count of all it names when its techniques came from `actor`."""
    covered = sum(1 for row in built.techniques if row["status"] != NO_VERDICT)
    alerted = sum(1 for row in built.techniques if row["status"] == "alerted")
    return {"head": built.head, "techniques": built.techniques, "listed": len(built.techniques), "with_verdict": covered,
            "alerted": alerted, "steps": built.steps, "counts": built.counts, "outside": built.outside,
            "dropped_verdicts": built.dropped_verdicts, "dropped_ids": built.dropped_ids, "lanes": built.lanes, "elsewhere": built.elsewhere,
            "imported_steps": IMPORTED if built.imported is None else DERIVED, **({"imported": built.imported} if built.imported is not None else {}),
            **({"actor": {"id": actor.id, "sha256": actor.sha256, "lanes": list(actor.lanes), "named": _named(actor),
                          "not_run": [{"technique": technique, "reason": reason} for technique, reason in actor.not_run]}} if actor is not None else {})}


def _held(counts: dict[str, int]) -> str:
    return ", ".join(f"{counts[status]} {status}" for status in joust.STATUSES if counts[status]) or "no step"


def _plural(n: int, one: str) -> str:
    return f"{n} {one}{'' if n == 1 else 's'}"


def _imported_lines(built: Score) -> list[str]:
    """What the imports say, in fixed words: whose word it is first, then a line for each listed technique they name."""
    told = built.imported
    if told is None:
        return []
    lines = []
    if told["operations"]:
        lines = [f"  {DERIVED}: Caldera reports {_plural(told['steps'], 'step')} in {_plural(told['operations'], 'operation')}, and {len(told['techniques'])} of the "
                 f"{len(built.techniques)} techniques above are among them. {DERIVED_WORDS}",
                 *(f"  {row['technique']:<10} {DERIVED:<13} {_plural(row['steps'], 'step')} Caldera reports, {row['succeeded']} of them a success" for row in told["techniques"])]
    if told["left_out"] or told["unnamed"]:
        lines.append(f"  not told apart: {_plural(told['left_out'], 'technique')} past the 512 an import's entry names, and {_plural(told['unnamed'], 'step')} with no "
                     "technique id, so a listed technique may be among them")
    if told["unread"]:
        lines.append(f"  {_plural(told['unread'], 'import')} {'holds' if told['unread'] == 1 else 'hold'} counts Knight does not write, so nothing is said of "
                     f"{'its' if told['unread'] == 1 else 'their'} steps")
    return lines


def score_lines(built: Score, actor: Actor | None = None) -> list[str]:
    """The score in fixed words, one line for the profile, then one per technique in the profile's order. With `actor`, a
    line for it first, then after the techniques one line per lane, the profile's own in its order, and three that say
    how much of all the profile names has a verdict, what is not counted and what is not scored."""
    doc = score_document(built)
    by_status = ", ".join(f"{built.counts[status]} {status}" for status in joust.STATUSES)
    lines = [f"profile score at audit chain entry {built.head['seq']}: {doc['with_verdict']} of {doc['listed']} techniques have "
             f"a verdict, {doc['alerted']} alerted; {built.steps} steps name a listed technique ({by_status}); {built.outside} steps "
             f"with a verdict name none; dropped {built.dropped_verdicts} verdicts and {built.dropped_ids} ids, as the layer drops them"]
    for row in built.techniques:
        lines.append(f"  {row['technique']:<10} {row['status']:<13} {_held(row['counts'])}")
    if actor is None:
        return lines + _imported_lines(built)
    lines += [f"  {line}" for line in actors.not_run_lines([{"technique": technique, "reason": reason} for technique, reason in actor.not_run])]
    by_lane = {row["lane"]: row["counts"] for row in built.lanes}
    for lane in dict.fromkeys((*actor.lanes, *by_lane)):
        said = "" if lane in actor.lanes else "; the profile names no step in this lane"
        lines.append(f"  lane {lane:<18} {_held(by_lane.get(lane, dict.fromkeys(joust.STATUSES, 0)))}{said}")
    return [f"adversary profile {actor.id}, as this engagement's plan recorded it, file SHA-256 {actor.sha256}", *lines,
            f"  with a verdict: {doc['with_verdict']} of the {_named(actor)} techniques the profile names; "
            f"{doc['listed'] - doc['with_verdict']} have none and {_named(actor) - doc['listed']} are never run",
            f"  {built.elsewhere} {ELSEWHERE_WORDS}", *(_imported_lines(built) or [f"  {IMPORTED_WORDS}"])]


# The activity log's columns, in order: the header row names them.
LOG_COLUMNS = ("entry", "time_utc", "lane", "tool", "profile", "target", "resolved_address", "source_address", "technique_ids",
               "status", "failure_class", "verdict", *HIDDEN_COLUMNS, "cloud_subject")
# The call entry keys whose text a row copies, by column.
LOG_TEXT = {"lane": "lane", "tool": "tool", "profile": "profile", "target": "target", "resolved_address": "resolved_address",
            "source_address": "source_address", "status": "status"}
# The status of the row of a started call with no outcome at the head: the tool started and may have reached the
# target, and nothing records how it ended (audit.NO_OUTCOME_WORDS). No call entry writes it.
STARTED_NO_OUTCOME = "started_no_outcome"
# A cell a spreadsheet would read as a formula, or as a cell that opens with a tab or a carriage return, starts with
# one of these; such a cell gets one leading apostrophe.
FORMULA_STARTS = ("=", "+", "-", "@", "\t", "\r")
# Half of a surrogate pair on its own. The chain is ASCII JSON, whose escapes can carry one, output.terminal leaves it
# as it is, and UTF-8 cannot encode it, so `cell` shows it as the escape output.terminal gives a character it shows.
SURROGATE = re.compile("[\ud800-\udfff]")


@dataclass(frozen=True)
class Log:
    """The activity log's rows, one per call entry and one per started call with no outcome but an OSINT lookup's, and
    the ids left out because they do not match ATTACK_ID."""

    rows: list[list[str]]
    dropped_ids: int


def _cloud_subject(data: dict[str, Any]) -> str:
    """The account a cloud-audit call or start names, whose target is the provider's one host; empty for any other lane's."""
    return cell(data.get("subject")) if data.get("lane") == "cloud-audit" else ""


def cell(value: Any) -> str:
    """One CSV cell of a chain value: text only, its terminal escapes shown (output.terminal) and half of a surrogate
    pair shown the same way (SURROGATE), so every cell encodes as UTF-8; then cut to the parser field cap, then guarded
    with one apostrophe when it starts with a formula character. Anything but text is an empty cell."""
    if not isinstance(value, str):
        return ""
    shown = SURROGATE.sub(lambda found: f"\\u{ord(found.group(0)):04x}", output.terminal(value))
    text = shown[:MAX_FIELD]
    return "'" + text if text.startswith(FORMULA_STARTS) else text


def _verdict_words(cut: list[dict[str, Any]]) -> dict[int, dict[str, str]]:
    """The cells of the newest verdict of each step, by its call entry, when its status is one of joust.STATUSES, the
    call entry it names is a judged step's (`_judged`) and the verdict comes after it: the status word, and the counts
    `_hidden` gives as HIDDEN_COLUMNS (a count not of the shape joust.py writes gives empty cells)."""
    judged = _judged(cut)
    words: dict[int, dict[str, str]] = {}
    for verdict in joust.newest(cut):
        seq, status = verdict["data"]["call_entry"], verdict["data"].get("status")
        if status in joust.STATUSES and seq in judged and type(verdict.get("seq")) is int and 0 <= seq < verdict["seq"]:
            hidden = _hidden(verdict["data"])
            shared = hidden["shared"]
            unattributed, one_address = hidden["unattributed"] or (None, None), hidden["one_address"] or (None, None)
            words[seq] = {"verdict": str(status), "shared_matches": "" if shared is None else str(shared),
                          "unattributed_alerts": "" if unattributed[0] is None else str(unattributed[0]),
                          "unattributed_highest": unattributed[1] or "",
                          "one_address_alerts": "" if one_address[0] is None else str(one_address[0]),
                          "one_address_highest": one_address[1] or ""}
    return words


def log_rows(entries: list[dict[str, Any]], pinned: dict[str, Any]) -> Log:
    """The activity log of a verified chain at the head `pinned` (`head`): one row per `call` entry and one per started
    call with no outcome at that head (audit.no_outcome_starts), in chain order. The start of an OSINT lookup
    (audit.is_lookup) gives no row, as no lookup does."""
    cut = _upto(entries, pinned)
    words = _verdict_words(cut)
    open_ = {e["seq"] for e in audit.no_outcome_starts(cut) if not audit.is_lookup(e)}
    rows: list[list[str]] = []
    dropped = 0
    for entry in cut:
        data, seq = entry.get("data"), entry.get("seq")
        if seq in open_ and isinstance(data, dict):
            rows.append(_started_row(entry, data))
            continue
        if entry.get("kind") != "call" or not isinstance(data, dict) or type(seq) is not int:
            continue
        named = data.get("attack_ids")
        ids = [i for i in named if isinstance(i, str) and ATTACK_ID.fullmatch(i) is not None] if isinstance(named, list) else []
        dropped += len(named) - len(ids) if isinstance(named, list) else (0 if named is None else 1)
        # The class the text listing prints: none for a call that finished, else its own or its marks' (failure.of).
        cls = failure.of(data) if data.get("status") != "done" else None
        by_column = {
            "entry": str(seq),
            "time_utc": cell(entry.get("time")),
            **{column: cell(data.get(key)) for column, key in LOG_TEXT.items()},
            "technique_ids": " ".join(dict.fromkeys(ids)),
            # A finished call that did not do all it was asked (failure.partial) is no done one in the log.
            **({"status": "partial"} if data.get("status") == "done" and data.get("partial") is not None else {}),
            "failure_class": cell(cls),
            "verdict": words.get(seq, {}).get("verdict", ""),
            # The count cells pass the guard every text cell passes, so the shape check in `_hidden` is not all that
            # keeps a formula out of them.
            **{column: cell(words.get(seq, {}).get(column, "")) for column in HIDDEN_COLUMNS},
            "cloud_subject": _cloud_subject(data),
        }
        rows.append([by_column[column] for column in LOG_COLUMNS])
    return Log(rows, dropped)


def _started_row(entry: dict[str, Any], data: dict[str, Any]) -> list[str]:
    """The row of a started call with no outcome: what its `call_started` entry records, the address it resolved
    (`address`) and the guard's source address when the commit had one, under the status STARTED_NO_OUTCOME. A start
    records no profile, technique id or failure class, and no verdict names it, so those cells are empty."""
    source = data.get("source")
    by_column = {
        "entry": str(entry["seq"]),
        "time_utc": cell(entry.get("time")),
        **{column: cell(data.get(column)) for column in ("lane", "tool", "target")},
        "resolved_address": cell(data.get("address")),
        "source_address": cell(source.get("address") if isinstance(source, dict) else None),
        "status": STARTED_NO_OUTCOME,
        "cloud_subject": _cloud_subject(data),
    }
    return [by_column.get(column, "") for column in LOG_COLUMNS]


def log_csv(rows: list[list[str]]) -> bytes:
    """The activity log's one serialization: a header row of LOG_COLUMNS, then `rows` as given, minimal quoting, each
    line ended by a carriage return and a line feed, UTF-8 with no byte order mark."""
    text = io.StringIO()
    writer = csv.writer(text, lineterminator="\r\n", quoting=csv.QUOTE_MINIMAL)
    writer.writerow(LOG_COLUMNS)
    writer.writerows(rows)
    return text.getvalue().encode("utf-8")


def log_summary(built: Log) -> str:
    """What went into the log, in fixed words and counts, for the line the command prints. It counts the rows the log
    lists and nothing else, so an OSINT lookup's start, which is no row, is in no count."""
    if not built.rows:
        return "no call entry at this head, so the log holds the header row alone"
    status = LOG_COLUMNS.index("status")
    started = sum(row[status] == STARTED_NO_OUTCOME for row in built.rows)
    also = f" and {started} for started calls with no outcome, whose tool may have reached the target" if started else ""
    return f"{len(built.rows)} rows, one per call entry{also}; left out {built.dropped_ids} ids that are not technique ids"
