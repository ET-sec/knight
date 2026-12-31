"""Defender exports (milestone M4): the Joust's verdicts as a MITRE Adversarial Tactics, Techniques, and Common
Knowledge (ATT&CK) Navigator layer, and the calls as an activity log in comma separated values (CSV).

`layer` reads a verified audit chain up to one head and nothing else: no record, no evidence, no key, no file, no
environment and no clock. Of each step it takes the newest `joust_verdict` entry (joust.newest, so a verdict a newer
one supersedes counts for nothing) and the technique ids of the `call` entry that verdict names, as the run loop
copied them from the profile (`attack_ids`). Each technique gets one object, scored and colored by the least detected
status among the steps that name it: `invisible`, then `logged_silent`, then `alerted` (WORST_FIRST). A step with no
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
the same entry (HIDDEN_COLUMNS: whole numbers and Falco priority names). A replay verdict, an open source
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

from knight import audit, failure, joust, output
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


def layer(entries: list[dict[str, Any]], pinned: dict[str, Any]) -> Layer:
    """The Navigator layer of a verified chain at the head `pinned` (`head`), from the newest verdict of each step."""
    cut = _upto(entries, pinned)
    judged = _judged(cut)
    by_technique: dict[str, dict[str, int]] = {}
    hidden_by: dict[str, list[dict[str, Any]]] = {}
    steps = dropped_verdicts = dropped_ids = 0
    for verdict in joust.newest(cut):
        data = verdict["data"]
        status, seq = data.get("status"), data["call_entry"]
        found = _ids(cut[seq]) if seq in judged and 0 <= seq < verdict["seq"] else None
        if status not in joust.STATUSES or found is None:
            dropped_verdicts += 1
            continue
        kept, bad = found
        steps += 1
        dropped_ids += bad
        hidden = _hidden(data)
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


# The activity log's columns, in order: the header row names them.
LOG_COLUMNS = ("entry", "time_utc", "lane", "tool", "profile", "target", "resolved_address", "source_address", "technique_ids",
               "status", "failure_class", "verdict", *HIDDEN_COLUMNS)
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
