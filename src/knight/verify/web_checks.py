"""The judge of a request smuggling finding and a cache poisoning one: whether fresh scans show the same hole again.

smugglex (web lane, its scan profile) runs four request smuggling checks on one
origin, and the Web Cache Vulnerability Scanner (WCVS) runs a list of cache
poisoning techniques. Each says of every one whether it found the origin
vulnerable, and the parser keeps that in `web_checks` (parse.smugglex_json_v1
and parse.wcvs_json_v1). A finding is one check or one technique that said so
(findings.candidate_web_check). The verifier runs the same scan again, as many
times as the type's row says, and `judge(finding, scans)` reads the record of
the finding's check or technique in each. It returns a Verdict:

- `reproduced` when every fresh scan finished and says vulnerable for it;
- `inconclusive` for anything else: a scan that did not finish or whose output
  was refused, one that does not name the check once, one in which the check
  failed or was abandoned, and one that did not show it.

There is no `not_reproduced` here. A lane that cannot prove that the target
answered never says a hole is gone, and neither tool can:
smugglex skips a payload whose connection was refused or reset without a word,
and WCVS's proxy counts the requests that were answered and not what the
answers were, so a site that began to turn the scan away reads as a mended one.
A finding of these two types leaves the list only when a person closes it, for
good: no later scan brings it back
(knight findings reject), as every finding of exploit class work does.

One name can lead to two machines, so a scan that asked another address than
the newest scan that reported the finding says nothing by what it did not see,
and the reason says that. Scans that all show the hole may reproduce it
wherever the name led them, and the reason counts the ones that asked
elsewhere.

A check that said vulnerable on what a gateway or a limit on the caller says as
well shows nothing, however often it comes (doubt): the finding stays open.

smugglex judges by time, so its row asks for three scans. WCVS judges by what a
reply holds and sends thousands of requests, so its row asks for one.

The judge is pure: no I/O but the table read on first use, no clock, no model,
no network, and it makes no call. It reads closed words and booleans the parser
made, and no text a target wrote; its reasons are fixed words and counts.

The rows live in catalog/verification.yaml under `web_checks`, one for each
type. `table()` loads and checks them on first use, never at import, and its
hash covers that part and the table's version alone, so it moves no other
part's hash, and it covers every number the judge decides by.
"""

from __future__ import annotations

import functools
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, NamedTuple

import yaml

from knight import parse
from knight.verify import VerifyError, web

TABLE_PATH = web.TABLE_PATH
PART = "web_checks"
SMUGGLING, POISONING = "web.request_smuggling", "web.cache_poisoning"


class Kind(NamedTuple):
    """One of the two types: the field that names what was found, in the finding's standards and in a record alike, the
    words it may hold, and what the reasons call it."""

    field: str
    words: tuple[str, ...]
    called: str


KINDS = {SMUGGLING: Kind("check", parse.SMUGGLEX_CHECKS, "check"),
         POISONING: Kind("technique", tuple(parse.WCVS_TECHNIQUES.values()), "technique")}
# The most fresh scans a row may ask for: each is a signed call of its own.
MOST_SCANS = 3
# The one value `not_reproduced` may have until a record can prove that every request was answered.
NEVER = "never"

Scans = Sequence[Sequence[Mapping[str, Any]] | None]


class Table(NamedTuple):
    """The two rows as loaded and checked."""

    sha256: str  # of the part's canonical JSON, with the table's version
    rows: dict[str, Any]


class Verdict(NamedTuple):
    """What the fresh scans showed: the result, how many of them showed the hole, how many the row asks for, the
    criteria rows' hash, and why."""

    result: str
    shown: int
    scans: int
    criteria_sha256: str
    reason: str


def table_problems(doc: Any) -> list[str]:
    """What is wrong with the web_checks part of a parsed table, one line each; empty when it may be used."""
    body = doc.get("verification") if isinstance(doc, dict) else None
    part = body.get(PART) if isinstance(body, dict) else None
    if not isinstance(part, dict) or list(part) != list(KINDS):
        return [f"{TABLE_PATH}: verification.{PART} holds one row for each of {' and '.join(KINDS)}, and no other"]
    return [f"{TABLE_PATH}: {PART}.{key}: the row holds scans, a whole number from 1 to {MOST_SCANS}, and not_reproduced, {NEVER}"
            for key, row in part.items()
            if not isinstance(row, dict) or set(row) != {"scans", "not_reproduced"} or type(row["scans"]) is not int
            or not 1 <= row["scans"] <= MOST_SCANS or row["not_reproduced"] != NEVER]


def load(root: Path) -> dict[str, Any]:
    """The table under `root`, its web_checks part checked; VerifyError says what is wrong."""
    try:
        doc = yaml.safe_load((root / TABLE_PATH).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise VerifyError(f"cannot read {TABLE_PATH}: {exc}") from exc
    problems = table_problems(doc)
    if problems:
        raise VerifyError("; ".join(problems))
    table: dict[str, Any] = doc
    return table


@functools.cache
def table() -> Table:
    """The rows under the repository root, loaded and checked on first use; VerifyError says what is wrong, and is not cached."""
    body = load(web._root())["verification"]
    rows: dict[str, Any] = body[PART]
    return Table(web.table_sha256({"verification": {"version": body.get("version"), PART: rows}}), rows)


def scans(kind: str) -> int:
    """How many fresh scans a verdict on a finding of type `kind` rests on."""
    count: int = table().rows[kind]["scans"]
    return count


def named(finding: Mapping[str, Any]) -> tuple[str, str] | None:
    """The finding's type and the check or technique it names, or None when it names none of the two types' own."""
    standards = finding.get("standards")
    if not isinstance(standards, Mapping) or not isinstance(standards.get("type"), str) or standards["type"] not in KINDS:
        return None
    kind = KINDS[standards["type"]]
    word = standards.get(kind.field)
    return (standards["type"], word) if isinstance(word, str) and word in kind.words else None


# What a check or a technique that said vulnerable may rest on that is no word of the target's, each as the reason that follows
# "fresh scan n of m" (no status of 408, 429 or 5xx,
# before, in or after the attack, counts for a finding).
GATEWAY, AFTERWARDS, CONTROL, UNREAD = "gateway", "afterwards", "control", "unread"
DOUBTS = {
    GATEWAY: "said vulnerable on a status of 408, 429 or 500 and above, which a gateway or a limit on the caller gives as well, so it is no word of the target's",
    AFTERWARDS: "said vulnerable, but the ordinary requests after the attack were answered otherwise too, its record does not keep by what, and a limit on "
                "the caller does that as well",
    CONTROL: "said vulnerable on an attack that was answered, and its control request was answered otherwise, its record does not keep by what, and a limit "
             "on the caller does that as well",
    UNREAD: "said vulnerable on an answer whose status its record does not hold",
}


def doubt(kind: str, record: Mapping[str, Any]) -> str | None:
    """The word of DOUBTS for a record that said vulnerable, or None when it rests on more than any of them. smugglex prints no
    status of its ordinary requests, and keeps a finding when most of those after the attack were answered otherwise, or its
    control was. So each is doubted, and a record that does not say too, but for the control of an attack that met silence: that
    differs from every page. A cache technique is doubted when every check of it met such a status (parse._wcvs_void)."""
    if kind == SMUGGLING:
        if any(type(record.get(key)) is int and parse.no_word_of_the_targets(record[key]) for key in ("attack_status", "normal_status")):
            return GATEWAY
        silent = record.get("silent") is True
        if type(record.get("normal_status")) is not int or (type(record.get("attack_status")) is not int and not silent):
            return UNREAD
        if record.get("followup") is not False:
            return AFTERWARDS
        return None if silent or record.get("control") is False else CONTROL
    void, checks, changed = record.get("void"), record.get("checks"), record.get("status_changed")
    if type(void) is not int:
        return UNREAD if type(changed) is int and changed > 0 and changed == checks else None
    return GATEWAY if void > 0 and void == checks else None


def shows(kind: str, word: str, records: Any, elsewhere: bool = False) -> str | None:
    """None when one finished scan's records show the hole `word` names, and else why they do not, in fixed words that
    follow "fresh scan n of m". `elsewhere` says that the scan asked another address than the newest scan that reported it."""
    row = KINDS[kind]
    if records is None:
        return "did not finish or its output was refused"
    if isinstance(records, (str, bytes, Mapping)) or not isinstance(records, Sequence) or not all(isinstance(r, Mapping) for r in records):
        return "gave no list of records"
    held = [r for r in records if r.get(row.field) == word]
    if len(held) != 1:
        return f"names the {row.called} {len(held)} times, and a verdict needs one record of it"
    record = held[0]
    if type(record.get("vulnerable")) is not bool:
        return f"does not say whether the {row.called} found the origin vulnerable"
    if kind == SMUGGLING and record.get("run") != "ran":
        return "did not run the check to its end"
    if record["vulnerable"] and (weak := doubt(kind, record)) is not None:
        return DOUBTS[weak]
    if elsewhere and not record["vulnerable"]:
        return "did not show it, and it asked another address of the target than the newest scan that reported it, so that says nothing of this one"
    return None if record["vulnerable"] else f"did not show it, and Knight cannot tell a mended site from one that turned the {row.called} away"


def judge(finding: Mapping[str, Any], fresh: Scans, elsewhere: Sequence[bool] = ()) -> Verdict:
    """The verdict the records of the finding's fresh scans give, in the order the scans ran, None for one that did not
    finish: reproduced when each shows it, and inconclusive otherwise, whatever the rest of them say. `elsewhere` says of
    each scan whether it asked another address than the newest scan that reported the finding (shows), none when left out."""
    held, criteria = named(finding), table().sha256
    if held is None:
        return Verdict("inconclusive", 0, 0, criteria, "the finding names no check or technique of the table, so no scan can judge it")
    kind, word = held
    asked = scans(kind)
    if isinstance(fresh, (str, bytes, Mapping)) or not isinstance(fresh, Sequence) or len(fresh) != asked:
        return Verdict("inconclusive", 0, asked, criteria, f"a verdict needs {asked} fresh scan{'' if asked == 1 else 's'} of the finding's origin, and no other number")
    away = list(elsewhere) or [False] * asked
    if len(away) != asked:
        return Verdict("inconclusive", 0, asked, criteria, "the fresh scans do not each say which address they asked")
    misses = [shows(kind, word, records, there) for records, there in zip(fresh, away, strict=True)]
    shown = misses.count(None)
    if shown == asked:
        moved = f"; {sum(away)} of them asked another address of the target than the newest scan that reported it" if any(away) else ""
        return Verdict("reproduced", shown, asked, criteria, f"{asked} of {asked} fresh scans show it{moved}")
    n, why = next((n, miss) for n, miss in enumerate(misses, 1) if miss is not None)
    return Verdict("inconclusive", shown, asked, criteria, f"{shown} of {asked} fresh scans show it: fresh scan {n} of {asked} {why}")
