"""The infra judge: whether three fresh nuclei calls reproduce an infra finding.

An infra lane finding comes from a nuclei call whose parse.nuclei_jsonl_v1 records named one template of the image's
list at the call's target and port. The verifier makes three more nuclei calls of the
same target, port and set, and the parser makes each call's match records. The calls are small ones first: they ask for the templates that matched at
the origin and no other (`matched`). **Small calls may confirm a finding and never drop one.** When none of the three names a finding of a set of DROPS, three
whole calls follow, each of the templates at least as severe as the finding's own (`pick`), and they alone can drop it. `judge(finding, calls)` reads
the records of the finding's template among each call's, as the template's criteria row says, and returns a Verdict:

- `reproduced` when each of the three calls ran, its output was parsed, and it names the finding's template, each of
  its records of the template with the finding's severity. A run is counted once however many records it holds of
  the template: nuclei prints one line for each request of a template that matches, so an unchanged service names one
  template several times in one run (tests/fixtures/nuclei: Ollama twice, Flowise four times);
- `not_reproduced` when none of three whole calls names it **and in each of the three every request nuclei sent got a plain
  answer**, from the address the finding was last seen at, which the caller says (`same_address`),
  and the set that found it is one of DROPS. containers/nuclei/scan.py counts the status codes of all the answers of a run together and
  not by template, and the parser keeps them as the run's one summary record. So nobody can say which template a refusal met, and a
  run counts only when it ran whole, which the caller says (`whole`), and each code it drew is one of ANSWERS: one
  redirect or one refusal among them all leaves the finding open;
- `inconclusive` otherwise: a call that did not finish or whose output was refused (None), a count of calls other
  than CALLS, records out of shape, two summaries in one run, a severity other than the finding's, one or two of the
  three naming it, none of three small calls naming it, and none of the three naming it while any run was blocked, redirected, cut short or silent anywhere, while a call
  reached another address, or while the match is its own proof: a default password that opened, a file that was read.
  **Absence is never read from a block or from silence**: such a run cannot tell a fixed service from a filtered one.

What a verdict rests on is nuclei's word: a match is the template's own condition met by replies Knight never reads,
since the record keeps no reply (parse.nuclei_jsonl_v1). So every verdict carries BASIS, the parser's word for that
(derived), and never `observed`, whatever the template checks. The same holds for a Metasploit check once its
parser lands.

A template whose match needs a condition a fresh call cannot meet again, such as a first request after a restart, reads
one of three, which is inconclusive and never dropped; known-gaps.md says so.

The judge is pure: no I/O but the table read on first use, no clock, no model, no network, and it makes no call. It
reads the template id, the severity word and the summary's counts alone, each of which the parser already held to its
form and to the image's own templates (parse.NUCLEI_CLAIMS), and its reason holds fixed words.

The rows live in catalog/verification.yaml under `infra`, one for each set of the image's list (SETS), each
the same rule for every template of it. `table()` loads and checks them on first use, never at import, and its hash covers the infra
part, the table's version, the image's whole list of templates, ANSWERS and DROPS, so nothing that decides a verdict can change under its hash, and the rows move no
other lane's. It covers the words of every reason, the droppable templates, the severities and the judge's own number (JUDGE)
too, since the reader compares each: a word mended under an unmoved hash would read as a forged verdict.
"""

from __future__ import annotations

import functools
import hashlib
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, NamedTuple

import yaml

from knight import nuclei_list, nuclei_rows, parse
from knight.verify import VerifyError, web

TABLE_PATH = web.TABLE_PATH
# A change of this number needs a way of its own for older verdicts: the reader counts a verdict's calls before it asks for its table.
CALLS = 3  # fresh nuclei calls a verdict rests on: "verified 3 of 3"
TYPE = "infra.nuclei_match"  # the finding type the rows judge, as a finding's standards name it
# The sets a call can run, the scan first; one of parse.NUCLEI_GONE alone is judged no more and has no row.
SETS = tuple(name for name in parse.NUCLEI_TEMPLATES if name in nuclei_list.sets())
# Each row: the fields each fresh call's record of a template of the set must share with the finding.
RULE = {"same": ["template", "severity"], "calls": CALLS}
# What a verdict rests on: nuclei matched the template's own condition; Knight saw no reply of its own.
BASIS = "derived"
# The status codes that say the server looked and answered: a success, or that nothing is there or takes the method. A
# closed list, stricter than the report's list of blocks (401, 403, 407, 429 and any 5xx): a redirect may lead to a
# sign-in page in front of the service, and a filter may answer any other 4xx.
ANSWERS = frozenset((*(str(status) for status in range(200, 300)), "404", "405", "410"))
# The status codes of a block, with every 5xx: the report counts each one a target drew.
BLOCKS = frozenset(("401", "403", "407", "429"))
STATUS = re.compile(r"[1-5][0-9]{2}")
# The sets whose findings three plain answers may drop: the ones that need no signature. A match of another set is the proof itself,
# and lies in evidence; a status is the weakest word there is, and a filter that has learned the path gives the same.
# Only a person closes such a finding, and that is for good, where a verdict's drop is not.
DROPS = ("detect",)
# The fixed words of a verdict's reason.
REPRODUCED = "each of the three fresh nuclei calls names the template, with the finding's severity"
GONE = ("none of the three fresh nuclei calls names the template, and in each every request nuclei sent got a plain "
        "answer, from the address the finding was last seen at")
MOVED = ("each of the three fresh nuclei calls names the template, with the finding's severity, but not each is known to have reached "
         "the address the finding was last seen at, so what is verified is the machine that answered")
# None of three names it, each answered, and yet no drop.
PROOF = ("none of the three fresh nuclei calls names the template, but a match of its set is the proof itself and lies in evidence, "
         "so no status drops the finding. It may stay open; look again before you reject it, since no later call brings back a "
         "finding a person rejected")
ELSEWHERE = ("none of the three fresh nuclei calls names the template, and not each of them is known to have reached the address the "
             "finding was last seen at, so they cannot judge the finding")
# None of three names it, and the three asked for the matched templates alone.
SMALL = ("none of the three fresh nuclei calls names the template, and they asked for the matched templates alone, which may confirm a finding "
         "and never drop it: three calls with the finding's whole list come next, in this knight verify or the next one")
# None of three names it, but a run was blocked, redirected, cut short or silent, so it is never a drop.
UNANSWERED = ("none of the three fresh nuclei calls names the template, and their records do not show that the target answered "
              "every request nuclei sent plainly, so they cannot judge the finding")
SUMMARIES = "a fresh nuclei call's records hold more than one summary, and a run has one"
SOME = "some but not all of the three fresh nuclei calls name the template, so they cannot judge the finding"
FAILED = "a fresh nuclei call did not finish or its output was refused, so the calls cannot judge the finding"
COUNT = "a verdict rests on exactly three fresh nuclei calls"
SHAPE = "a fresh nuclei call's output is not a list of match records of the parser's shape"
SEVERITY = "a fresh nuclei call names the template with another severity than the finding's"
UNJUDGED = f"the finding names no {TYPE} of a template the table holds, so no call can judge it"
# Every reason `judge` gives, under the table's hash.
REASONS = (REPRODUCED, MOVED, GONE, PROOF, ELSEWHERE, SMALL, UNANSWERED, SUMMARIES, SOME, FAILED, COUNT, SHAPE, SEVERITY, UNJUDGED)
# The judge's own number: it goes up by one with every change of what `judge`, or the lane's row that hands it the calls, answers.
# The table's hash covers it, so a verdict of an older judge reads as another table's and never as a forged one.
# 2: a finding is dropped only when each run was whole and every answer plain, and a call that one and the same reply answered at every address but the front
# page is handed on without its word that it was answered.
# 3: three calls for the matched templates alone may confirm a finding and never drop one (SMALL).
JUDGE = 3

Calls = Sequence[Sequence[Mapping[str, Any]] | None]


class Table(NamedTuple):
    """The infra rows as loaded and checked."""

    sha256: str  # of the infra part's canonical JSON, with the table's version and what `held` in `table` names
    rows: dict[str, Any]


class Verdict(NamedTuple):
    """What the three fresh calls showed: the result, how many named the template (None when they cannot say), the
    basis, the criteria rows' hash, and why."""

    result: str
    named: int | None
    basis: str
    criteria_sha256: str
    reason: str


def table_problems(doc: Any) -> list[str]:
    """What is wrong with the infra part of a parsed table, one line each; empty when it may be used."""
    body = doc.get("verification") if isinstance(doc, dict) else None
    part = body.get("infra") if isinstance(body, dict) else None
    if not isinstance(part, dict) or set(part) != set(SETS):
        return [f"{TABLE_PATH}: verification.infra holds one row for each set of the image's list ({', '.join(SETS)}) and no other"]
    return [f"{TABLE_PATH}: infra.{key}: the row holds same, template and severity, and calls, {CALLS}"
            for key, row in part.items() if row != RULE]


def load(root: Path) -> dict[str, Any]:
    """The table under `root`, its infra part checked; VerifyError says what is wrong."""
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
    """The infra rows under the repository root, loaded and checked on first use; VerifyError says what is wrong, and is
    not cached."""
    body = load(web._root())["verification"]
    rows: dict[str, Any] = body["infra"]
    # ANSWERS and DROPS decide a drop as much as a row does, so a verdict's hash covers them too.
    # So do the templates of those sets, each template's severity, the words and the judge's number. The list goes in whole as well: how many
    # requests a template sends and at which ports decide whether a fresh run was whole, so a verdict by another list is one of another table.
    held = {"version": body.get("version"), "infra": rows, "answers": sorted(ANSWERS), "drops": list(DROPS),
            "droppable": sorted(t for name in DROPS for t in parse.NUCLEI_TEMPLATES[name]), "severities": {t: said[0] for t, said in sorted(parse.NUCLEI_CLAIMS.items())},
            "reasons": list(REASONS), "judge": JUDGE, "list": hashlib.sha256(nuclei_rows.ROWS.encode()).hexdigest()}
    return Table(web.table_sha256({"verification": held}), rows)


def _key(finding: Mapping[str, Any]) -> tuple[str, str] | None:
    """The finding's template and severity, or None when it names no template of the list, or a severity other than
    that template's own (parse.NUCLEI_CLAIMS)."""
    standards = finding.get("standards")
    if not isinstance(standards, Mapping) or standards.get("type") != TYPE:
        return None
    template, severity = standards.get("template"), standards.get("severity")
    if not isinstance(template, str) or template not in parse.NUCLEI_CLAIMS or severity != parse.NUCLEI_CLAIMS[template][0]:
        return None
    return template, severity


def matched(found: Sequence[Mapping[str, Any]]) -> str:
    """What the first fresh calls of these findings of one set ask: the templates that matched and no other, by their ids. The services set has
    one pick, the checks of the call's port. Where so many matched that their ids are more than one argument carries (nuclei_list.MAX_IDS), the
    calls are whole ones at once, by the widest of the findings' own picks."""
    if any((finding.get("found_by") or {}).get("profile") == nuclei_list.SERVICES for finding in found):
        return nuclei_list.CHECKS[0]
    ids = ",".join(sorted({finding["standards"]["template"] for finding in found}))
    return ids if len(ids) <= nuclei_list.MAX_IDS else min(map(pick, found), key=nuclei_list.CHECKS.index)


def pick(finding: Mapping[str, Any]) -> str:
    """What the whole calls of `finding` ask once three small ones did not name it, a word of nuclei_list.CHECKS: the templates of its set at
    least as severe as its own. A handful of answers does not show that a service is gone: a site may give every stranger one friendly page, and
    only a long run tells. The call that found it ran that template, so it ran every one of these too, and a fresh call sends nothing that one did not."""
    key = _key(finding)
    # The services set has one pick, the checks of the call's port.
    if (finding.get("found_by") or {}).get("profile") == nuclei_list.SERVICES:
        return nuclei_list.CHECKS[0]
    return key[1] if key is not None and key[1] in nuclei_list.CHECKS else "all"


def _plain(summaries: Sequence[Mapping[str, Any]]) -> bool:
    """Whether a run's summary holds the statuses of its answers and each is one of ANSWERS; a run with no summary, or whose summary
    names none, says nothing."""
    counts = summaries[0].get("answers") if summaries else None
    return isinstance(counts, Mapping) and bool(counts) and _counted(counts) and set(counts) <= ANSWERS


class NotPlain(NamedTuple):
    """What a done nuclei call's count says of the answers it drew (`not_plain`), all its templates together."""

    refused: dict[str, int]  # how many answers were each status of a block or a failure, `sign_in` apart
    sign_in: int  # how many sign-ins were turned away with 401: an answer to what was asked, and no block
    answers: int  # how many answers came back in all, a followed redirect's among them
    other: bool  # whether one was a redirect or another status, or bore none


def _counted(counts: Any) -> bool:
    """Whether a run's answers are a map of three digit statuses to whole counts, as the parser writes them. A
    status is the one thing here a target chooses, and the report prints it, so it is held to its shape here too."""
    return isinstance(counts, Mapping) and all(
        isinstance(code, str) and code.isascii() and STATUS.fullmatch(code) and type(n) is int and n >= 1 for code, n in counts.items())


def _older_answers(records: Any) -> dict[str, int] | None:
    """The statuses an older record's one summary holds for each template, added up, or None when it holds no such summary, one off the
    parser's shape of that day, or a template whose answers nobody knows."""
    summaries = [r for r in records if isinstance(r, Mapping) and parse.nuclei_summary(r)] if isinstance(records, list) else []
    held = summaries[0].get("answers") if len(summaries) == 1 else None
    if not isinstance(held, Mapping) or not held or not all(_counted(counts) for counts in held.values()):
        return None
    total: dict[str, int] = {}
    for counts in held.values():
        for code, n in counts.items():
            total[code] = total.get(code, 0) + n
    return total


def not_plain(requests: Any, profile: Any, records: Any = None) -> NotPlain | None:
    """How far the count of one done nuclei call (a run record's nuclei_requests) shows the target answering plainly, or None when the
    call's profile runs no known set, its count names no status, or it is off the parser's shape (`_counted`): then nobody can say
    what the target answered. The count stands in the record of a run that is not whole too. An older record's count names no status, and
    its summary, among `records`, says it by template (`_older_answers`)."""
    if not isinstance(profile, str) or profile not in parse.NUCLEI_TEMPLATES or not isinstance(requests, Mapping):
        return None
    counts, unnamed = requests.get("answers") or _older_answers(records), requests.get("unnamed", 0)
    if not counts or not _counted(counts) or type(unnamed) is not int or unnamed < 0:
        return None
    refused = {code: n for code, n in sorted(counts.items()) if code in BLOCKS or code.startswith("5")}
    other = bool(unnamed) or any(code not in ANSWERS and code not in refused for code in counts)
    sign_in = refused.pop("401", 0) if profile == parse.NUCLEI_SIGNS_IN else 0
    return NotPlain(refused, sign_in, sum(counts.values()) + unnamed, other)


def judge(finding: Mapping[str, Any], calls: Calls, *, same_address: bool = False, whole: bool = False, small: bool = False) -> Verdict:
    """The verdict three fresh nuclei calls' match records give on an infra finding (the module docstring's rule).
    `same_address` says that each call reached the address the finding was last seen at; unless the caller says so, nothing
    is dropped, since the records name no address, and a verdict of reproduced says that another machine may have answered.
    `whole` says that each call asked for the finding's template, ran every template of its pick and got an answer to every request; the records alone do not
    show that either, so nothing is dropped unless the caller says it. `small` says that one of them asked for templates by their ids: such
    calls confirm a finding, and never drop one."""
    criteria = table().sha256

    def cannot(reason: str, named: int | None = None) -> Verdict:
        return Verdict("inconclusive", named, BASIS, criteria, reason)

    key = _key(finding)
    if key is None:
        return cannot(UNJUDGED)
    if isinstance(calls, (str, bytes, Mapping)) or not isinstance(calls, Sequence) or len(calls) != CALLS:
        return cannot(COUNT)
    if any(c is None for c in calls):
        return cannot(FAILED)
    template, severity = key
    named = answered = 0
    for records in calls:
        if isinstance(records, (str, bytes, Mapping)) or not isinstance(records, Sequence) or not all(isinstance(r, Mapping) for r in records):
            return cannot(SHAPE)
        summaries = [r for r in records if parse.nuclei_summary(r)]
        if len(summaries) > 1:
            return cannot(SUMMARIES)
        answered += 1 if _plain(summaries) else 0
        held = [r for r in records if r.get("template") == template]
        # A second wall: parse.nuclei_jsonl_v1 already refuses a record whose severity is not its template's own, and
        # _key holds the finding to the same table, so only a record no parser made reaches this.
        if any(r.get("severity") != severity for r in held):
            return cannot(SEVERITY)
        # A run names the template once however many of its requests matched: runs are counted, not records.
        named += 1 if held else 0
    if named == CALLS:
        return Verdict("reproduced", named, BASIS, criteria, REPRODUCED if same_address else MOVED)
    if named == 0:
        # Before all else, and only where the whole calls could drop the finding: for another set they would settle nothing more.
        if small and (finding.get("found_by") or {}).get("profile") in DROPS:
            return cannot(SMALL, 0)
        if not whole or answered != CALLS:
            return cannot(UNANSWERED, 0)
        # The set that found it, and not every set that holds its template: one may stand in two.
        if (finding.get("found_by") or {}).get("profile") not in DROPS:
            return cannot(PROOF, 0)
        return Verdict("not_reproduced", 0, BASIS, criteria, GONE) if same_address else cannot(ELSEWHERE, 0)
    return cannot(SOME, named)
