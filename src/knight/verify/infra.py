"""The infra judge: whether three fresh nuclei calls reproduce an infra finding.

An infra lane finding comes from a nuclei call whose parse.nuclei_jsonl_v1 records named one template of the image's
reviewed sets at the call's target and port. The verifier makes three more nuclei calls of the
same target, port and set, and the parser makes each call's match records. `judge(finding, calls)` reads
the records of the finding's template among each call's, as the template's criteria row says, and returns a Verdict:

- `reproduced` when each of the three calls ran, its output was parsed, and it names the finding's template, each of
  its records of the template with the finding's severity. A run is counted once however many records it holds of
  the template: nuclei prints one line for each request of a template that matches, so an unchanged service names one
  template several times in one run (tests/fixtures/nuclei: Ollama twice, Flowise four times);
- `not_reproduced` when none of the three names it **and in each of the three every request nuclei sent for that template
  got a plain answer**, from the address the finding was last seen at, which the caller says (`same_address`),
  and the template is of a set of DROPS. containers/nuclei/scan.py ends its output with the status codes nuclei
  counted for each template's own requests, and the parser keeps them as the run's one summary record. A run counts only
  when they add up to REQUESTS, what the template sends when nothing matches, and each is one of ANSWERS;
- `inconclusive` otherwise: a call that did not finish or whose output was refused (None), a count of calls other
  than CALLS, records out of shape, two summaries in one run, a severity other than the finding's, one or two of the
  three naming it, and none of the three naming it while any run was blocked, redirected, cut short or silent, while a call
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

The rows live in catalog/verification.yaml under `infra`, one for each template of parse.NUCLEI_TEMPLATE_IDS, each
the same rule. `table()` loads and checks them on first use, never at import, and its hash covers the infra part, the
table's version, REQUESTS, ANSWERS and DROPS, so nothing that decides a verdict can change under its hash, and the rows move no
other lane's. It covers the words of every reason, the droppable templates, the severities and the judge's own number (JUDGE)
too, since the reader compares each: a word mended under an unmoved hash would read as a forged verdict.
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
# A change of this number needs a way of its own for older verdicts: the reader counts a verdict's calls before it asks for its table.
CALLS = 3  # fresh nuclei calls a verdict rests on: "verified 3 of 3"
TYPE = "infra.nuclei_match"  # the finding type the rows judge, as a finding's standards name it
TEMPLATES = tuple(sorted(parse.NUCLEI_TEMPLATE_IDS))
# Each row: the fields each fresh call's record of the template must share with the finding.
RULE = {"same": ["template", "severity"], "calls": CALLS}
# What a verdict rests on: nuclei matched the template's own condition; Knight saw no reply of its own.
BASIS = "derived"
# How many requests nuclei sends for each template when none matches, as the vendored templates write them
# (tests/test_verify_infra.py counts them there): fewer answers than that is a request nobody can speak for.
REQUESTS = {"CVE-2021-43798": 1300, "grafana-default-login": 2, "grafana-detect": 2, "knight-agent-flowise": 3,
            "knight-agent-langflow": 3, "knight-agent-mcp-endpoint": 1, "knight-agent-mcp-inspector": 1, "knight-agent-n8n": 2,
            "knight-agent-ollama": 2}
# The status codes that say the server looked and answered: a success, or that nothing is there or takes the method. A
# closed list, stricter than the report's list of blocks (401, 403, 407, 429 and any 5xx): a redirect may lead to a
# sign-in page in front of the service, and a filter may answer any other 4xx.
ANSWERS = frozenset((*(str(status) for status in range(200, 300)), "404", "405", "410"))
# The status codes of a block, with every 5xx: the report counts each one a target drew.
BLOCKS = frozenset(("401", "403", "407", "429"))
# The sets whose findings three plain answers may drop: the ones that need no signature. A match of another set is the proof itself,
# and lies in evidence; a status is the weakest word there is, and a filter that has learned the path gives the same.
# Only a person closes such a finding, and that is for good, where a verdict's drop is not.
DROPS = ("detect",)
# The templates that try a sign-in: a 401 to one is what a server gives a password it does not hold.
LOGINS = frozenset(parse.NUCLEI_TEMPLATES["default-logins"])
# The fixed words of a verdict's reason.
REPRODUCED = "each of the three fresh nuclei calls names the template, with the finding's severity"
GONE = ("none of the three fresh nuclei calls names the template, and in each every request nuclei sent for it got a plain "
        "answer, from the address the finding was last seen at")
MOVED = ("each of the three fresh nuclei calls names the template, with the finding's severity, but not each is known to have reached "
         "the address the finding was last seen at, so what is verified is the machine that answered")
# None of three names it, each answered, and yet no drop.
PROOF = ("none of the three fresh nuclei calls names the template, but a match of its set is the proof itself and lies in evidence, "
         "so no status drops the finding. It may stay open; look again before you reject it, since no later call brings back a "
         "finding a person rejected")
ELSEWHERE = ("none of the three fresh nuclei calls names the template, and not each of them is known to have reached the address the "
             "finding was last seen at, so they cannot judge the finding")
# None of three names it, but a run was blocked, redirected, cut short or silent, so it is never a drop.
UNANSWERED = ("none of the three fresh nuclei calls names the template, and their records do not show that the target answered "
              "every request nuclei sent for it, so they cannot judge the finding")
SUMMARIES = "a fresh nuclei call's records hold more than one summary, and a run has one"
SOME = "some but not all of the three fresh nuclei calls name the template, so they cannot judge the finding"
FAILED = "a fresh nuclei call did not finish or its output was refused, so the calls cannot judge the finding"
COUNT = "a verdict rests on exactly three fresh nuclei calls"
SHAPE = "a fresh nuclei call's output is not a list of match records of the parser's shape"
SEVERITY = "a fresh nuclei call names the template with another severity than the finding's"
UNJUDGED = f"the finding names no {TYPE} of a template the table holds, so no call can judge it"
# Every reason `judge` gives, under the table's hash.
REASONS = (REPRODUCED, MOVED, GONE, PROOF, ELSEWHERE, UNANSWERED, SUMMARIES, SOME, FAILED, COUNT, SHAPE, SEVERITY, UNJUDGED)
# The judge's own number: it goes up by one with every change of what `judge`, or the lane's row that hands it the calls, answers.
# The table's hash covers it, so a verdict of an older judge reads as another table's and never as a forged one.
# 2: a call that one and the same reply answered at every address but the front page is handed on without its word that it was answered.
JUDGE = 2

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
    if not isinstance(part, dict) or list(part) != list(TEMPLATES):
        return [f"{TABLE_PATH}: verification.infra holds one row for each template of parse.NUCLEI_TEMPLATE_IDS, in order, and no other"]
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
    # REQUESTS, ANSWERS and DROPS decide a drop as much as a row does, so a verdict's hash covers them too.
    # So do the templates of those sets, each template's severity, the words and the judge's number.
    held = {"version": body.get("version"), "infra": rows, "requests": REQUESTS, "answers": sorted(ANSWERS), "drops": list(DROPS),
            "droppable": sorted(t for name in DROPS for t in parse.NUCLEI_TEMPLATES[name]), "severities": {t: parse.NUCLEI_CLAIMS[t][0] for t in TEMPLATES},
            "reasons": list(REASONS), "judge": JUDGE}
    return Table(web.table_sha256({"verification": held}), rows)


def _key(finding: Mapping[str, Any]) -> tuple[str, str] | None:
    """The finding's template and severity, or None when it names no template of the table, or a severity other than
    that template's own (parse.NUCLEI_CLAIMS)."""
    standards = finding.get("standards")
    if not isinstance(standards, Mapping) or standards.get("type") != TYPE:
        return None
    template, severity = standards.get("template"), standards.get("severity")
    if not isinstance(template, str) or template not in TEMPLATES or severity != parse.NUCLEI_CLAIMS[template][0]:
        return None
    return template, severity


def _answered(summaries: Sequence[Mapping[str, Any]], template: str) -> bool:
    """Whether a run's summary says the target answered every request nuclei sent for `template`, each with a status of
    ANSWERS; a run with no summary, or none for the template, says nothing."""
    counts = summaries[0]["answers"].get(template) if summaries else None
    return isinstance(counts, Mapping) and sum(counts.values()) == REQUESTS[template] and set(counts) <= ANSWERS


class NotPlain(NamedTuple):
    """What a done nuclei call's summary says of the templates that found nothing (`not_plain`)."""

    templates: int  # of those, how many the target did not answer every request of plainly
    silent: int  # how many found nothing
    refused: dict[str, int]  # how many of their requests each status of a block or a failure drew, `sign_in` apart
    sign_in: int  # how many a login template sent were turned away with 401: an answer to what it asked, and no block
    requests: int  # how many requests they send in all
    other: bool  # whether one of `templates` drew no block: a redirect, another status, or an answer nobody knows


def _counted(counts: Any) -> bool:
    """Whether one template's answers are None or a map of three digit statuses to whole counts, as the parser writes them. A
    status is the one thing here a target chooses, and the report prints it, so it is held to its shape here too."""
    return counts is None or isinstance(counts, Mapping) and all(
        isinstance(code, str) and code.isascii() and parse.NUCLEI_STATUS.fullmatch(code) and type(n) is int and n >= 1 for code, n in counts.items())


def not_plain(records: Any, profile: Any) -> NotPlain | None:
    """How far one done nuclei call's records show the target answering for the templates that found nothing, each held to
    `_answered`, or None when the call's profile runs no known set or its records hold no one summary: then nobody can
    say what the target answered; so too when a summary is off the parser's shape (`_counted`). The
    templates are the ones the call's own summary names, which parse.nuclei_check held to the whole set the image ran that day:
    a template added to the set later was never asked by an older call, and is no refusal of its target."""
    if not isinstance(profile, str) or profile not in parse.NUCLEI_TEMPLATES or not isinstance(records, list) or not all(isinstance(r, Mapping) for r in records):
        return None
    summaries = [r for r in records if parse.nuclei_summary(r)]
    if len(summaries) != 1 or not all(map(_counted, summaries[0]["answers"].values())) or not set(summaries[0]["answers"]) <= set(parse.NUCLEI_TEMPLATES[profile]):
        return None
    silent = sorted(set(summaries[0]["answers"]) - {r.get("template") for r in records})
    refused: dict[str, int] = {}
    templates, sign_in, other = 0, 0, False
    for template in silent:
        if _answered(summaries, template):
            continue
        templates += 1
        blocks = {code: n for code, n in (summaries[0]["answers"].get(template) or {}).items() if code in BLOCKS or code.startswith("5")}
        other = other or not blocks
        if template in LOGINS:
            sign_in += blocks.pop("401", 0)
        for code, n in blocks.items():
            refused[code] = refused.get(code, 0) + n
    return NotPlain(templates, len(silent), dict(sorted(refused.items())), sign_in, sum(REQUESTS[t] for t in silent), other)


def judge(finding: Mapping[str, Any], calls: Calls, *, same_address: bool = False) -> Verdict:
    """The verdict three fresh nuclei calls' match records give on an infra finding (the module docstring's rule).
    `same_address` says that each call reached the address the finding was last seen at; unless the caller says so, nothing
    is dropped, since the records name no address, and a verdict of reproduced says that another machine may have answered."""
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
        answered += 1 if _answered(summaries, template) else 0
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
        if answered != CALLS:
            return cannot(UNANSWERED, 0)
        if not any(template in parse.NUCLEI_TEMPLATES[name] for name in DROPS):
            return cannot(PROOF, 0)
        return Verdict("not_reproduced", 0, BASIS, criteria, GONE) if same_address else cannot(ELSEWHERE, 0)
    return cannot(SOME, named)
