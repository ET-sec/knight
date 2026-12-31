"""The cloud judge: whether three fresh reads of an account reproduce a cloud finding.

A cloud-audit finding is one setting of one account the signed scope lists that the provider said is bad (parse.CLOUD_SETTINGS). The
verifier has Knight's own reader ask the same account three times more, and the parser makes one row for each setting of each reply
(parse.github_org_v1). `judge(finding, calls)` reads the finding's own setting in each, and says:

- `reproduced` when each of the three says that the setting is bad, with the finding's severity;
- `not_reproduced` when each of the three **says plainly that what the finding says is mended**: the setting is good, or it is
  bad in a lesser way (parse.CLOUD_SETTINGS gives the greatest severity first). The lesser way is a finding of its own, which the
  same reads report. A read in which the provider did not say, since the
  token may not see it any more, closes nothing. A 408, a 429, a 5xx or a cut reply never reaches this
  judge: the call fails;
- `inconclusive` otherwise. A read that finds the setting bad in a greater way mends nothing: this finding stays open and says
  so, beside the greater one.

A finding may also be one setting over the account's repositories (REPO_TYPE, parse.CLOUD_REPO_SETTINGS). It names its
very repositories by one hash (standards.which), so rejecting it hides no other. `judge_repositories(finding, source, calls)` asks of
each of them, in each read, what became of it. The run record holds GitHub's own number of each repository, in
three lists, bad, good and not said: the source's rows say which ones the finding names, and those of the
three reads what they are now. Nothing here opens a tool's evidence. It says:

- `reproduced` when each read says that the setting is bad on each of them. Never so of the four settings of a branch
  (parse.CLOUD_LOOK_ONCE): what is known is that no ruleset holds the branch, and no older rule by its own name. An older rule
  written for a pattern may, and each read would repeat the same words, so a person looks once;
- `not_reproduced` when each read finds each of them on the account's list, not archived, and good. Other repositories
  neither close the finding nor hold it open;
- `inconclusive` otherwise: one of them is still bad, was not read, or is archived or gone, which is no mend anybody saw; or a
  record holds no such lists.

Each read must also be known to have been of the finding's own account behind the provider's own certificate, which the caller
says (`same_place`). For a cloud provider those two stand where an address stands in another lane: the
reply is about an account, and the provider's one name leads to many machines. Without them a read judges nothing.

A verdict rests on the provider's own reply, which Knight's reader read, so every verdict carries BASIS, observed.

The judge is pure: no I/O but the table read on first use, no clock, no model, no network, and it makes no call. Its reason
holds fixed words. The rows live in catalog/verification.yaml under `cloud`, one for each setting, each the same rule and
its source, the account's own first and then those of its repositories. `table()` loads and checks them on first use, never at import, and its hash covers the cloud part, the
table's version, what parse.py takes a key for, the settings today's reads ask for, the words of every reason and the judge's own
number (JUDGE), since the reader compares each: a word mended under an unmoved hash would read every older verdict as forged. So nothing
that decides a verdict changes under its hash, and the rows move no other lane's. A setting no read asks for any more keeps its
row (parse.CLOUD_LISTS), and no read judges a finding of it.
"""

from __future__ import annotations

import functools
import itertools
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, NamedTuple

import yaml

from knight import parse
from knight.verify import VerifyError, web

TABLE_PATH = web.TABLE_PATH
PART = "cloud"
CALLS = 3  # fresh reads a verdict rests on
TYPE = "cloud.account_setting"  # the finding type the rows judge, as a finding's standards name it
SCALE = "knight"
SHA256 = re.compile(r"[0-9a-f]{64}")
REPO_TYPE = "cloud.repository_setting"  # the same, of the account's repositories
SETTINGS = (*parse.CLOUD_SETTINGS, *parse.CLOUD_REPO_SETTINGS)
# What a verdict rests on: the provider said it to Knight's own reader.
BASIS = "observed"
# The fixed words of a verdict's reason.
REPRODUCED = "each of the three fresh reads of the account says again that the setting is as the finding says"
GONE = "each of the three fresh reads of the account, behind the provider's checked certificate, says plainly that the setting is mended"
HALF = ("each of the three fresh reads of the account, behind the provider's checked certificate, says plainly that what the finding says is mended; the "
        "setting is still bad in a lesser way, and that is a finding of its own")
GONE_EACH = ("each of the three fresh reads of the account, behind the provider's checked certificate, says plainly of each of the finding's repositories "
             "that the setting is good")
STAYS = "It may stay open; look again before you reject it, since no later call brings back a finding a person rejected"
ELSEWHERE = ("a fresh read is not known to be of the finding's own account behind the provider's checked certificate, so the reads cannot judge the "
             "finding")
UNREAD = ("no fresh read says that the setting is bad, but not each says that it is mended: the provider left it out, as it does for a token that may not "
          "see it, and what is not said is neither good nor bad. " + STAYS)
UNREAD_EACH = ("no fresh read says that the setting is bad on one of the finding's repositories, but not each says plainly that it is good on each of them: one "
               "was not read, or a word was left out, and what is not said is neither good nor bad. " + STAYS)
STILL_BAD = ("each of the three fresh reads says that the setting is still bad on one or more of the finding's repositories, and not each says it of all of them, so it "
             "stands. " + STAYS)
LEFT = ("one of the finding's repositories is archived, or no longer on the account's list, in a fresh read, and nobody saw its setting put right: a person looks. "
        + STAYS)
LOOK = ("each of the three fresh reads says again that no ruleset holds the branch, and no older rule by its own name; an older rule written for a pattern may "
        "hold it, and no read can say so: a person looks once. Leave it open when an older rule for a pattern holds the branch today. " + STAYS)
UNNUMBERED = ("the run record of a fresh read or of the finding's source does not hold the numbers of the account's repositories, so nobody can say what became of the "
              "finding's. " + STAYS)
UNMATCHED = ("the run record of the finding's source does not name the repositories the finding's own hash stands for, so no read can judge it. " + STAYS)
# The reasons that say what became of a finding's repositories, which section 6 prints as they are: each is Knight's own fixed words.
REPO_REASONS = (LOOK, STILL_BAD, LEFT, UNREAD_EACH, UNNUMBERED, UNMATCHED)
SOME = "some but not all of the three fresh reads say that the setting is bad, so they cannot judge the finding"
FAILED = "a fresh read did not finish or its output was refused, so the reads cannot judge the finding"
COUNT = "a verdict rests on exactly three fresh reads"
SHAPE = "a fresh read's output is not the rows the parser makes today"
WORSE = ("a fresh read says that the setting is bad in a greater way than the finding says, so nothing of it is mended and this finding stays open; the "
         "greater one is a finding of its own")
UNJUDGED = f"the finding names no {TYPE} today's reads ask for, so no read can judge it"
# Every reason either judge gives, for the table's hash.
REASONS = (REPRODUCED, GONE, HALF, GONE_EACH, ELSEWHERE, UNREAD, UNREAD_EACH, STILL_BAD, LEFT, LOOK, UNNUMBERED, UNMATCHED, SOME, FAILED, COUNT, SHAPE, WORSE, UNJUDGED)
# The number of the judges' own rules, in the table's hash. Whoever changes what judge or judge_repositories answers on the same reads raises it; the
# answers it stands for are written out in tests/test_verify_cloud.py.
JUDGE = 1

# The four keys the one setting is worked out from that takes more than one.
CREATION = tuple(f"members_can_create_{kind}repositories" for kind in ("", "public_", "private_", "internal_"))

Calls = Sequence[Sequence[Mapping[str, Any]] | None]


class Table(NamedTuple):
    """The cloud rows as loaded and checked."""

    sha256: str  # of the cloud part's canonical JSON, with the table's version, what a key is taken for, today's lists, REASONS and JUDGE
    rows: dict[str, Any]


class Verdict(NamedTuple):
    """What the three fresh reads showed: the result, how many said that the setting is bad (None when they cannot say), the
    basis, the criteria rows' hash, and why."""

    result: str
    named: int | None
    basis: str
    criteria_sha256: str
    reason: str


def rule(setting: str) -> dict[str, Any]:
    """The row the table holds for `setting`: what each fresh read must share with the finding, how many reads, and its source."""
    return {"same": ["setting", "severity"], "calls": CALLS, "source": (parse.CLOUD_SETTINGS | parse.CLOUD_REPO_SETTINGS)[setting].source}


def table_problems(doc: Any) -> list[str]:
    """What is wrong with the cloud part of a parsed table, one line each; empty when it may be used."""
    body = doc.get("verification") if isinstance(doc, dict) else None
    part = body.get(PART) if isinstance(body, dict) else None
    if not isinstance(part, dict) or list(part) != list(SETTINGS):
        return [f"{TABLE_PATH}: verification.{PART} holds one row for each setting of parse.CLOUD_SETTINGS and then of parse.CLOUD_REPO_SETTINGS, in order, and no other"]
    return [f"{TABLE_PATH}: {PART}.{key}: the row holds same, setting and severity, calls, {CALLS}, and the setting's source" for key, row in part.items() if row != rule(key)]


def load(root: Path) -> dict[str, Any]:
    """The table under `root`, its cloud part checked; VerifyError says what is wrong."""
    try:
        doc = yaml.safe_load((root / TABLE_PATH).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise VerifyError(f"cannot read {TABLE_PATH}: {exc}") from exc
    problems = table_problems(doc)
    if problems:
        raise VerifyError("; ".join(problems))
    table: dict[str, Any] = doc
    return table


def _repositories() -> dict[str, Any]:
    """What makes a repository good or bad, read off the parser itself: over every kind of rule alone, with a count of none and with none
    of them, beside every word for the older protection and a strong and a weak one; then what the counts make of a whole
    account, and what a read says of a finding on two of them."""
    kinds = [branch.rule for branch in parse.CLOUD_BRANCH.values()]
    counted = parse.GITHUB_COUNTED_RULES
    rules: list[list[dict[str, Any]]] = [[], [{"type": "another"}], *([{"type": kind, **({"count": 1} if kind in counted else {})}] for kind in kinds),
                                         *([{"type": kind, "count": 0}] for kind in counted)]
    strong = {"approvals": 1, "checks": 1, "allow_force_pushes": False, "allow_deletions": False}
    weak = {"approvals": 0, "checks": 0, "allow_force_pushes": True, "allow_deletions": True}
    older: list[dict[str, Any]] = [{"older": word} for word in parse.GITHUB_OLDER_READ if word != "protected"] + [{"older": "protected", "protection": held} for held in (strong, weak, {})]
    said = [[held, word, parse.cloud_repo_states({"read": "rules", "rules": held, **word})] for held in rules for word in older]
    unread = [[read, word, parse.cloud_repo_states({"read": read, **word})] for read in parse.GITHUB_RULES_READ if read != "rules" for word in older]
    scanning = [[word, parse.cloud_repo_states({"read": "no_branch", **{key: word for key in parse.CLOUD_SCANNING.values()}})] for word in (*parse.GITHUB_SCANNING, None)]
    whole = [[setting, list(at), parse.cloud_repos_state(setting, *at)] for setting in parse.CLOUD_REPO_SETTINGS for at in itertools.product((0, 1), (0, 1), (0, 1), (True, False))]
    words = [[list(pair), read_word(pair)] for pair in itertools.product((*parse.CLOUD_STATES, "left"), repeat=2)]
    numbered = parse.CloudRepos("", None, 1, 1, 1, 0, 0, 0, 0, True, None, "", [1], [2], [3])
    return {"rules": said, "became": became(numbered, [1, 2, 3, 4]), "unread": unread, "scanning": scanning, "whole": whole, "look_once": list(parse.CLOUD_LOOK_ONCE), "words": words,
            "order": {key: [list(row.severities), list(row.retired)] for key, row in parse.CLOUD_REPO_SETTINGS.items()}}


@functools.cache
def table() -> Table:
    """The cloud rows under the repository root, loaded and checked on first use; VerifyError says what is wrong, and is not
    cached."""
    body = load(web._root())["verification"]
    rows: dict[str, Any] = body[PART]
    # Which values of which keys are good, bad or not said is read off the parser itself, over every value GitHub gives a key.
    said = {part: {key: [[value, parse.cloud_states({key: value} if part == "organization" else {}, {key: value} if part == "workflow" else {})] for value in known]
                   for key, known in keys.items()} for part, keys in parse.GITHUB_ORG_KEYS.items()}
    creation = [[list(kinds), parse.cloud_states(dict(zip(CREATION, kinds, strict=True)), {})["repository_creation"]] for kinds in itertools.product((True, False, None), repeat=4)]
    held = {"version": body.get("version"), PART: rows, "said": said, "creation": creation,
            "order": {key: [list(row.severities), list(row.retired)] for key, row in parse.CLOUD_SETTINGS.items()}, "host": parse.CLOUD_HOST,
            "repositories": _repositories(), "asked": [list(parse.CLOUD_LISTS[-1]), list(parse.CLOUD_REPO_LISTS[-1])], "reasons": list(REASONS), "judge": JUDGE}
    return Table(web.table_sha256({"verification": held}), rows)


def _key(finding: Mapping[str, Any], kind: str, held: Mapping[str, parse.CloudSetting]) -> tuple[str, str] | None:
    """The finding's setting and severity, or None when it is not of type `kind`, names no setting of `held`, a severity that setting
    never has, or one of the two no new read holds (parse.cloud_retired)."""
    standards = finding.get("standards")
    if not isinstance(standards, Mapping) or standards.get("type") != kind:
        return None
    setting, severity = standards.get("setting"), standards.get("severity")
    if not isinstance(setting, str) or setting not in held or severity not in held[setting].severities or parse.cloud_retired(setting, severity):
        return None
    return setting, severity


def read_word(states: Sequence[str]) -> str:
    """What one read says of a finding on some repositories, from what it says of each of them: `same`, bad on every one; `part`, on one or
    more; `left`, none is bad and one is archived or gone; `open`, none is bad and one was not said; `good`, good on every one."""
    if "failed" in states:
        return "same" if set(states) == {"failed"} else "part"
    return "left" if "left" in states else "good" if set(states) == {"passed"} else "open"


def became(row: parse.CloudRepos, numbers: Sequence[int]) -> list[str]:
    """What a read says of each repository of `numbers`: its state, or `left` when it stands on none of the three lists, since it is
    archived or not on the account's list."""
    held = {number: state for state, listed in zip(parse.CLOUD_STATES, (row.failed_ids, row.passed_ids, row.unsaid_ids), strict=True) for number in listed}
    return [held.get(number, "left") for number in numbers]


def judge_repositories(finding: Mapping[str, Any], source: Sequence[Mapping[str, Any]], calls: Calls, *, same_place: bool = False) -> Verdict:
    """The verdict three fresh reads' rows give on a finding of a setting over an account's repositories (the module docstring's second
    rule). `source` holds the rows of the finding's source, which may be an older list's, `calls` those of the reads, None for one that did not finish.
    `same_place` as in `judge`."""
    criteria = table().sha256

    def cannot(reason: str, named: int | None = None) -> Verdict:
        return Verdict("inconclusive", named, BASIS, criteria, reason)

    key, which = _key(finding, REPO_TYPE, parse.CLOUD_REPO_SETTINGS), (finding.get("standards") or {}).get("which")
    if key is None or not isinstance(which, str) or not SHA256.fullmatch(which):
        return cannot(UNJUDGED)
    if isinstance(calls, (str, bytes, Mapping)) or not isinstance(calls, Sequence) or len(calls) != CALLS:
        return cannot(COUNT)
    if any(c is None for c in calls):
        return cannot(FAILED)
    first = parse.cloud_repos_read(source, older=True)
    reads: list[parse.CloudRepos] = []
    for records in calls:
        read = parse.cloud_repos_read(records)
        if read is None or first is None:
            return cannot(UNNUMBERED)
        reads.append(read[key[0]])
    if first is None or key[0] not in first or first[key[0]].which != which:
        return cannot(UNMATCHED)
    of = first[key[0]]
    if not same_place or any(row.owner != of.owner for row in reads):
        return cannot(ELSEWHERE)
    words = [read_word(became(row, of.failed_ids)) for row in reads]
    named, still = words.count("same"), sum(word in ("same", "part") for word in words)
    if named == CALLS:
        return cannot(LOOK, named) if key[0] in parse.CLOUD_LOOK_ONCE else Verdict("reproduced", named, BASIS, criteria, REPRODUCED)
    if still:
        return cannot(STILL_BAD if still == CALLS else SOME, named)
    if words != ["good"] * CALLS:
        return cannot(LEFT if "left" in words else UNREAD_EACH, 0)
    return Verdict("not_reproduced", 0, BASIS, criteria, GONE_EACH)


def judge(finding: Mapping[str, Any], calls: Calls, *, same_place: bool = False) -> Verdict:
    """The verdict three fresh reads' rows give on a cloud finding (the module docstring's rule). `same_place` says that each read
    was of the finding's own account behind the provider's checked certificate; unless the caller says so nothing is judged."""
    criteria = table().sha256

    def cannot(reason: str, named: int | None = None) -> Verdict:
        return Verdict("inconclusive", named, BASIS, criteria, reason)

    key = _key(finding, TYPE, parse.CLOUD_SETTINGS)
    if key is None:
        return cannot(UNJUDGED)
    if isinstance(calls, (str, bytes, Mapping)) or not isinstance(calls, Sequence) or len(calls) != CALLS:
        return cannot(COUNT)
    if any(c is None for c in calls):
        return cannot(FAILED)
    setting, severity = key
    states = []
    for records in calls:
        read = parse.cloud_read(records)
        if read is None:
            return cannot(SHAPE)
        states.append(read[setting])
    if not same_place:
        return cannot(ELSEWHERE)
    # The severities of a setting stand in order, the greatest first: a lesser wrong is mended for this finding, a greater one is not.
    order = parse.CLOUD_SETTINGS[setting].severities
    own = order.index(severity)
    bad = [order.index(str(said)) for state, said in states if state == "failed"]
    named, lesser = bad.count(own), sum(at > own for at in bad)
    if any(at < own for at in bad):
        return cannot(WORSE, named)
    if named == CALLS:
        return Verdict("reproduced", named, BASIS, criteria, REPRODUCED)
    if named:
        return cannot(SOME, named)
    # The drop: each read says plainly that it is mended. One that did not say is no such word.
    if lesser + sum(state == "passed" for state, _severity in states) != CALLS:
        return cannot(UNREAD, 0)
    return Verdict("not_reproduced", 0, BASIS, criteria, HALF if lesser else GONE)
