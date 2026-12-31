"""The cloud judge (verify/cloud.py): whether three fresh reads of an account reproduce a cloud finding, and the cloud part of the
criteria table it is judged by.

Nothing is dropped while a read did not say, and an account and a checked certificate stand in the address's
place. Each test failed before: there was no cloud judge and no cloud part of the table. The lines are made up
(tests/githuborg.py).
"""

from __future__ import annotations

import ast
import copy
import importlib
import inspect
import pkgutil
import re
from pathlib import Path
from typing import Any

import pytest
import yaml

import githubrepos
from githuborg import ANYONE, output, unsaid
from knight import parse, verify
from knight.verify import VerifyError, cloud, web

ROOT = Path(__file__).resolve().parents[1]
FACTOR = "two_factor_required"


def finding(setting: str = FACTOR, severity: str = "critical") -> dict[str, Any]:
    return {"lane": "cloud-audit", "standards": {"type": cloud.TYPE, "setting": setting, "severity": severity}}


def read(**change: Any) -> list[dict[str, Any]]:
    return parse.github_org_v1(output(**change))


BAD, MENDED, UNSAID = read(two_factor_requirement_enabled=False), read(), read(**unsaid("two_factor_requirement_enabled"))


def test_three_reads_that_say_it_again_reproduce_it() -> None:
    v = cloud.judge(finding(), [BAD] * 3, same_place=True)
    assert (v.result, v.named, v.reason, v.basis) == ("reproduced", 3, cloud.REPRODUCED, "observed")


def test_three_reads_that_say_plainly_it_is_mended_drop_it() -> None:
    v = cloud.judge(finding(), [MENDED] * 3, same_place=True)
    assert (v.result, v.named, v.reason) == ("not_reproduced", 0, cloud.GONE)
    # What else GitHub left out is another finding's business.
    assert cloud.judge(finding(), [read(**unsaid("is_verified", "default_workflow_permissions"))] * 3, same_place=True).result == "not_reproduced"


@pytest.mark.parametrize("calls", [[UNSAID, MENDED, MENDED], [MENDED, UNSAID, MENDED], [MENDED, MENDED, UNSAID], [UNSAID] * 3], ids=["first", "second", "third", "all"])
def test_nothing_is_dropped_while_one_read_did_not_say(calls: list[list[dict[str, Any]]]) -> None:
    v = cloud.judge(finding(), calls, same_place=True)
    assert (v.result, v.named, v.reason) == ("inconclusive", 0, cloud.UNREAD)


@pytest.mark.parametrize("calls", [[BAD, MENDED, MENDED], [BAD, BAD, MENDED], [BAD, BAD, UNSAID], [UNSAID, BAD, MENDED]])
def test_one_or_two_of_three_are_inconclusive(calls: list[list[dict[str, Any]]]) -> None:
    v = cloud.judge(finding(), calls, same_place=True)
    assert (v.result, v.named, v.reason) == ("inconclusive", calls.count(BAD), cloud.SOME)


@pytest.mark.parametrize("calls", [[BAD] * 3, [MENDED] * 3, [UNSAID] * 3])
def test_reads_that_are_not_known_to_be_of_the_same_account_judge_nothing(calls: list[list[dict[str, Any]]]) -> None:
    """For a cloud provider the account and the certificate's checked name stand in the address's place."""
    for given in ({}, {"same_place": False}):
        v = cloud.judge(finding(), calls, **given)
        assert (v.result, v.named, v.reason) == ("inconclusive", None, cloud.ELSEWHERE)


PUBLIC = read(**ANYONE)
BOTH = read(**ANYONE, members_can_create_private_repositories=True)
PRIVATE = read(members_can_create_repositories=True, members_can_create_private_repositories=True)
INTERNAL = read(members_can_create_repositories=True, members_can_create_internal_repositories=True)
NOBODY_SAYS = read(**unsaid("members_can_create_public_repositories"))


@pytest.mark.parametrize("calls", [[PRIVATE] * 3, [INTERNAL] * 3, [PRIVATE, MENDED, MENDED], [MENDED, INTERNAL, PRIVATE]], ids=["private", "internal", "one lesser", "mixed"])
def test_a_half_mended_setting_drops_the_greater_finding_and_its_words_say_what_is_still_open(calls: list[list[dict[str, Any]]]) -> None:
    """Members may no longer make public repositories, and GitHub says so. Before, the finding stayed open for
    ever, and a person who closed it hid its return for good."""
    v = cloud.judge(finding("repository_creation", "high"), calls, same_place=True)
    assert (v.result, v.named, v.reason) == ("not_reproduced", 0, cloud.HALF) and v.reason.endswith("still bad in a lesser way, and that is a finding of its own")


def test_a_setting_mended_whole_drops_both_and_says_nothing_of_a_lesser_way() -> None:
    for severity in ("high", "low"):
        v = cloud.judge(finding("repository_creation", severity), [MENDED] * 3, same_place=True)
        assert (v.result, v.reason) == ("not_reproduced", cloud.GONE)


@pytest.mark.parametrize("calls", [[PUBLIC] * 3, [BOTH] * 3, [PRIVATE, PRIVATE, BOTH], [MENDED, MENDED, PUBLIC]], ids=["public", "both", "one greater", "mended twice"])
def test_a_setting_that_got_worse_mends_nothing_of_the_lesser_finding(calls: list[list[dict[str, Any]]]) -> None:
    v = cloud.judge(finding("repository_creation", "low"), calls, same_place=True)
    assert (v.result, v.named, v.reason) == ("inconclusive", calls.count(PRIVATE), cloud.WORSE) and "stays open" in v.reason


@pytest.mark.parametrize("calls", [[PUBLIC] * 3, [BOTH] * 3, [PRIVATE] * 3, [INTERNAL] * 3, [MENDED] * 3])
def test_of_the_two_findings_of_one_setting_never_both_and_never_neither_speak_for_it(calls: list[list[dict[str, Any]]]) -> None:
    """What the reads found is `reproduced` in the finding of that severity and in no other; a good setting in neither."""
    (state, severity) = (parse.cloud_read(calls[0]) or {})["repository_creation"]
    shown = [word for word in ("high", "low") if cloud.judge(finding("repository_creation", word), calls, same_place=True).result == "reproduced"]
    assert shown == ([severity] if state == "failed" else [])


@pytest.mark.parametrize("severity", ["high", "low"])
@pytest.mark.parametrize("known", [PRIVATE, MENDED], ids=["lesser", "mended"])
def test_a_half_mended_setting_drops_nothing_while_one_read_did_not_say(severity: str, known: list[dict[str, Any]]) -> None:
    calls = [known, NOBODY_SAYS, known]
    v = cloud.judge(finding("repository_creation", severity), calls, same_place=True)
    assert (v.result, v.reason) == ("inconclusive", cloud.SOME if (severity, known) == ("low", PRIVATE) else cloud.UNREAD)


def test_the_words_of_a_setting_stand_from_the_greatest_to_the_least() -> None:
    order = ("critical", "high", "medium", "low")
    for held in parse.CLOUD_SETTINGS.values():
        assert [order.index(word) for word in held.severities] == sorted({order.index(word) for word in held.severities}) and len(held.bad) == len(held.severities) == len(set(held.bad))


def test_a_read_that_failed_a_count_and_a_shape_judge_nothing() -> None:
    for calls, reason in (([BAD, None, BAD], cloud.FAILED), ([BAD] * 2, cloud.COUNT), ([BAD] * 4, cloud.COUNT), ({"a": BAD}, cloud.COUNT), ("abc", cloud.COUNT),
                          ([BAD, BAD[:-1], BAD], cloud.SHAPE), ([BAD, [], BAD], cloud.SHAPE), ([BAD, "rows", BAD], cloud.SHAPE)):
        v = cloud.judge(finding(), calls, same_place=True)  # type: ignore[arg-type]
        assert (v.result, v.named, v.reason) == ("inconclusive", None, reason)


@pytest.mark.parametrize("change", [{"type": "cloud.other"}, {"setting": "a_new_one"}, {"setting": ["a"]}, {"severity": "low"}, {"severity": None}])
def test_a_finding_the_table_does_not_name_is_not_judged(change: dict[str, Any]) -> None:
    f = finding()
    f["standards"].update(change)
    assert cloud.judge(f, [BAD] * 3, same_place=True).reason == cloud.judge({"standards": None}, [BAD] * 3, same_place=True).reason == cloud.UNJUDGED


def test_the_words_that_leave_it_to_a_person_say_that_a_rejection_is_for_good() -> None:
    words = [v for k, v in vars(cloud).items() if k.isupper() and isinstance(v, str)]
    assert len(words) > 12 and max(map(len, words)) <= 512
    assert cloud.UNREAD.endswith("It may stay open; look again before you reject it, since no later call brings back a finding a person rejected")


def test_the_table_holds_one_row_for_each_setting_with_its_source_and_refuses_any_other() -> None:
    doc = yaml.safe_load((ROOT / cloud.TABLE_PATH).read_text(encoding="utf-8"))
    part = doc["verification"]["cloud"]
    assert cloud.table_problems(doc) == [] and list(part) == [*parse.CLOUD_SETTINGS, *parse.CLOUD_REPO_SETTINGS] and len(part) == 13
    assert {key: row["source"] for key, row in part.items()} == {key: held.source for key, held in (parse.CLOUD_SETTINGS | parse.CLOUD_REPO_SETTINGS).items()}
    for change in (lambda p: p.pop(FACTOR), lambda p: p.update(other=dict(p[FACTOR])), lambda p: p[FACTOR].update(calls=2), lambda p: p[FACTOR].update(same=["setting"]),
                   lambda p: p[FACTOR].pop("source"), lambda p: p[FACTOR].update(source="somewhere")):
        bad = copy.deepcopy(doc)
        change(bad["verification"]["cloud"])
        assert len(cloud.table_problems(bad)) == 1
    for off in (None, {}, {"verification": []}, {"verification": {"cloud": []}}):
        assert cloud.table_problems(off)


def test_both_judges_judge_by_the_table_of_this_repository() -> None:
    """A sentence of the second judge took the name of the table's part, so the real table was refused at every
    load and no cloud verdict could be made, the first judge's neither. Nothing here stands in for the table."""
    assert (cloud.PART, cloud.TABLE_PATH) == ("cloud", "catalog/verification.yaml")
    cloud.table.cache_clear()
    held = cloud.table()
    assert list(held.rows) == [*parse.CLOUD_SETTINGS, *parse.CLOUD_REPO_SETTINGS] and held.rows == cloud.load(ROOT)["verification"]["cloud"]
    v = cloud.judge(finding(), [BAD] * 3, same_place=True)
    assert (v.result, v.criteria_sha256) == ("reproduced", held.sha256)
    rows = parse.github_repos_v1(githubrepos.output(githubrepos.repo(1, scanning={"secret_scanning": "disabled"})))
    of = {"standards": {"type": cloud.REPO_TYPE, "setting": "secret_scanning", "severity": "high", "which": rows[4]["which"]}}
    v = cloud.judge_repositories(of, rows, [rows] * 3, same_place=True)
    assert (v.result, v.criteria_sha256) == ("reproduced", held.sha256)


def test_no_name_of_the_judge_is_bound_twice() -> None:
    """Python keeps the last one for every caller and says nothing."""
    names = []
    for node in ast.parse(Path(cloud.__file__).read_text(encoding="utf-8")).body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            names.append(node.name)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            names += [t.id for t in targets if isinstance(t, ast.Name)]
    assert [name for name in dict.fromkeys(names) if names.count(name) > 1] == []


def test_a_table_that_cannot_be_read_is_refused_by_name(tmp_path: Path) -> None:
    with pytest.raises(VerifyError, match=r"cannot read catalog/verification\.yaml"):
        cloud.load(tmp_path)


def test_the_criteria_hash_covers_what_a_value_is_taken_for_and_moves_no_other_lanes(monkeypatch: pytest.MonkeyPatch) -> None:
    """A verdict names a table. What makes a value good or bad stands in the parser, so its hash is in there too."""
    before, others = cloud.table().sha256, web.table().sha256
    kinder = {**parse.CLOUD_SETTINGS, FACTOR: parse.CLOUD_SETTINGS[FACTOR]._replace(severities=("low",))}
    real = parse._repository_creation
    turned = {**parse.CLOUD_SETTINGS, "repository_creation": parse.CLOUD_SETTINGS["repository_creation"]._replace(severities=("low", "high"))}
    for name, value in (("CLOUD_SETTINGS", kinder), ("CLOUD_SETTINGS", turned), ("CLOUD_HOST", "github.com"), ("_repository_creation", lambda org: ("passed", None) if real(org)[0] == "unsaid" else real(org))):
        with monkeypatch.context() as patch:
            patch.setattr(parse, name, value)
            cloud.table.cache_clear()
            assert cloud.table().sha256 != before, name
        cloud.table.cache_clear()
    assert cloud.table().sha256 == before and web.table().sha256 == others


def test_the_judge_is_found_with_the_others() -> None:
    assert "cloud" in {m.name for m in pkgutil.iter_modules(verify.__path__)} and importlib.import_module("knight.verify.cloud") is cloud


# --- the hash holds the judges' words and their own number ----------------------------------


def test_the_table_hash_covers_every_reason_the_judges_give_what_a_read_asks_for_and_their_own_number(monkeypatch: pytest.MonkeyPatch) -> None:
    """Failed before: a word of a reason could change under an unmoved hash, and each older verdict read as forged, which stops the engagement."""
    asked = {getattr(cloud, name, None) for judged in (cloud.judge, cloud.judge_repositories) for name in re.findall(r"\b[A-Z][A-Z0-9_]+\b", inspect.getsource(judged))}
    words = {text for text in asked if isinstance(text, str) and " " in text}
    assert words == set(cloud.REASONS) and len(cloud.REASONS) == len(words) and set(cloud.REPO_REASONS) <= words
    before = cloud.table().sha256
    for owner, name, value in ((cloud, "REASONS", (*cloud.REASONS[:-1], cloud.REASONS[-1] + ".")), (cloud, "JUDGE", cloud.JUDGE + 1),
                               (parse, "CLOUD_LISTS", (*parse.CLOUD_LISTS, parse.CLOUD_LISTS[0][1:])), (parse, "CLOUD_REPO_LISTS", (*parse.CLOUD_REPO_LISTS, parse.CLOUD_REPO_LISTS[0][1:]))):
        with monkeypatch.context() as patch:
            patch.setattr(owner, name, value)
            cloud.table.cache_clear()
            assert cloud.table().sha256 != before, name
        cloud.table.cache_clear()
    assert cloud.table().sha256 == before


HIGH, LOW, NONE = read(**ANYONE), read(members_can_create_repositories=True, members_can_create_private_repositories=True), read()
CREATE, TOKEN = "repository_creation", "workflow_token_permission"
# The answers of `judge` over fixed reads, by the judges' number. Whoever changes an answer adds a row under the next number and
# raises JUDGE; a row that stands is never edited, since verdicts under its hash are in chains already.
CASES = {"bad again": (finding(), [BAD] * 3), "mended": (finding(), [MENDED] * 3), "mended in half": (finding(CREATE, "high"), [LOW] * 3),
         "worse": (finding(CREATE, "low"), [LOW, HIGH, LOW]), "not said": (finding(), [MENDED, UNSAID, MENDED]), "bad once": (finding(), [BAD, MENDED, MENDED]),
         "one failed": (finding(), [BAD, None, BAD]), "two alone": (finding(), [BAD, BAD]), "cut": (finding(), [BAD, BAD[:-1], BAD]),
         "no setting": (finding("other"), [BAD] * 3), "not its severity": (finding(TOKEN, "low"), [BAD] * 3)}
ANSWERED = {1: {"bad again": ("reproduced", 3, cloud.REPRODUCED), "mended": ("not_reproduced", 0, cloud.GONE), "mended in half": ("not_reproduced", 0, cloud.HALF),
                "worse": ("inconclusive", 2, cloud.WORSE), "not said": ("inconclusive", 0, cloud.UNREAD), "bad once": ("inconclusive", 1, cloud.SOME),
                "one failed": ("inconclusive", None, cloud.FAILED), "two alone": ("inconclusive", None, cloud.COUNT), "cut": ("inconclusive", None, cloud.SHAPE),
                "no setting": ("inconclusive", None, cloud.UNJUDGED), "not its severity": ("inconclusive", None, cloud.UNJUDGED)}}
OPEN, CLOSED = githubrepos.repo(1, scanning={"secret_scanning": "disabled"}), githubrepos.repo(1)
REPO_CASES = {"bad again": [OPEN] * 3, "good": [CLOSED] * 3, "bad once": [OPEN, CLOSED, CLOSED], "archived": [CLOSED, githubrepos.repo(1, read="archived", archived=True), CLOSED],
              "not said": [CLOSED, githubrepos.repo(1, scanning={}), CLOSED], "one failed": [OPEN, None, OPEN]}
REPO_ANSWERED = {1: {"bad again": ("reproduced", 3, cloud.REPRODUCED), "good": ("not_reproduced", 0, cloud.GONE_EACH), "bad once": ("inconclusive", 1, cloud.SOME),
                     "archived": ("inconclusive", 0, cloud.LEFT), "not said": ("inconclusive", 0, cloud.UNREAD_EACH), "one failed": ("inconclusive", None, cloud.FAILED)}}


def test_the_judges_answers_are_the_ones_their_number_stands_for() -> None:
    got = {name: cloud.judge(*case, same_place=True) for name, case in CASES.items()}
    assert {name: (v.result, v.named, v.reason) for name, v in got.items()} == ANSWERED[cloud.JUDGE]
    source = parse.github_repos_v1(githubrepos.output(OPEN))
    of = {"standards": {"type": cloud.REPO_TYPE, "setting": "secret_scanning", "severity": "high", "which": source[4]["which"]}}
    reads = {name: [None if one is None else parse.github_repos_v1(githubrepos.output(one)) for one in case] for name, case in REPO_CASES.items()}
    judged = {name: cloud.judge_repositories(of, source, calls, same_place=True) for name, calls in reads.items()}
    assert {name: (v.result, v.named, v.reason) for name, v in judged.items()} == REPO_ANSWERED[cloud.JUDGE]


def test_a_finding_no_new_read_asks_about_is_not_judged_and_fresh_reads_of_an_older_list_judge_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(parse, "CLOUD_LISTS", (*parse.CLOUD_LISTS, parse.CLOUD_LISTS[0][1:]))
    today = read(**ANYONE)
    assert cloud.judge(finding(), [today] * 3, same_place=True).reason == cloud.UNJUDGED
    assert cloud.judge(finding(CREATE, "high"), [today] * 3, same_place=True).result == "reproduced"
    assert cloud.judge(finding(CREATE, "high"), [today, HIGH, today], same_place=True).reason == cloud.SHAPE
