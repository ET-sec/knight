"""The judge of a setting of an account's repositories (verify/cloud.py judge_repositories).

A finding names its very repositories by one hash, and the judge asks of each of them, in each of three reads, what became of it. The run
records hold GitHub's number of each, and nothing opens the evidence. Others neither close the finding nor hold it
open, one that is archived, gone or unread closes nothing, and no number of reads calls a branch unprotected. An earlier
judge compared the hashes of two sets, and a later one read the sealed lines. The lines are made up
(tests/githubrepos.py).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from githuborg import SUBJECT
from githubrepos import FULL, bare, repo
from githubrepos import output as printed
from knight import parse
from knight.verify import cloud

BRANCH = {"review_required": "high", "status_checks_required": "high", "force_push_blocked": "high", "branch_deletion_blocked": "medium"}
SCANNING = {"secret_scanning": "high", "push_protection": "high"}
ALL = BRANCH | SCANNING
OFF = {"secret_scanning": "disabled", "secret_scanning_push_protection": "disabled"}


def output(*held: dict[str, Any], **change: Any) -> list[dict[str, Any]]:
    """The rows one read's run record holds, with the target the run loop adds."""
    return [{"target": "api.github.com", **row} for row in parse.github_repos_v1(printed(*held, **change))]


def bad(number: int, **change: Any) -> dict[str, Any]:
    return bare(number, scanning=OFF, **change)


def unread(number: int) -> dict[str, Any]:
    return repo(number, read="forbidden", older="no_right", scanning={})


def finding(setting: str, /, *numbers: int, **change: Any) -> dict[str, Any]:
    return {"lane": "cloud-audit", "standards": {"type": cloud.REPO_TYPE, "setting": setting, "severity": ALL[setting],
                                                 "which": parse.cloud_repos_sha256(parse.cloud_name_sha256(SUBJECT), list(numbers)), **change}}


ONE, TWO = output(repo(1), bad(2)), output(bad(1), bad(2), repo(3))  # the sources of a finding on 2, and of one on 1 and 2


def judge(setting: str, numbers: tuple[int, ...], calls: list[Any], source: Any = None, same_place: bool = True) -> cloud.Verdict:
    return cloud.judge_repositories(finding(setting, *numbers), source or (ONE if numbers == (2,) else TWO), calls, same_place=same_place)


@pytest.mark.parametrize("setting", SCANNING)
def test_three_reads_that_say_it_of_each_of_them_reproduce_it(setting: str) -> None:
    v = judge(setting, (2,), [ONE] * 3)
    assert (v.result, v.named, v.reason, v.basis) == ("reproduced", 3, cloud.REPRODUCED, "observed")


@pytest.mark.parametrize("setting", BRANCH)
def test_no_number_of_reads_calls_a_branch_unprotected_and_a_person_is_sent_to_look_once(setting: str) -> None:
    """The finding stays a candidate and is printed with those nobody verified."""
    v = judge(setting, (2,), [ONE] * 3)
    assert (v.result, v.named, v.reason) == ("inconclusive", 3, cloud.LOOK)
    assert "no ruleset holds the branch, and no older rule by its own name" in v.reason and "a person looks once" in v.reason


def test_who_is_sent_to_look_hears_that_a_rejection_is_for_good() -> None:
    """A rule for a pattern holds the branch today and may be deleted tomorrow; GitHub's words are the same on both days, so a finding
    rejected for it would stay hidden on the day it becomes true."""
    assert "leave it open when an older rule for a pattern holds the branch today" in cloud.LOOK.lower()
    asks = [words for name, words in vars(cloud).items() if name.isupper() and isinstance(words, str) and "a person looks" in words]
    assert len(asks) >= 2 and all(words.endswith(cloud.STAYS) for words in (*asks, cloud.STILL_BAD, cloud.UNREAD, cloud.UNREAD_EACH, cloud.UNNUMBERED, cloud.UNMATCHED)) and max(map(len, asks)) <= 512


@pytest.mark.parametrize("setting", ALL)
def test_three_reads_that_say_each_of_them_is_good_drop_it(setting: str) -> None:
    for numbers in ((2,), (1, 2)):
        v = judge(setting, numbers, [output(repo(1), repo(2), repo(3))] * 3)
        assert (v.result, v.named, v.reason) == ("not_reproduced", 0, cloud.GONE_EACH)


@pytest.mark.parametrize("setting", ALL)
@pytest.mark.parametrize("others", [(bad(1), bad(9)), (unread(1), unread(9)), (repo(9, read="archived"),), ()], ids=["bad", "unread", "archived", "none"])
@pytest.mark.parametrize("counted", [None, {}, {"public_repos": 7, "total_private_repos": 7}], ids=["whole", "no count", "another count"])
def test_others_neither_close_a_finding_nor_hold_it_open(setting: str, others: tuple[dict[str, Any], ...], counted: Any) -> None:
    """One more went bad: the finding on 2 is as true as before (it was dropped with false words). And 2 is mended whatever became of 9."""
    v = judge(setting, (2,), [output(*others, bad(2), counted=counted)] * 3)
    assert (v.named, v.reason) == (3, cloud.LOOK if setting in BRANCH else cloud.REPRODUCED)
    v = judge(setting, (2,), [output(*others, repo(2), counted=counted)] * 3)
    assert (v.result, v.reason) == ("not_reproduced", cloud.GONE_EACH)


@pytest.mark.parametrize("setting", ALL)
@pytest.mark.parametrize("other", [repo(1), unread(1), repo(1, read="archived"), None], ids=["mended", "unread", "archived", "gone"])
def test_a_finding_stands_while_one_of_its_repositories_is_still_bad(setting: str, other: dict[str, Any] | None) -> None:
    now = output(*([other] if other else []), bad(2), repo(3))
    for calls in ([now] * 3, [TWO, now, TWO]):
        v = judge(setting, (1, 2), calls)
        assert (v.result, v.named, v.reason) == ("inconclusive", calls.count(TWO), cloud.STILL_BAD) and "it stands" in v.reason


@pytest.mark.parametrize("setting", ALL)
@pytest.mark.parametrize("left", [output(repo(1), repo(2, read="archived")), output(repo(1)), output(repo(1), counted={}), output(repo(2, read="archived")), output()],
                         ids=["archived", "gone and the counts one lower", "gone and no count", "every one archived", "an empty list"])
def test_a_repository_that_left_the_view_is_no_mended_one(setting: str, left: list[dict[str, Any]]) -> None:
    """Nobody saw its setting put right, and one click brings an archived one back."""
    good = output(repo(1), repo(2))
    for calls in ([left] * 3, [good, left, good], [good, good, left]):
        v = judge(setting, (2,), calls)
        assert (v.result, v.named, v.reason) == ("inconclusive", 0, cloud.LEFT)
    # Brought back as it was, the finding is as true as before.
    assert judge(setting, (2,), [ONE] * 3).named == 3


@pytest.mark.parametrize("setting", ALL)
def test_nothing_is_dropped_while_one_of_them_was_not_read(setting: str) -> None:
    good, open_ = output(repo(1), repo(2)), output(repo(1), unread(2))
    for calls in ([open_] * 3, [good, open_, good]):
        v = judge(setting, (2,), calls)
        assert (v.result, v.named, v.reason) == ("inconclusive", 0, cloud.UNREAD_EACH)


@pytest.mark.parametrize("read", ["past_the_most", "no_branch"])
def test_one_past_the_top_number_closes_no_branch_setting(read: str) -> None:
    calls = [output(repo(1), repo(2, read=read))] * 3
    assert {judge(setting, (2,), calls).reason for setting in BRANCH} == {cloud.UNREAD_EACH} and {judge(setting, (2,), calls).reason for setting in SCANNING} == {cloud.GONE_EACH}


def test_githubs_word_alone_beside_a_rule_is_no_finding_and_no_mend() -> None:
    """GitHub said "Branch not protected" of a branch a ruleset protects."""
    calls = [output(repo(2, rules=[FULL[3]], older="not_protected"))] * 3
    assert {judge(setting, (2,), calls).reason for setting in list(BRANCH)[:3]} == {cloud.UNREAD_EACH}
    assert judge("branch_deletion_blocked", (2,), calls).result == "not_reproduced"


def test_a_new_name_moves_neither_the_hash_nor_the_verdict() -> None:
    renamed = output(repo(1, name="x"), bad(2, name="y"))
    assert renamed[4]["which"] == ONE[4]["which"] == finding("secret_scanning", 2)["standards"]["which"]
    assert judge("secret_scanning", (2,), [renamed] * 3).result == "reproduced"
    # The name of one that is good now, taken by one that is bad, is another repository.
    assert judge("secret_scanning", (2,), [output(repo(2, name="new"), bad(5, name="site-2"))] * 3).result == "not_reproduced"


@pytest.mark.parametrize("calls", [[ONE, output(repo(1), repo(2)), ONE], [output(repo(1), unread(2)), ONE, ONE], [output(repo(1)), ONE, output(repo(1), repo(2))]])
def test_one_or_two_of_three_are_inconclusive(calls: list[Any]) -> None:
    v = judge("secret_scanning", (2,), calls)
    assert (v.result, v.named, v.reason) == ("inconclusive", calls.count(ONE), cloud.SOME)


def test_a_read_that_did_not_finish_and_a_record_without_the_numbers_judge_nothing() -> None:
    old = [{key: value for key, value in row.items() if not key.endswith("_ids")} for row in ONE]
    for calls, reason in (([ONE, None, ONE], cloud.FAILED), ([ONE, old, ONE], cloud.UNNUMBERED), ([ONE, [], ONE], cloud.UNNUMBERED), ([ONE, ONE[:-1], ONE], cloud.UNNUMBERED),
                          ([ONE, "rows", ONE], cloud.UNNUMBERED)):
        v = judge("secret_scanning", (2,), calls)
        assert (v.result, v.named, v.reason) == ("inconclusive", None, reason)
    for source in (old, [1], None):
        assert cloud.judge_repositories(finding("secret_scanning", 2), source, [ONE] * 3, same_place=True).reason == cloud.UNNUMBERED  # type: ignore[arg-type]
    for off in ([ONE] * 2, [ONE] * 4, "abc", {"a": ONE}):
        assert cloud.judge_repositories(finding("secret_scanning", 2), ONE, off, same_place=True).reason == cloud.COUNT  # type: ignore[arg-type]


def test_nothing_of_the_judge_can_open_the_evidence() -> None:
    """Reader.evidence_bytes keeps its three callers (tests/test_records.py), and the judge takes rows as every other does."""
    source = Path(cloud.__file__).read_text(encoding="utf-8")
    assert "evidence_bytes" not in source and "github_repos_v1(" not in source and "from knight import parse\n" in source


def test_a_source_that_does_not_name_the_findings_repositories_judges_nothing() -> None:
    for source in (TWO, output(repo(1), repo(2)), output(repo(1), bad(2), login="other-lab")):
        assert judge("secret_scanning", (2,), [ONE] * 3, source=source).reason == cloud.UNMATCHED


def test_reads_of_another_account_or_of_none_known_judge_nothing() -> None:
    assert judge("secret_scanning", (2,), [ONE] * 3, same_place=False).reason == cloud.ELSEWHERE
    assert cloud.judge_repositories(finding("secret_scanning", 2), ONE, [ONE] * 3).reason == cloud.ELSEWHERE
    assert judge("secret_scanning", (2,), [ONE, output(repo(1), bad(2), login="other-lab"), ONE]).reason == cloud.ELSEWHERE
    assert judge("secret_scanning", (2,), [output(repo(1), bad(2), login=SUBJECT.upper())] * 3).result == "reproduced"


@pytest.mark.parametrize("change", [{"which": None}, {"which": ""}, {"which": "a" * 63}, {"which": 7}, {"which": ["a"]}, {"type": cloud.TYPE}, {"setting": "two_factor_required"},
                                    {"setting": ["a"]}, {"severity": "low"}, {"severity": None}])
def test_a_finding_the_table_does_not_name_is_not_judged(change: dict[str, Any]) -> None:
    assert cloud.judge_repositories(finding("secret_scanning", 2, **change), ONE, [ONE] * 3, same_place=True).reason == cloud.UNJUDGED
    # Nor does the judge of the account's own settings take one of these.
    assert cloud.judge(finding("secret_scanning", 2), [ONE] * 3, same_place=True).reason == cloud.UNJUDGED


def test_the_criteria_hash_covers_what_makes_a_repository_bad(monkeypatch: pytest.MonkeyPatch) -> None:
    before, real = cloud.table().sha256, parse.cloud_repo_states
    # GitHub's word alone, with no look at the rules: which the judge must not take.
    loose = lambda held: {k: "failed" if v == "unsaid" and held.get("older") == "not_protected" else v for k, v in real(held).items()}  # noqa: E731
    for owner, name, value in ((parse, "CLOUD_LOOK_ONCE", ()), (parse, "cloud_repo_states", loose), (parse, "cloud_repos_state", lambda *_at: ("passed", None)),
                               (cloud, "read_word", lambda words: "good"), (cloud, "became", lambda row, numbers: ["passed"] * len(numbers))):
        with monkeypatch.context() as patch:
            patch.setattr(owner, name, value)
            cloud.table.cache_clear()
            assert cloud.table().sha256 != before, name
        cloud.table.cache_clear()
    assert cloud.table().sha256 == before
