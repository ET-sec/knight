"""The parser of the one line Knight's reader prints of a GitHub organization's repositories (parse.github_repos_v1), the run record's
field for it, and the sentences that name a right the token was missing.

A setting is bad on a branch only when GitHub said two things of it: that no rule at all holds, and that the older protection is
off. One repository that was not read, or a list that may be short, and nothing is called good. Every line is
made up (tests/githubrepos.py). Each test failed before: there was no parser, and no field for what it reads.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from githuborg import HOST, SUBJECT
from githubrepos import FULL, STRONG, WEAK, bare, line, output, repo
from knight import failure, findings, parse, parsers, report, run

BRANCH = ["review_required", "status_checks_required", "force_push_blocked", "branch_deletion_blocked"]
SCANNING = ["secret_scanning", "push_protection"]
SETTINGS = [*BRANCH, *SCANNING]
BY = ["approvals", "checks", "allow_force_pushes", "allow_deletions"]  # the older protection's key for each branch setting


def rows(*repositories: dict[str, Any], **change: Any) -> dict[str, dict[str, Any]]:
    return {r["setting"]: r for r in parse.github_repos_v1(output(*repositories, **change))}


def states(*repositories: dict[str, Any], **change: Any) -> dict[str, str]:
    return {setting: row["state"] for setting, row in rows(*repositories, **change).items()}


def test_good_repositories_give_six_rows_that_passed_with_their_numbers_and_no_name() -> None:
    records = parse.github_repos_v1(output(repo(7001), repo(7002), repo(7003, read="archived", scanning={})))
    assert [r["setting"] for r in records] == SETTINGS == list(parse.CLOUD_REPO_SETTINGS)
    assert records[0] == {"setting": "review_required", "state": "passed", "severity": None, "failed": 0, "passed": 2, "unsaid": 0, "not_shown": 0, "not_reached": 0, "refused": 0, "archived": 1,
                          "whole": True, "which": None, "failed_ids": [], "passed_ids": [7001, 7002], "unsaid_ids": [], "owner": parse.cloud_name_sha256(SUBJECT), "host": HOST, "basis": {"record": "observed"}}
    assert {(r["state"], r["passed"], r["archived"]) for r in records} == {("passed", 2, 1)}
    assert tuple(records[0]) == tuple(parsers.REGISTRY["github_repos_v1"].fields)
    parsers.check_records("github_repos_v1", records)
    assert not [word for word in ("site-", SUBJECT) if word in json.dumps(records)]


def test_a_branch_nothing_protects_is_bad_only_beside_a_whole_and_empty_answer_of_the_rules() -> None:
    """GitHub said "Branch not protected" of a branch a ruleset protects, so its word alone is no finding."""
    got = rows(bare())
    assert {setting: (got[setting]["state"], got[setting]["severity"]) for setting in BRANCH} == {
        "review_required": ("failed", "high"), "status_checks_required": ("failed", "high"), "force_push_blocked": ("failed", "high"), "branch_deletion_blocked": ("failed", "medium")}
    for rule in ({"type": "deletion"}, {"type": "creation"}, {"type": "pull_request", "count": 0}, {"type": "pull_request"}):
        got = states(repo(rules=[rule], older="not_protected"))
        assert "failed" not in got.values(), rule
        assert [got[setting] for setting in BRANCH[:3]] == ["unsaid"] * 3 and got["branch_deletion_blocked"] == ("passed" if rule["type"] == "deletion" else "unsaid")


@pytest.mark.parametrize("older", ["no_right", "forbidden", "not_found", "past_the_most"])
def test_no_rule_and_an_older_protection_nobody_read_say_nothing(older: str) -> None:
    got = states(repo(rules=[], older=older))
    assert {got[setting] for setting in BRANCH} == {"unsaid"} and {got[setting] for setting in SCANNING} == {"passed"}


@pytest.mark.parametrize("read", ["forbidden", "not_found", "no_branch", "too_many_rules", "past_the_most"])
def test_a_repository_whose_rules_were_not_read_says_nothing_of_its_branch(read: str) -> None:
    """The reader asks for the older protection of such a one too, and its word cannot make a finding alone: a rule may hold."""
    asked = {} if read in ("no_branch", "past_the_most") else {"older": "not_protected"}
    assert {states(repo(read=read, **asked))[setting] for setting in BRANCH} == {"unsaid"}
    if asked:
        assert {states(repo(read=read, older="protected"))[setting] for setting in BRANCH} == {"passed"}


@pytest.mark.parametrize(("at", "setting"), list(enumerate(BRANCH)))
def test_a_rule_or_the_older_protection_is_enough_for_its_own_setting_alone(at: int, setting: str) -> None:
    got = states(repo(rules=[FULL[at]], older="no_right"))
    assert got.pop(setting) == "passed" and [got[other] for other in BRANCH if other != setting] == ["unsaid"] * 3
    got = states(repo(rules=[], older="protected", protection={BY[at]: STRONG[BY[at]]}))
    assert got.pop(setting) == "passed" and [got[other] for other in BRANCH if other != setting] == ["unsaid"] * 3


def test_an_older_protection_that_asks_for_less_is_no_pass_and_no_finding() -> None:
    assert {states(repo(rules=[], older="protected", protection=WEAK))[setting] for setting in BRANCH} == {"unsaid"}
    assert {states(repo(rules=[], older="protected", protection={}))[setting] for setting in BRANCH} == {"unsaid"}


def test_whether_administrators_are_held_too_is_read_and_moves_no_state() -> None:
    """A rule that stands is no word on who may pass it by, and the page says that this was not read."""
    without = {k: v for k, v in STRONG.items() if k != "enforce_admins"}
    seen = [states(repo(rules=[], older="protected", protection=held)) for held in (STRONG, {**STRONG, "enforce_admins": False}, without)]
    assert seen[0] == seen[1] == seen[2] and set(seen[0].values()) == {"passed"}


def test_the_two_scanning_words_are_read_as_github_sent_them_and_a_missing_one_says_nothing() -> None:
    for word, state in (("enabled", "passed"), ("disabled", "failed")):
        got = rows(repo(scanning={"secret_scanning": word, "secret_scanning_push_protection": word}))
        assert {(got[setting]["state"], got[setting]["severity"]) for setting in SCANNING} == {(state, "high" if state == "failed" else None)}
    assert {states(repo(scanning={}))[setting] for setting in SCANNING} == {"unsaid"}


def test_one_bad_repository_is_enough_and_one_that_was_not_read_calls_nothing_good() -> None:
    got = rows(repo(1), bare(2), repo(3, read="forbidden", older="no_right"))
    assert [got["review_required"][key] for key in ("state", "failed", "passed", "unsaid", "not_shown")] == ["failed", 1, 1, 1, 1]
    got = rows(repo(1), repo(2, read="past_the_most"))
    assert [got["review_required"][key] for key in ("state", "failed", "passed", "unsaid", "not_shown")] == ["unsaid", 0, 1, 1, 0]
    assert got["secret_scanning"]["state"] == "passed"


@pytest.mark.parametrize("counted", [{}, {"public_repos": 1}, {"total_private_repos": 1}, {"public_repos": 1, "total_private_repos": 1}, {"public_repos": 0, "total_private_repos": 0}],
                         ids=["none", "the public one", "the private one", "more", "fewer"])
def test_a_list_githubs_own_counts_do_not_bear_out_calls_nothing_good_and_still_shows_what_is_bad(counted: dict[str, int]) -> None:
    """A repository the token may not see is on no list, so nothing looks missing (the find that took M1 down once)."""
    assert set(states(repo(), counted=counted).values()) == {"unsaid"}
    got = rows(bare(), counted=counted)
    assert {got[setting]["state"] for setting in BRANCH} == {"failed"} and {row["whole"] for row in got.values()} == {False}


@pytest.mark.parametrize("held", [(), (repo(1, read="archived"), repo(2, read="archived"))], ids=["empty", "all archived"])
def test_an_account_with_no_repository_that_takes_a_change_calls_nothing_good(held: tuple[dict[str, Any], ...]) -> None:
    """Good on every one of none is no word. The read is done all the same, and says so."""
    got = rows(*held)
    assert {(row["state"], row["whole"], row["archived"]) for row in got.values()} == {("unsaid", True, len(held))}
    result, extra = filed(*held)
    assert (result.status, extra, len(result.cloud_repositories or [])) == ("done", {}, 6)
    assert result.reasons == ["the list holds no repository that is not archived, so there was nothing to ask and nothing is called good"]


WHOLE = json.dumps(line(repo()))
OFF: dict[str, bytes] = {
    "nothing at all": b"",
    "no line feed": WHOLE.encode(),
    "the line cut short": (WHOLE[:-30] + "\n").encode(),
    "two lines": (WHOLE + "\n" + WHOLE + "\n").encode(),
    "a list": output(doc="[]"),
    "a byte order mark": b"\xef\xbb\xbf" + output(repo()),
    "no utf-8": output(repo()).replace(b"site", b"\xff\xfe"),
    "too large": output(repo(name="a" * 4_200_000)),
    "another form": output(repo(), **{"knight-github-repos": 2}),
    "a form that is true": output(repo(), **{"knight-github-repos": True}),
    "the organization's line": output(doc={"knight-github-org": 1, "host": HOST, "organization": {}, "workflow": {}}),
    "another host": output(repo(), host="github.com"),
    "another order": output(doc=dict(reversed(line(repo()).items()))),
    "a key of its own": output(repo(), note="fine"),
    "a login that is a path": output(repo(), login="acme/../other"),
    "a count of its own": output(repo(), counted={"public_repos": 0, "private": 1}),
    "a count that is true": output(repo(), counted={"public_repos": True}),
    "a count below nothing": output(repo(), counted={"public_repos": -1}),
    "more requests than the most": output(repo(), requests=501),
    "repositories that are no list": output(repo(), repositories={}),
    "a repository that is a word": output(doc=line(**{"repositories": ["site"]})),
    "a repository twice": output(repo(1), repo(1, name="other")),
    "a name twice, in another case": output(repo(1), repo(2, name="SITE-1")),
    "a key the reader never prints": output(repo(temp_clone_token="A" * 29)),
    "a repository's keys in another order": output(dict(reversed(repo().items()))),
    "a name with a slash": output(repo(name="a/b")),
    "a number that is a word": output(repo(id="7")),
    "private as a word": output(repo(private="yes")),
    "a scanning word nobody read": output(repo(secret_scanning="paused")),
    "a word for the read nobody read": output(repo(read="fine")),
    "a word for the older one nobody read": output(repo(rules=[], older="fine")),
    "archived and read": output(repo(archived=True)),
    "not archived, and says so": output(repo(read="archived", archived=False)),
    "rules beside a refusal": output({**repo(read="forbidden", older="no_right"), "rules": []}),
    "no rules beside a read": output({k: v for k, v in repo().items() if k != "rules"}),
    "rules that are no list": output(repo(rules={})),
    "a rule with a name": output(repo(rules=[{"type": "deletion", "name": "x"}], older="no_right")),
    "a rule of no form": output(repo(rules=[{"type": "Deletion!"}], older="no_right")),
    "a count on a rule that has none": output(repo(rules=[{"type": "deletion", "count": 1}], older="no_right")),
    "a count that is a word": output(repo(rules=[{"type": "pull_request", "count": "1"}], older="no_right")),
    "no word for the older one where it was owed": output(repo(rules=[])),
    "a word for the older one where all four rules hold": output(repo(older="not_protected")),
    "a protection nobody read": output({**bare(), "protection": STRONG}),
    "no protection beside protected": output({k: v for k, v in repo(rules=[], older="protected").items() if k != "protection"}),
    "a protection's key the reader never prints": output(repo(rules=[], older="protected", protection={**STRONG, "lock_branch": True})),
    "a protection's yes for a number": output(repo(rules=[], older="protected", protection={"approvals": True})),
    "a protection's number for a yes": output(repo(rules=[], older="protected", protection={"allow_deletions": 0})),
    "administrators as a number": output(repo(rules=[], older="protected", protection={"enforce_admins": 1})),
    "administrators out of their place": output(repo(rules=[], older="protected", protection={"allow_deletions": False, "enforce_admins": True})),
    "a key twice": output(doc=WHOLE.replace('"archived": false', '"archived": false, "archived": true')),
}


@pytest.mark.parametrize("off", OFF)
def test_an_output_that_is_cut_or_off_its_form_is_refused_and_quotes_nothing(off: str) -> None:
    with pytest.raises(parse.ParseError) as raised:
        parse.github_repos_v1(OFF[off])
    assert not [word for word in (SUBJECT, "site", "paused", "fine", "../", "AAAA", "Deletion!") if word in str(raised.value)]


def test_a_reply_about_another_account_is_refused_for_the_call() -> None:
    mine = parse.github_repos_v1(output(repo()))
    parse.cloud_check(mine, SUBJECT.upper())
    with pytest.raises(parse.ParseError):
        parse.cloud_check(mine, "other-lab")


def test_rows_that_are_not_the_parsers_six_say_nothing() -> None:
    good = parse.github_repos_v1(output(repo(1), bare(2)))
    read = parse.cloud_repos_read(good)
    assert read is not None and list(read) == SETTINGS and (read["review_required"].state, read["review_required"].failed) == ("failed", 1)
    for change in ({"state": "passed", "severity": None}, {"state": "fine"}, {"severity": "low"}, {"failed": 0}, {"passed": 2}, {"unsaid": -1}, {"not_shown": 1}, {"not_reached": 1}, {"refused": 1}, {"passed": True},
                   {"whole": 1}, {"whole": False}, {"archived": 3}, {"which": None}, {"which": "a" * 64}, {"which": "a" * 63}, {"failed_ids": []}, {"failed_ids": [1]}, {"failed_ids": [1, 2]}, {"failed_ids": ["2"]}, {"failed_ids": [True]},
                   {"failed_ids": None}, {"passed_ids": [2]}, {"passed_ids": [-1]}, {"unsaid_ids": [3]}, {"owner": parse.cloud_name_sha256("other-lab")}, {"host": "github.com"}):
        assert parse.cloud_repos_read([{**good[0], **change}, *good[1:]]) is None, change
    for off in (None, [], good[1:], [*good, good[0]], good[::-1], "rows", [7], [{k: v for k, v in r.items() if not k.endswith("_ids")} for r in good]):
        assert parse.cloud_repos_read(off) is None
    # The same repositories stand in every row of one read.
    mixed = parse.github_repos_v1(output(repo(1), repo(3)))[1]
    assert parse.cloud_repos_read([good[0], mixed, *good[2:]]) is None
    assert parse.cloud_read(good) is None


def filed(*repositories: dict[str, Any], **change: Any) -> tuple[run.Result, dict[str, Any]]:
    result, extra = run.Result("done", {"target": HOST}), {}
    run._file_cloud(result, extra, [{"target": HOST, **r} for r in parse.github_repos_v1(output(*repositories, **change))], "cloud_repositories")
    return result, extra


def test_a_read_that_says_all_keeps_its_rows_and_says_nothing_more() -> None:
    result, extra = filed(repo(1), bare(2))
    assert (result.status, extra, result.reasons) == ("done", {}, run.Result("done", {}).reasons) and len(result.cloud_repositories or []) == 6 and result.cloud_settings is None


def test_a_missing_right_is_named_and_never_asked_for() -> None:
    """No right is ever required; without it the setting stays unsaid and the page names the right."""
    result, _extra = filed(repo(1, rules=[], older="no_right", scanning={}), repo(2, rules=[FULL[0]], older="not_found"), repo(3))
    assert result.status == "done" and result.reasons == [
        "not whole: 6 of the 6 settings were not said of every repository, so they are not shown clean; 6 settings of each repository the token may see, the archived ones aside",
        "on at least 2 of 3 repositories GitHub did not show whether an older branch protection stands; it shows that to a token with the right Administration, read, which this token "
        "may not have. Knight does not need that right: without it, what the rules leave open stays unsaid, neither good nor bad",
        "on at least 1 of 3 repositories GitHub did not say whether secret scanning or push protection is on; it says so to an administrator of the repository and to an owner or a "
        "security manager of the organization alone. Knight does not need that right: without it the two settings stay unsaid, neither good nor bad"]


def test_a_word_that_is_no_missing_right_names_none() -> None:
    for held in (repo(rules=[], older="past_the_most"), repo(read="past_the_most"), repo(rules=[], older="protected", protection=WEAK)):
        result, _extra = filed(held)
        assert "right" not in " ".join(result.reasons) and len(result.reasons) == (2 if "past_the_most" in held.values() else 1), held


def test_an_answer_github_refused_for_no_named_right_is_counted_and_said() -> None:
    """Failed before: these stood under "not said" and nobody heard why."""
    held = (repo(1), repo(2, rules=[], older="forbidden"), repo(3, read="no_branch"), repo(4, read="too_many_rules", older="forbidden"), repo(5, read="forbidden", older="no_right"),
            repo(6, rules=[{"type": "creation"}], older="not_protected"))
    got = rows(*held)
    assert [got[setting]["refused"] for setting in SETTINGS] == [3, 3, 3, 3, 0, 0] and [got["review_required"][key] for key in ("unsaid", "not_shown")] == [5, 1]
    said = "of at least 3 of 6 repositories GitHub refused the answer, gave none that could be read whole, or named no default branch to ask about"
    assert said in filed(*held)[0].reasons and said[0].upper() + said[1:] in page(parse.github_repos_v1(output(*held)))


def test_a_list_that_may_be_short_says_so() -> None:
    result, extra = filed(repo(), counted={"public_repos": 0})
    assert (result.status, extra) == ("done", {}) and result.reasons == [
        "GitHub's own counts do not show that the list holds every repository, so no setting is called good"]


@pytest.mark.parametrize("held", [(), (repo(read="forbidden", older="no_right", scanning={}),)], ids=["an empty list with no count", "nothing said"])
def test_a_read_in_which_github_said_nothing_fails_names_the_right_and_files_nothing(held: tuple[dict[str, Any], ...]) -> None:
    result, extra = filed(*held, counted={})
    assert (result.status, result.failure_class, result.cloud_repositories, extra) == ("failed", failure.TOOL, None, {"failure": "tool_exit"})
    assert result.reasons[0] == parse.CLOUD_REPOS_NOTHING and ("Administration, read" in " ".join(result.reasons)) is bool(held)


def test_each_setting_has_a_sentence_and_a_source_of_its_own() -> None:
    held = parse.CLOUD_REPO_SETTINGS
    assert not set(held) & set(parse.CLOUD_SETTINGS) and {len(row.severities) for row in held.values()} == {len(row.bad) for row in held.values()} == {1}
    assert len({row.bad for row in held.values()}) == 6 and all("t least one repository" in row.bad[0] and not row.bad[0].endswith(".") for row in held.values())
    assert all(row.source.startswith("GitHub's REST reference, ") for row in held.values())


def test_the_words_of_a_branch_say_what_is_known_and_no_more() -> None:
    """An older protection may be written for a pattern, and nobody knows whether GitHub then
    says "Branch not protected" too. So no word calls the branch unprotected."""
    for setting in BRANCH:
        (said,) = parse.CLOUD_REPO_SETTINGS[setting].bad
        assert said.startswith("On at least one repository no ruleset holds the default branch, and no older rule by its own name, so ") and " may " in said
        assert "protected" not in said and setting in parse.CLOUD_LOOK_ONCE
    assert set(parse.CLOUD_LOOK_ONCE) == set(BRANCH)


def test_a_bad_setting_carries_a_hash_of_the_very_repositories_it_is_bad_on() -> None:
    """Without it a person who looked and rejected the finding would hide the next repository that opens, for good."""
    def which(*held: dict[str, Any], **change: Any) -> str | None:
        return rows(*held, **change)["force_push_blocked"]["which"]

    one = which(bare(1), repo(2))
    assert one is not None and len(one) == 64 and rows(bare(1), repo(2))["secret_scanning"]["which"] is None
    assert one == which(repo(2), bare(1)) == which(bare(1, name="renamed"), repo(3), repo(2, read="forbidden", older="no_right"), counted={})
    assert len({one, which(repo(1), bare(2)), which(bare(1), bare(2)), which(bare(1), repo(2), login="other-lab"), which(bare(12)), None}) == 6


def test_the_record_holds_each_repository_by_its_number_alone_and_an_archived_one_not() -> None:
    """The judge asks what became of each repository, and nothing opens the evidence for it."""
    got = rows(repo(7009), bare(7002), repo(7003, read="archived"), repo(7004, read="forbidden", older="no_right", scanning={}), repo(7001))
    row = got["review_required"]
    assert (row["failed_ids"], row["passed_ids"], row["unsaid_ids"]) == ([7002], [7001, 7009], [7004])
    assert row["which"] == parse.cloud_repos_sha256(row["owner"], [7002]) and not [r for r in got.values() if 7003 in (*r["failed_ids"], *r["passed_ids"], *r["unsaid_ids"])]


def test_a_list_past_the_most_a_record_holds_is_refused_whole() -> None:
    """The reader stops there too: no part of a list is ever read as the whole."""
    assert parse.GITHUB_REPOS_MOST == 5000
    records = parse.github_repos_v1(output(*(repo(n) for n in range(1, 5001)), requests=500))
    parsers.check_records("github_repos_v1", records)
    assert len(records[0]["passed_ids"]) == 5000
    with pytest.raises(parse.ParseError, match="more than 5000 repositories"):
        parse.github_repos_v1(output(*(repo(n) for n in range(1, 5002)), requests=500))


def test_past_the_top_number_the_newest_are_named_by_their_count_and_no_other_run_is_promised() -> None:
    held = (repo(1), repo(2, rules=[FULL[0]], older="past_the_most"), repo(3, read="past_the_most"), repo(4, read="past_the_most"))
    got = rows(*held)
    assert [got[setting]["not_reached"] for setting in SETTINGS] == [2, 3, 3, 3, 0, 0]
    result, _extra = filed(*held)
    assert result.status == "done" and result.reasons[1:] == [
        "the newest 3 of 4 repositories were not read to the end: one read asks a set number of questions at most and begins with the oldest, so another run reads the same ones again"]
    assert "The newest 3 of 4 repositories were not read to the end" in page(parse.github_repos_v1(output(*held)))


def page(records: Any) -> str:
    """Section 7's lines for one done read of repositories whose record holds `records`."""
    data = {"lane": "cloud-audit", "tool": "github-org", "profile": "repositories", "status": "done", "run_id": "r1", "target": HOST, "record_sha256": "0" * 64}
    entry = {"seq": 1, "kind": "call", "data": data, "time": "2026-12-25T12:00:00Z", "hash": "0" * 64}
    lines = report._cloud_reads(report._Chain([entry]), [(entry, data, {"call": {"subject": SUBJECT}, "cloud_repositories": records})])
    return " ".join("".join(p if isinstance(p, str) else p.text for p in one.parts) for one in lines)


def test_the_report_says_what_was_read_of_how_many_and_names_the_missing_right() -> None:
    assert findings.CLOUD_REPOS_CALL == ("cloud-audit", "github-org", "repositories")
    said = page(parse.github_repos_v1(output(bare(1), repo(2, rules=[], older="no_right"), repo(3, read="archived", scanning={}), counted={})))
    assert "account " + SUBJECT + ": 6 settings of each repository the token may see, the archived ones aside" in said
    assert "It saw 2 repositories and 1 archived, which was asked nothing" in said and "do not show that the list holds every repository" in said
    assert "review_required: bad on 1, good on 0, not said of 1" in said and "secret_scanning: bad on 0, good on 2, not said of 0" in said
    assert "the right Administration, read" in said and "On at least 1 of 2 repositories GitHub did not show" in said and "site-" not in said
    numbered = page(parse.github_repos_v1(output(bare(70001), repo(70002))))
    assert "7000" not in numbered
    assert "Who may pass a rule by was not read" in said
    assert "What the provider said is not on record, so nothing is shown clean" in page(None)


def test_a_new_output_is_held_to_todays_list_of_repository_settings_and_an_older_record_to_any_that_was_todays(monkeypatch: pytest.MonkeyPatch) -> None:
    """Failed before: one list alone was known, today's."""
    old = parse.github_repos_v1(output(bare(1)))
    held = parse.CLOUD_REPO_SETTINGS["review_required"]
    monkeypatch.setitem(parse.CLOUD_REPO_SETTINGS, "review_required", held._replace(severities=("high", "medium"), bad=held.bad * 2, retired=("high",)))
    monkeypatch.setattr(parse, "CLOUD_REPO_LISTS", (*parse.CLOUD_REPO_LISTS, tuple(SETTINGS[:-1])))
    today = parse.github_repos_v1(output(bare(1)))
    read = parse.cloud_repos_read(today)
    assert read is not None and list(read) == SETTINGS[:-1] and read["review_required"].severity == "medium"
    assert parse.cloud_repos_read(old) is None and (parse.cloud_repos_read(old, older=True) or {})["review_required"].severity == "high"
    result = run.Result("done", {})
    run._file_cloud(result, {}, old, "cloud_repositories")
    assert (result.status, result.cloud_repositories) == ("failed", None)
    for change in ({"severity": "low"}, {"severity": None}, {"state": "passed"}, {"which": None}):
        assert parse.cloud_repos_read([{**old[0], **change}, *old[1:]], older=True) is None, change
    assert parse.cloud_repos_read([{**old[0], "severity": "medium"}, *old[1:]]) is None and parse.cloud_repos_read(old[1:], older=True) is None


@pytest.mark.parametrize("gone", [("review_required",), BRANCH], ids=["one of them", "all four"])
def test_what_kept_a_read_from_being_whole_is_said_of_the_settings_its_own_list_holds(monkeypatch: pytest.MonkeyPatch, gone: tuple[str, ...]) -> None:
    monkeypatch.setattr(parse, "CLOUD_REPO_LISTS", (tuple(setting for setting in SETTINGS if setting not in gone),))
    read = parse.cloud_repos_read(parse.github_repos_v1(output(repo(1, rules=[], older="no_right", scanning={}))))
    assert read is not None
    said = parse.cloud_repos_gaps(read)
    assert any("scanning" in line for line in said) and any("older branch protection" in line for line in said) is (len(gone) == 1)
