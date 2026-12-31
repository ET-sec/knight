"""The parser of the one line Knight's reader prints of a GitHub organization (parse.github_org_v1), and the run
record's field for it.

Two replies, seven settings, no repository. A setting GitHub did not say is neither good nor bad, and an output that is cut or that
says a word nobody has read is refused, so nothing here reads as a clean account by silence. Every line is made up
(tests/githuborg.py). Each test failed before: there was no parser, and no field for what it reads.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

import githuborg
from githuborg import ANYONE, GOOD, HIDDEN, HOST, SUBJECT, line, output, unsaid
from knight import failure, parse, parsers, run

SETTINGS = ["two_factor_required", "default_repository_permission", "repository_creation", "repository_deletion", "verified_domain",
            "workflow_token_permission", "workflow_may_approve"]


def said(**change: Any) -> dict[str, tuple[str, str | None]]:
    return {r["setting"]: (r["state"], r["severity"]) for r in parse.github_org_v1(output(**change))}


def test_a_good_organization_gives_seven_rows_that_passed_and_no_name_or_value() -> None:
    records = parse.github_org_v1(output())
    assert [r["setting"] for r in records] == SETTINGS == list(parse.CLOUD_SETTINGS)
    assert records[0] == {"setting": "two_factor_required", "state": "passed", "severity": None, "owner": parse.cloud_name_sha256(SUBJECT), "host": HOST,
                          "basis": {"record": "observed"}}
    assert {(r["state"], r["severity"]) for r in records} == {("passed", None)}
    assert tuple(records[0]) == parse.CLOUD_KEYS == tuple(parsers.REGISTRY["github_org_v1"].fields)
    parsers.check_records("github_org_v1", records)
    assert SUBJECT not in json.dumps(records)


BAD: list[tuple[dict[str, Any], str, str]] = [
    ({"two_factor_requirement_enabled": False}, "two_factor_required", "critical"),
    ({"default_repository_permission": "write"}, "default_repository_permission", "high"),
    ({"default_repository_permission": "admin"}, "default_repository_permission", "high"),
    (ANYONE, "repository_creation", "high"),
    ({**ANYONE, "members_can_create_private_repositories": True}, "repository_creation", "high"),
    ({"members_can_create_repositories": True, "members_can_create_private_repositories": True}, "repository_creation", "low"),
    ({"members_can_create_repositories": True, "members_can_create_internal_repositories": True}, "repository_creation", "low"),
    ({"members_can_delete_repositories": True}, "repository_deletion", "high"),
    ({"is_verified": False}, "verified_domain", "medium"),
    ({"default_workflow_permissions": "write"}, "workflow_token_permission", "high"),
    ({"can_approve_pull_request_reviews": True}, "workflow_may_approve", "medium"),
]


@pytest.mark.parametrize(("change", "setting", "severity"), BAD)
def test_each_bad_value_fails_its_own_setting_alone_at_the_severity_of_its_row(change: dict[str, Any], setting: str, severity: str) -> None:
    got = said(**change)
    assert got.pop(setting) == ("failed", severity) and severity in parse.CLOUD_SETTINGS[setting].severities
    assert set(got.values()) == {("passed", None)}


def test_the_word_none_is_a_good_default_permission() -> None:
    assert said(default_repository_permission="none")["default_repository_permission"] == ("passed", None)


ASKED = {"two_factor_requirement_enabled": "two_factor_required", "default_repository_permission": "default_repository_permission",
         "members_can_create_repositories": "repository_creation", "members_can_create_public_repositories": "repository_creation",
         "members_can_create_private_repositories": "repository_creation", "members_can_delete_repositories": "repository_deletion", "is_verified": "verified_domain",
         "default_workflow_permissions": "workflow_token_permission", "can_approve_pull_request_reviews": "workflow_may_approve"}


@pytest.mark.parametrize("gone", [HIDDEN, None], ids=["left out", "null"])
@pytest.mark.parametrize("key", ASKED)
def test_a_key_github_did_not_say_is_neither_good_nor_bad(key: str, gone: Any) -> None:
    """GitHub leaves out what a token may not see, so a missing key is no good setting and no bad one."""
    got = said(**{key: gone})
    assert got.pop(ASKED[key]) == ("unsaid", None) and set(got.values()) == {("passed", None)}


@pytest.mark.parametrize("change", [
    {"members_can_create_repositories": True},                                                              # yes, and to no kind
    {"members_can_create_public_repositories": True},                                                       # no, and yes to one kind
    {**ANYONE, "members_can_create_private_repositories": None},                                            # yes to one, one not said
    {"members_can_create_repositories": True, **unsaid("members_can_create_internal_repositories")},        # yes, and the one kind that says so is missing
], ids=["yes to no kind", "no and a yes", "one not said", "the internal kind hidden"])
def test_words_that_contradict_each_other_or_miss_a_kind_say_nothing_of_who_may_create(change: dict[str, Any]) -> None:
    assert said(**change)["repository_creation"] == ("unsaid", None)


def test_an_organization_outside_an_enterprise_has_no_internal_kind_and_is_read_all_the_same() -> None:
    assert said(**unsaid("members_can_create_internal_repositories"))["repository_creation"] == ("passed", None)
    assert said(**ANYONE, **unsaid("members_can_create_internal_repositories"))["repository_creation"] == ("failed", "high")


WHOLE = json.dumps(line())
OFF: dict[str, bytes] = {
    "nothing at all": b"",
    "no line feed": WHOLE.encode(),
    "the line cut short": (WHOLE[:-30] + "\n").encode(),
    "two lines": (WHOLE + "\n" + WHOLE + "\n").encode(),
    "a word before it": ("ready\n" + WHOLE + "\n").encode(),
    "a list": output("[]"),
    "a byte order mark": b"\xef\xbb\xbf" + output(),
    "no utf-8": output().replace(b"acme", b"\xff\xfe"),
    "too large": output(login="a" * 17000),
    "another form": output(form=2),
    "a form that is true": output(form=True),
    "another host": output(host="github.com"),
    "no host": output({k: v for k, v in line().items() if k != "host"}),
    "no workflow reply": output({k: v for k, v in line().items() if k != "workflow"}),
    "another order": output(dict(reversed(line().items()))),
    "a key of its own": output({**line(), "note": "fine"}),
    "a key the reader never copies": output({**line(), "organization": {**line()["organization"], "billing_email": "a@b.example"}}),
    "a login among the workflow's keys": output({**line(), "workflow": {**line()["workflow"], "login": SUBJECT}}),
    "a key twice": output(WHOLE.replace('"is_verified": true', '"is_verified": true, "is_verified": false')),
    "a reply that is a list": output({**line(), "workflow": []}),
    "no login": output(login=HIDDEN),
    "a login that is a path": output(login="acme/../other"),
    "a word GitHub's pages do not name": output(default_repository_permission="maintain"),
    "a number for a yes": output(is_verified=1),
    "a word for a yes": output(two_factor_requirement_enabled="true"),
    "a yes for a word": output(default_workflow_permissions=True),
}


@pytest.mark.parametrize("off", OFF)
def test_an_output_that_is_cut_or_off_its_form_is_refused_and_quotes_nothing(off: str) -> None:
    with pytest.raises(parse.ParseError) as raised:
        parse.github_org_v1(OFF[off])
    assert not [word for word in (SUBJECT, "maintain", "billing", "a@b.example", "../") if word in str(raised.value)]


def test_a_reply_about_another_account_is_refused_for_the_call() -> None:
    mine = parse.github_org_v1(output())
    parse.cloud_check(mine, SUBJECT)
    parse.cloud_check(mine, SUBJECT.upper())
    for subject in ("other-lab", "", None, 7):
        with pytest.raises(parse.ParseError):
            parse.cloud_check(mine, subject)


def test_each_setting_names_the_page_and_the_keys_it_is_read_from() -> None:
    """Seven rows with a source each. Every key a row is worked out from stands in its source, and every key the parser reads
    in one row's."""
    named = {key: setting for setting, held in parse.CLOUD_SETTINGS.items() for key in held.source.split(": ", 1)[1].split(", ")}
    assert named == {**ASKED, "members_can_create_internal_repositories": "repository_creation"}
    assert sorted(named) == sorted(key for keys in parse.GITHUB_ORG_KEYS.values() for key in keys) == sorted(GOOD)
    assert all(held.source.startswith("GitHub's REST reference, Get ") and not any(sentence.endswith(".") for sentence in held.bad) for held in parse.CLOUD_SETTINGS.values())
    assert parse.CLOUD_SCOPE == "7 settings of the organization, no repository was read"


def test_rows_that_are_not_the_parsers_seven_say_nothing() -> None:
    good = parse.github_org_v1(output())
    assert parse.cloud_read(good) == {setting: ("passed", None) for setting in SETTINGS}
    other = {**good[0], "owner": parse.cloud_name_sha256("other-lab")}
    for off in (None, [], good[1:], [*good, good[0]], good[::-1], "rows", [7], [{**good[0], "state": "fine"}, *good[1:]], [{**good[0], "severity": "low"}, *good[1:]],
                [{**good[0], "state": "failed", "severity": "low"}, *good[1:]], [other, *good[1:]], [{**good[0], "host": "github.com"}, *good[1:]]):
        assert parse.cloud_read(off) is None


def filed(data: bytes) -> tuple[run.Result, dict[str, Any]]:
    result, extra = run.Result("done", {"target": HOST}), {}
    run._file_cloud(result, extra, [{"target": HOST, **r} for r in parse.github_org_v1(data)], "cloud_settings")
    return result, extra


def test_a_read_in_which_github_said_nothing_fails_and_files_nothing_that_would_read_as_a_clean_account() -> None:
    result, extra = filed(output(**unsaid(*GOOD)))
    assert (result.status, result.failure_class, result.cloud_settings, extra) == ("failed", failure.TOOL, None, {"failure": "tool_exit"})
    assert result.reasons == [parse.CLOUD_NOTHING]


def test_a_read_that_misses_some_keeps_all_seven_rows_and_tells_whoever_ran_it() -> None:
    result, extra = filed(output(**unsaid("two_factor_requirement_enabled", "is_verified")))
    assert (result.status, extra) == ("done", {}) and result.cloud_settings is not None and len(result.cloud_settings) == 7
    assert result.reasons == ["not whole: the provider did not say 2 of the 7 settings it was asked, so they are not shown clean; 7 settings of the organization, no repository was read"]


def test_a_read_that_says_all_seven_says_nothing_more() -> None:
    result, extra = filed(output(is_verified=False))
    assert (result.status, extra, result.reasons) == ("done", {}, run.Result("done", {}).reasons)


def test_the_made_up_line_says_that_it_is_made_up() -> None:
    assert "made up, never recorded" in (githuborg.__doc__ or "")


# --- the lists a read ever asked for ------------------------------------------------------------------------------------------
# Every list ever shipped and every severity word ever given, written out here. Whoever changes what a read asks for adds a list below and a
# word to its setting's own; a line that stands is never edited, since a run record may hold it and does not name it.
SHIPPED = (("two_factor_required", "default_repository_permission", "repository_creation", "repository_deletion", "verified_domain", "workflow_token_permission",
            "workflow_may_approve"),)
REPO_SHIPPED = (("review_required", "status_checks_required", "force_push_blocked", "branch_deletion_blocked", "secret_scanning", "push_protection"),)
GIVEN = {"two_factor_required": {"critical"}, "default_repository_permission": {"high"}, "repository_creation": {"high", "low"}, "repository_deletion": {"high"},
         "verified_domain": {"medium"}, "workflow_token_permission": {"high"}, "workflow_may_approve": {"medium"}, "review_required": {"high"},
         "status_checks_required": {"high"}, "force_push_blocked": {"high"}, "branch_deletion_blocked": {"medium"}, "secret_scanning": {"high"}, "push_protection": {"high"}}


def test_every_list_and_every_word_a_read_ever_gave_is_still_known() -> None:
    """Failed before: one list alone was known, today's."""
    assert (parse.CLOUD_LISTS, parse.CLOUD_REPO_LISTS) == (SHIPPED, REPO_SHIPPED)
    known = parse.CLOUD_SETTINGS | parse.CLOUD_REPO_SETTINGS
    assert {setting: set(row.severities) for setting, row in known.items()} == GIVEN and all(set(row.retired) < set(row.severities) for row in known.values())
    for lists, held in ((SHIPPED, parse.CLOUD_SETTINGS), (REPO_SHIPPED, parse.CLOUD_REPO_SETTINGS)):
        assert {setting for named in lists for setting in named} == set(held) and all(len(set(named)) == len(named) for named in lists)
    schema = json.loads((Path(__file__).resolve().parents[1] / "config/schemas" / "finding.schema.json").read_text(encoding="utf-8"))["$defs"]
    for part, held in (("standards_cloud", parse.CLOUD_SETTINGS), ("standards_cloud_repositories", parse.CLOUD_REPO_SETTINGS)):
        allowed = schema[part]["properties"]
        assert set(allowed["setting"]["enum"]) == set(held) and set(allowed["severity"]["enum"]) == {word for row in held.values() for word in row.severities}


def test_a_new_output_is_held_to_todays_list_and_an_older_record_to_any_list_that_was_todays(monkeypatch: pytest.MonkeyPatch) -> None:
    old = parse.github_org_v1(output(two_factor_requirement_enabled=False))
    monkeypatch.setattr(parse, "CLOUD_LISTS", (*SHIPPED, SHIPPED[0][1:], SHIPPED[0][::-1]))
    today = parse.github_org_v1(output(two_factor_requirement_enabled=False))
    assert [r["setting"] for r in today] == list(SHIPPED[0][::-1]) and parse.cloud_read(today) == parse.cloud_read(old, older=True)
    for older in (old, old[1:]):
        read = parse.cloud_read(older, older=True)
        assert parse.cloud_read(older) is None and read is not None and len(read) == len(older)
        result = run.Result("done", {"target": HOST})
        run._file_cloud(result, {}, older, "cloud_settings")
        assert (result.status, result.cloud_settings) == ("failed", None)
    for off in (old[:-1], [*old, old[0]], [old[1], old[0], *old[2:]], [], [{**old[0], "setting": "other"}, *old[1:]], [{**old[0], "setting": ["a"]}, *old[1:]]):
        assert parse.cloud_read(off, older=True) is None


def test_a_severity_word_no_read_gives_any_more_is_known_in_an_older_record_alone(monkeypatch: pytest.MonkeyPatch) -> None:
    old = parse.github_org_v1(output(two_factor_requirement_enabled=False))
    row = parse.CLOUD_SETTINGS["two_factor_required"]
    monkeypatch.setitem(parse.CLOUD_SETTINGS, "two_factor_required", row._replace(severities=("critical", "high"), bad=row.bad * 2, retired=("critical",)))
    today = parse.github_org_v1(output(two_factor_requirement_enabled=False))
    assert (old[0]["severity"], today[0]["severity"]) == ("critical", "high") and parse.cloud_read(today) is not None
    assert parse.cloud_read(old) is None and (parse.cloud_read(old, older=True) or {})["two_factor_required"] == ("failed", "critical")
    assert parse.cloud_read([{**old[0], "severity": "low"}, *old[1:]], older=True) is None
