"""github-org's second program (containers/github-org/github_repos.py): what protects the default branch of each
repository of the one GitHub organization the signed
scope names, printed as one line of JSON on which every repository of GitHub's list says how it was read.

As in tests/test_github_org_client.py, whose helpers it takes, the program runs in this process against a TLS stand-in on
loopback that holds a certificate for api.github.com, with a canary for a token, and none may reach its output. The bodies
are made up from GitHub's own pages ("List organization repositories", "Get rules for a branch", "Get branch protection"
and the one on troubleshooting its representational state transfer (REST) API, read on 2026-12-25), but for the two in
tests/fixtures/github-org: what GitHub answered on 2026-12-25 with status 404 when asked for a branch's older
protection. Their headers were not kept. Each test failed before the commit: there was no github_repos.py.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import sys
import time
import types
from pathlib import Path
from urllib.parse import unquote

import pytest

from test_github_org_client import (  # noqa: F401 (authority is a fixture)
    HOST, JSON_TYPE, SUBJECT, Clock, Trickle, argv, asked, authority, canary_key, frame, leaked, reply,
    run)

ROOT = Path(__file__).resolve().parents[1]
FOLDER = ROOT / "containers/github-org"
SCRIPT = FOLDER / "github_repos.py"
LOGIN = "Acme-Lab"
ORG = f"/orgs/{SUBJECT}"
LIST = f"/orgs/{SUBJECT}/repos?type=all&sort=created&direction=asc&per_page=50&page="
NEXT = (("Link", f'<https://evil.invalid/other?page=2>; rel="next", <https://{HOST}/x?page=9>; rel="last"'),)
LAST = (("Link", f'<https://{HOST}/x?page=1>; rel="prev", <https://{HOST}/x?page=1>; rel="first"'),)
REVIEW = {"type": "pull_request", "ruleset_source": "MARK-source", "ruleset_id": 7, "parameters": {
    "required_approving_review_count": 1, "dismiss_stale_reviews_on_push": True, "allowed_merge_methods": ["squash"]}}
CHECKS = {"type": "required_status_checks", "ruleset_id": 8, "parameters": {
    "required_status_checks": [{"context": "MARK-check", "integration_id": 3}], "strict_required_status_checks_policy": True}}
PATTERN = {"type": "branch_name_pattern", "parameters": {"name": "MARK-name", "operator": "starts_with", "pattern": "MARK-pattern"}}
FORCE, DELETION = {"type": "non_fast_forward"}, {"type": "deletion"}
ALL_FOUR = [REVIEW, CHECKS, FORCE, DELETION]
OLD = {"url": "https://evil.invalid/", "enforce_admins": {"enabled": True}, "restrictions": {"users": [{"login": "MARK-user"}]},
       "required_status_checks": {"strict": True, "contexts": ["MARK-a", "MARK-b"], "checks": [{"context": "MARK-a"}, {"context": "MARK-b"}]},
       "required_pull_request_reviews": {"required_approving_review_count": 2, "require_code_owner_reviews": True},
       "allow_force_pushes": {"enabled": False}, "allow_deletions": {"enabled": True}}


def refused(status: int, words: str, headers: tuple[tuple[str, str], ...] = ()) -> bytes:
    """A refusal as GitHub words one."""
    body = {"message": words, "documentation_url": "https://docs.github.com/rest", "status": str(status)}
    return reply(status, json.dumps(body).encode(), JSON_TYPE + headers)


# Recorded. The first came for a branch a ruleset does protect, read with the right to read Administration; the second for a
# public repository, read without it.
RECORDED = ROOT / "tests" / "fixtures" / "github-org"
BARE = reply(404, (RECORDED / "branch-not-protected.json").read_bytes())
NOT_FOUND = reply(404, (RECORDED / "protection-not-found.json").read_bytes())
NO_RIGHT = refused(403, "Resource not accessible by personal access token")


def repo(number: int, **change: object) -> dict[str, object]:
    """One repository as GitHub lists it, cut to what a test needs: a key to clone it and its description among them."""
    return {"id": number, "name": f"repo-{number}", "full_name": f"{LOGIN}/repo-{number}", "owner": {"login": LOGIN, "id": 1}, "private": True,
            "archived": False, "default_branch": "main", "description": "MARK-description", "temp_clone_token": "MARK-clone-token",
            "url": "https://evil.invalid/repo"} | change


def ruled(number: int, branch: str = "main") -> str:
    return f"/repos/{SUBJECT}/repo-{number}/rules/branches/{branch}?per_page=100"


def old(number: int, branch: str = "main") -> str:
    return f"/repos/{SUBJECT}/repo-{number}/branches/{branch}/protection"


def github(*pages: object, of: object = None, by: dict[str, object] | None = None):
    """An answer that holds the organization, the list's pages, and by its path what each repository answers: where `by` names
    none, no rule and GitHub's word that the branch is not protected. Bytes go out as they are, anything else as a 200 of
    JSON. Every page but the last says a next one stands."""
    held = {ORG: {"login": LOGIN, "public_repos": 0} if of is None else of}
    for n, page in enumerate(pages, 1):
        held[LIST + str(n)] = page if isinstance(page, bytes) else reply(200, json.dumps(page).encode(), JSON_TYPE + (NEXT if n < len(pages) else LAST))
    held |= by or {}

    def answer(message, raw):
        path = asked(raw)
        body = held.get(path, BARE if path.endswith("/protection") else [])
        return body if isinstance(body, bytes) else reply(200, json.dumps(body).encode())

    return answer


@pytest.fixture
def tool(monkeypatch):
    """github_repos.py, fresh for each test, with the github_org.py beside it, as the image's folder holds them. Each is loaded
    from its own file, so the folder never goes on the import path. No __pycache__ lands in the build folder."""
    monkeypatch.setattr(sys, "dont_write_bytecode", True)
    loaded = {}
    for name in ("github_org", "github_repos"):
        spec = importlib.util.spec_from_file_location(name, FOLDER / f"{name}.py")
        assert spec is not None and spec.loader is not None
        loaded[name] = importlib.util.module_from_spec(spec)
        if name == "github_org":  # what github_repos.py imports by its name
            monkeypatch.setitem(sys.modules, name, loaded[name])
        spec.loader.exec_module(loaded[name])
    mod = loaded["github_repos"]
    assert mod.org is loaded["github_org"]
    monkeypatch.delitem(sys.modules, "github_org")
    assert not (FOLDER / "__pycache__").exists()
    return mod


@pytest.fixture
def serve(tool, authority, capsysbinary, monkeypatch):  # noqa: F811
    """A run against a stand-in that answers with `answer`: its code, the line it printed or None, its error, and the paths
    asked for in their order."""
    from tlsstandin import TLSStandIn

    def served(answer, args=argv, stdin=None):
        monkeypatch.setattr(tool.org, "BUNDLE", str(authority.bundle))
        context, _ = authority.leaf(HOST)
        key = canary_key()
        s = TLSStandIn(context, answer)
        try:
            code, out, err = run(tool, capsysbinary, monkeypatch, args(s.port), frame(key) if stdin is None else stdin)
        finally:
            s.close()
        # Named fields alone: no clone token, description, check's name, user or pattern of any reply.
        assert not leaked(out + err, key) and b"MARK" not in out + err
        for raw in s.requests:
            assert raw.startswith(b"GET /") and b"\r\nAuthorization: Bearer " + key + b"\r\n" in raw
        return code, json.loads(out) if out else None, err.decode().strip(), [asked(raw) for raw in s.requests]

    return served


def one(line: dict) -> dict:
    """What the line says of its only repository, past the four keys every one has."""
    (shown,) = line["repositories"]
    assert list(shown)[:4] == ["id", "name", "private", "archived"]
    return {k: v for k, v in shown.items() if k not in ("id", "name", "private", "archived")}


def test_the_line_says_every_repository_the_rules_in_force_and_the_older_protection(serve, tool):
    answer = github([repo(1), repo(2, private=False)], [repo(3), repo(4, archived=True)],
                    of={"login": LOGIN, "public_repos": 1, "total_private_repos": 3, "billing_email": "MARK"},
                    by={ruled(1): ALL_FOUR, ruled(3): [DELETION, PATTERN], old(3): OLD})
    code, line, err, paths = serve(answer)
    assert (code, err) == (0, "")
    # The next page is the one this program counts to: the Link header's own address, another host's here, is never used.
    # Repository 1 holds all four rules, so its older protection is not asked for; an archived one is asked nothing.
    assert paths == [ORG, LIST + "1", LIST + "2", ruled(1), ruled(2), old(2), ruled(3), old(3), LIST + "1", LIST + "2"]
    assert json.dumps(line) == json.dumps({
        "knight-github-repos": 1, "host": HOST, "login": LOGIN, "counted": {"public_repos": 1, "total_private_repos": 3},
        "requests": 10, "most_requests": 500, "repositories": [
            {"id": 1, "name": "repo-1", "private": True, "archived": False, "read": "rules", "rules": [
                {"type": "pull_request", "count": 1}, {"type": "required_status_checks", "count": 1}, {"type": "non_fast_forward"},
                {"type": "deletion"}]},
            {"id": 2, "name": "repo-2", "private": False, "archived": False, "read": "rules", "rules": [], "older": "not_protected"},
            {"id": 3, "name": "repo-3", "private": True, "archived": False, "read": "rules",
             "rules": [{"type": "deletion"}, {"type": "branch_name_pattern"}], "older": "protected",
             "protection": {"approvals": 2, "checks": 2, "enforce_admins": True, "allow_force_pushes": False, "allow_deletions": True}},
            {"id": 4, "name": "repo-4", "private": True, "archived": True, "read": "archived"}]})
    assert tool.MAX_REQUESTS == 500


# Only GitHub's own words say that a branch has no older protection. Every other 404 is one the token may not
# see as well, and a token without the right to read Administration costs the call nothing.
@pytest.mark.parametrize("answered,word", [
    (BARE, "not_protected"), (NOT_FOUND, "not_found"), (refused(404, "Branch not found"), "not_found"),
    (refused(404, "branch not protected"), "not_found"), (refused(404, "Branch not protected."), "not_found"),
    (reply(404, b"Branch not protected", (("Content-Type", "text/html"),)), "not_found"),
    (reply(404, b'{"message": "Branch not protected"}', (("Content-Type", "text/html"),)), "not_found"),
    (reply(404, b'{"message": "Not Found", "message": "Branch not protected"}'), "not_found"),
    (reply(404, b'["Branch not protected"]'), "not_found"), (reply(404, b""), "not_found"),
    (refused(403, "Branch not protected"), "forbidden"), (NO_RIGHT, "no_right"),
    (refused(403, "Resource not accessible by integration"), "no_right"),
    (refused(403, "Upgrade to GitHub Pro or make this repository public to enable this feature."), "forbidden"),
    (refused(451, "Repository access blocked"), "forbidden"),
])
def test_only_githubs_own_words_say_a_branch_is_not_protected(serve, answered, word):
    code, line, err, paths = serve(github([repo(1)], by={old(1): answered}))
    assert (code, err, paths[3]) == (0, "", old(1))
    assert one(line) == {"read": "rules", "rules": [], "older": word}


# GitHub gives that word for a branch a ruleset protects too, so the line keeps the rules beside it, and
# where the rules were not read whole there is no empty list for a judge to take for none.
@pytest.mark.parametrize("answered,says", [
    ([DELETION], {"read": "rules", "rules": [{"type": "deletion"}], "older": "not_protected"}),
    ([PATTERN], {"read": "rules", "rules": [{"type": "branch_name_pattern"}], "older": "not_protected"}),
    (NOT_FOUND, {"read": "not_found", "older": "not_protected"}),
    (reply(200, b"[]", JSON_TYPE + NEXT), {"read": "too_many_rules", "older": "not_protected"}),
])
def test_githubs_word_for_no_older_protection_stands_beside_the_rules_and_never_in_their_place(serve, answered, says):
    code, line, _, _ = serve(github([repo(1)], by={ruled(1): answered, old(1): BARE}))
    assert code == 0 and one(line) == says


def test_the_two_recorded_replies_differ_by_their_message_alone_and_name_no_repository():
    first, second = (json.loads((RECORDED / name).read_bytes()) for name in ("branch-not-protected.json", "protection-not-found.json"))
    assert (first.pop("message"), second.pop("message")) == ("Branch not protected", "Not Found")
    assert first == second == {"documentation_url": "https://docs.github.com/rest/branches/branch-protection#get-branch-protection", "status": "404"}


@pytest.mark.parametrize("held,shown", [
    ({}, {}), ({"required_status_checks": None, "allow_deletions": {}}, {}),
    ({"required_status_checks": {"contexts": ["MARK"]}, "required_pull_request_reviews": {}}, {"checks": 1}),
    ({"required_status_checks": {"contexts": ["MARK"], "checks": []}}, {"checks": 0}),
    ({"required_pull_request_reviews": {"required_approving_review_count": 0}, "allow_force_pushes": {"enabled": True}},
     {"approvals": 0, "allow_force_pushes": True}),
    ({"enforce_admins": {"url": "MARK", "enabled": False}, "allow_deletions": {"enabled": False}}, {"enforce_admins": False, "allow_deletions": False}),
])
def test_of_the_older_protection_only_what_github_sent_is_printed(serve, held, shown):
    code, line, _, _ = serve(github([repo(1)], by={old(1): held}))
    assert code == 0 and one(line) == {"read": "rules", "rules": [], "older": "protected", "protection": shown}


@pytest.mark.parametrize("bad", [
    [], {"required_status_checks": []}, {"required_status_checks": {"checks": "MARK"}}, {"required_pull_request_reviews": True},
    {"required_pull_request_reviews": {"required_approving_review_count": True}}, {"allow_force_pushes": False},
    {"allow_force_pushes": {"enabled": "false"}}, {"allow_deletions": {"enabled": 0}},
    {"enforce_admins": True}, {"enforce_admins": {"enabled": 1}},
])
def test_an_older_protection_out_of_form_ends_bad_reply(serve, bad):
    assert serve(github([repo(1)], by={old(1): bad}))[:3] == (1, None, "bad_reply")


# The older protection is left unasked only where the rules alone hold all four, each of the two counted ones for 1 or more.
@pytest.mark.parametrize("held", [
    [CHECKS, FORCE, DELETION], [REVIEW, FORCE, DELETION], [REVIEW, CHECKS, DELETION], [REVIEW, CHECKS, FORCE],
    [REVIEW | {"parameters": {"required_approving_review_count": 0}}, CHECKS, FORCE, DELETION],
    [{"type": "pull_request"}, CHECKS, FORCE, DELETION],
    [REVIEW, CHECKS | {"parameters": {"required_status_checks": []}}, FORCE, DELETION],
])
def test_the_older_protection_is_asked_for_where_one_of_the_four_rules_is_missing(serve, held):
    code, line, _, paths = serve(github([repo(1)], by={ruled(1): held}))
    assert code == 0 and paths[2:4] == [ruled(1), old(1)] and one(line)["older"] == "not_protected"
    assert [r["type"] for r in one(line)["rules"]] == [r["type"] for r in held]


# One repository whose rules were not read says so and stops nothing: it is never printed with an empty list of rules.
@pytest.mark.parametrize("answered,word", [
    (refused(403, "Upgrade to GitHub Pro or make this repository public to enable this feature.", (("X-RateLimit-Remaining", "4000"),)), "forbidden"),
    (refused(451, "blocked"), "forbidden"), (refused(404, "Not Found"), "not_found"),
    (reply(200, json.dumps([DELETION]).encode(), JSON_TYPE + NEXT), "too_many_rules"),
])
def test_a_repository_whose_rules_were_not_read_whole_carries_its_word_and_no_rules(serve, answered, word):
    code, line, err, paths = serve(github([repo(1), repo(2)], by={ruled(1): answered, ruled(2): ALL_FOUR}))
    assert (code, err, paths[2:5]) == (0, "", [ruled(1), old(1), ruled(2)])
    assert line["repositories"][0] == {"id": 1, "name": "repo-1", "private": True, "archived": False, "read": word, "older": "not_protected"}
    assert line["repositories"][1]["read"] == "rules"


# A rate limit is no word on one repository: every answer after it would say nothing, so the call fails wherever it is met.
@pytest.mark.parametrize("limited", [
    reply(429, b"{}"), refused(403, "Forbidden", (("X-RateLimit-Remaining", "0"),)), refused(403, "Forbidden", (("Retry-After", "60"),)),
    refused(403, "You have exceeded a secondary Rate Limit."),
])
@pytest.mark.parametrize("path,requests", [(ORG, 1), (LIST + "1", 2), (ruled(1), 3), (old(1), 4)])
def test_a_rate_limit_ends_the_call_wherever_it_is_met(serve, limited, path, requests):
    code, line, err, paths = serve(github([repo(1), repo(2)], by={path: limited}))
    assert (code, line, err, len(paths), paths[-1]) == (1, None, "rate_limited", requests, path)


@pytest.mark.parametrize("status,word", [(301, "redirect"), (401, "unauthorized"), (408, "other_status"), (500, "other_status"),
                                         (502, "other_status"), (204, "other_status")])
@pytest.mark.parametrize("path", [ruled(1), old(1)])
def test_a_status_that_says_nothing_of_the_repository_ends_the_call(serve, path, status, word):
    code, line, err, _ = serve(github([repo(1), repo(2)], by={path: reply(status, b"" if status == 204 else b"{}")}))
    assert (code, line, err) == (1, None, word)


# The list is read whole or the call fails, and no repository is asked about before it was.
@pytest.mark.parametrize("second,word", [
    (refused(403, "Forbidden"), "forbidden"), (refused(404, "Not Found"), "not_found"), (reply(500, b"{}"), "other_status"),
    (reply(301, b"{}"), "redirect"), (reply(200, b"{}"), "bad_reply"), (reply(200, b'[{"id": 9}'), "bad_reply"),
    (reply(200, b"[]", (("Content-Type", "text/html"),)), "bad_reply"), (reply(200, b"[1]"), "bad_reply"),
    (reply(200, json.dumps([repo(n) for n in range(2, 53)]).encode()), "bad_reply"),
    (reply(200, json.dumps([repo(1)]).encode()), "list_moved"), (reply(200, json.dumps([repo(9, name="Repo-1")]).encode()), "list_moved"),
])
def test_a_list_that_is_not_read_whole_ends_the_call_before_any_repository_is_asked(serve, second, word):
    code, line, err, paths = serve(github([repo(1)], second))
    assert (code, line, err, paths) == (1, None, word, [ORG, LIST + "1", LIST + "2"])


# A repository deleted between two pages pushes another one off unseen, so the list must read the same at the end.
@pytest.mark.parametrize("after", [[repo(1)], [repo(1), repo(2), repo(3)], [repo(1), repo(3)], [repo(1), repo(2, name="other")],
                                   [repo(1), repo(2, archived=True)], [repo(1), repo(2, default_branch="next")]])
def test_a_list_that_reads_otherwise_at_the_end_ends_list_moved(serve, after):
    first, then, lists = github([repo(1), repo(2)]), github(after), []

    def answer(message, raw):
        if asked(raw) == LIST + "1":
            lists.append(raw)
        return (then if len(lists) > 1 else first)(message, raw)

    code, line, err, _ = serve(answer)
    assert (code, line, err, len(lists)) == (1, None, "list_moved", 2)


# The second reading has as many requests kept for it as the first took, so it ends at the first page the first did not have.
# Failed before: it asked for that page too, past the top number where the repositories had taken the rest.
@pytest.mark.parametrize("most,between", [(500, [ruled(1), old(1)]), (3, [])])
def test_the_second_reading_of_the_list_never_asks_for_a_page_the_first_did_not_have(serve, tool, monkeypatch, most, between):
    monkeypatch.setattr(tool, "MAX_REQUESTS", most)
    first, then, lists = github([repo(1)]), github([repo(1)], [repo(2)]), []

    def answer(message, raw):
        if asked(raw) == LIST + "1":
            lists.append(raw)
        return (then if len(lists) > 1 else first)(message, raw)

    assert serve(answer) == (1, None, "list_moved", [ORG, LIST + "1", *between, LIST + "1"])


def test_a_full_page_that_names_no_next_one_is_asked_past(serve):
    full = reply(200, json.dumps([repo(n, archived=True) for n in range(1, 51)]).encode())
    code, line, _, paths = serve(github(full, [repo(51, archived=True)]))
    assert code == 0 and paths[1:] == [LIST + "1", LIST + "2"] * 2 and len(line["repositories"]) == 51


def test_a_list_past_the_most_pages_ends_list_too_long(serve, tool, monkeypatch):
    monkeypatch.setattr(tool, "MAX_PAGES", 2)
    assert serve(github([repo(1)], [repo(2)], [repo(3)])) == (1, None, "list_too_long", [ORG, LIST + "1", LIST + "2"])


# All three questions and both readings of the list count towards the top number. A list of one page leaves it three less.
@pytest.mark.parametrize("most,said", [
    (3, [("past_the_most", None), ("past_the_most", None)]), (4, [("rules", "past_the_most"), ("past_the_most", None)]),
    (5, [("rules", "not_protected"), ("past_the_most", None)]), (6, [("rules", "not_protected"), ("rules", "past_the_most")]),
    (7, [("rules", "not_protected"), ("rules", "not_protected")]),
])
def test_past_the_top_number_of_requests_each_repository_says_what_was_not_asked(serve, tool, monkeypatch, most, said):
    monkeypatch.setattr(tool, "MAX_REQUESTS", most)
    code, line, err, paths = serve(github([repo(1), repo(2)]))
    assert (code, err, len(paths), paths[-1]) == (0, "", most, LIST + "1")
    assert [(r["read"], r.get("older")) for r in line["repositories"]] == said
    assert all(("rules" in r) == (r["read"] == "rules") for r in line["repositories"])
    assert (line["requests"], line["most_requests"]) == (most, most)


# A default branch stands in the path percent-encoded whole. One git itself would refuse, or none, is asked about nowhere
# and filled in with no guess.
@pytest.mark.parametrize("branch,path", [("main", "main"), ("release/2.0", "release%2F2.0"), ("a?b=c", None), ("a#b&c%2e", "a%23b%26c%252e"),
                                         ("gr\u00fcn", "gr%C3%BCn"), ("..", None), ("a/../b", None), ("a/.b", None), (".a", None), ("/a", None),
                                         ("a/", None), ("a//b", None), ("a b", None), ("a\r\nX: y", None), ("a\\b", None), ("a.lock", None),
                                         ("a@{1}", None), ("", None), ("a" * 256, None), ("\ud800", None), (None, None), (7, None), (["main"], None)])
def test_a_default_branch_goes_into_the_path_encoded_or_not_at_all(serve, branch, path):
    code, line, err, paths = serve(github([repo(1, default_branch=branch)]))
    assert (code, err) == (0, "")
    assert paths[2:-1] == ([] if path is None else [ruled(1, path), old(1, path)])
    assert one(line)["read"] == ("no_branch" if path is None else "rules") and (path is None or unquote(path) == branch)


@pytest.mark.parametrize("change", [
    {"id": None}, {"id": "1"}, {"id": True}, {"id": -1}, {"id": 1.0}, {"id": 2 ** 53}, {"name": None}, {"name": ""}, {"name": "."}, {"name": ".."},
    {"name": "a/b"}, {"name": "a?b"}, {"name": "a%2fb"}, {"name": "a\r\nX: y"}, {"name": "a" * 101}, {"name": "gr\u00fcn"}, {"private": None},
    {"private": 1}, {"archived": None}, {"archived": "no"}, {"owner": LOGIN}, {"security_and_analysis": []},
    {"security_and_analysis": {"secret_scanning": "enabled"}}, {"security_and_analysis": {"secret_scanning": {"status": "MARK"}}},
])
def test_a_repository_out_of_form_ends_bad_reply_and_is_asked_about_nowhere(serve, change):
    assert serve(github([repo(1, **change), repo(2)])) == (1, None, "bad_reply", [ORG, LIST + "1"])


@pytest.mark.parametrize("owner", [{"login": "other-org"}, {"login": "Acme-La\u1d47"}, {"login": None}, {}, None])
def test_a_repository_another_account_owns_ends_the_call(serve, owner):
    assert serve(github([repo(1, owner=owner)])) == (1, None, "not_the_subject", [ORG, LIST + "1"])


@pytest.mark.parametrize("analysis,shown", [
    (None, {}), ({}, {}), ({"secret_scanning": {"status": "enabled"}, "advanced_security": {"status": "MARK"}}, {"secret_scanning": "enabled"}),
    ({"secret_scanning_push_protection": {"status": "disabled"}, "secret_scanning": {"status": "disabled"}},
     {"secret_scanning": "disabled", "secret_scanning_push_protection": "disabled"}),
])
def test_the_two_secret_scanning_words_are_printed_only_where_github_sent_them(serve, analysis, shown):
    code, line, _, _ = serve(github([repo(1, archived=True, security_and_analysis=analysis)]))
    assert code == 0 and json.dumps(one(line)) == json.dumps(shown | {"read": "archived"})


@pytest.mark.parametrize("bad", [
    {}, {"type": None}, {"type": "Deletion"}, {"type": "a b"}, {"type": "a" * 65}, {"type": "pull_request", "parameters": []},
    {"type": "pull_request", "parameters": {"required_approving_review_count": True}},
    {"type": "pull_request", "parameters": {"required_approving_review_count": "1"}},
    {"type": "required_status_checks", "parameters": {"required_status_checks": "MARK"}},
])
def test_a_rule_out_of_form_ends_bad_reply(serve, bad):
    assert serve(github([repo(1)], by={ruled(1): [DELETION, bad]}))[:3] == (1, None, "bad_reply")


@pytest.mark.parametrize("of,counts", [({"login": LOGIN}, {}), ({"login": LOGIN, "public_repos": 2, "total_private_repos": None}, {"public_repos": 2}),
                                       ({"login": LOGIN, "public_repos": "2"}, None), ({"login": LOGIN, "public_repos": -1}, None)])
def test_githubs_own_counts_are_printed_only_where_it_sent_them(serve, of, counts):
    code, line, err, _ = serve(github([], of=of))
    assert (code, err) == ((0, "") if counts is not None else (1, "bad_reply"))
    assert line is None if counts is None else line["counted"] == counts


def test_an_empty_list_stands_beside_githubs_own_count(serve):
    # The list alone would read as a clean account; the count beside it is what shows that something is missing.
    code, line, _, _ = serve(github([], of={"login": LOGIN, "public_repos": 0, "total_private_repos": 4}))
    assert (code, line["repositories"], line["counted"]) == (0, [], {"public_repos": 0, "total_private_repos": 4})


def test_a_reply_that_names_another_organization_ends_the_call_after_one_request(serve):
    assert serve(github([repo(1)], of={"login": "other-org"})) == (1, None, "not_the_subject", [ORG])


def test_the_requests_share_one_deadline(serve, tool, monkeypatch):
    monkeypatch.setattr(tool, "DEADLINE_SECONDS", 1.5)
    quick = github([repo(1), repo(2)])

    def slow(message, raw):
        time.sleep(0.6)
        return quick(message, raw)

    code, line, err, paths = serve(slow)
    assert (code, line, err) == (1, None, "timeout") and 2 <= len(paths) <= 3


def test_every_request_starts_the_scopes_gap_after_the_one_before(serve, tool, monkeypatch):
    # The organization, the list twice and each repository's two questions, by the settings program's own pace.
    # Failed before: no flag named a rate, and each request went as soon as the last one was answered.
    clock = Clock(tool.org, monkeypatch)
    code, line, err, paths = serve(github([repo(1), repo(2)]), args=lambda port: argv(port, rate="4"))
    assert (code, err, len(paths), line["requests"]) == (0, "", 7, 7)
    assert clock.sleeps == [0.25] * 6 and clock.starts == [100.0 + 0.25 * n for n in range(7)]


def test_a_sleep_that_ran_long_brings_no_request_nearer_the_one_before(serve, tool, monkeypatch):
    # The machine wakes the client 0.9 of the gap late once, for the second
    # request. Failed before: the next gap ran from the moment planned and not from the one that came, so the third request
    # started a tenth of the gap behind the second.
    clock = Clock(tool.org, monkeypatch, late=(0.225,))
    code, _, err, paths = serve(github([repo(1), repo(2)]), args=lambda port: argv(port, rate="4"))
    assert (code, err, len(paths)) == (0, "", 7)
    gaps = [later - sooner for sooner, later in zip(clock.starts, clock.starts[1:], strict=False)]
    assert len(gaps) == 6 and min(gaps) >= 0.25 - 1e-9, gaps


def test_the_most_requests_of_a_call_fit_its_deadline_at_the_lowest_rate(tool):
    # A scope may set 1 a second. The last of 500 requests then starts 499 seconds after the first, inside the 600.
    pace = tool.org.Pace("1")
    assert (tool.MAX_REQUESTS - 1) * pace.gap < tool.DEADLINE_SECONDS - 2 * tool.org.SOCKET_SECONDS


def test_the_token_and_each_request_and_reply_are_zero_in_time(serve, tool, monkeypatch):
    made: list[bytearray] = []
    keys: list[bytearray] = []
    real_frame, real_request, real_reply = tool.org.read_frame, tool.org.request, tool.org.Reply

    def request(path, port, key):
        # Every buffer of the requests before this one is zero, so the call holds one reply at a time.
        assert not any(any(buffer) for buffer in made)
        made.append(real_request(path, port, key))
        return made[-1]

    class Kept(real_reply):
        def __init__(self) -> None:
            super().__init__()
            made.append(self.buffer)

    monkeypatch.setattr(tool.org, "read_frame", lambda stream: (keys.append(real_frame(stream)), keys[-1])[1])
    monkeypatch.setattr(tool.org, "request", request)
    monkeypatch.setattr(tool.org, "Reply", Kept)
    seen: list[bool] = []
    real_dumps = tool.json.dumps
    monkeypatch.setattr(tool, "json", types.SimpleNamespace(loads=json.loads, dumps=lambda line: (seen.append(any(keys[0])), real_dumps(line))[1]))
    code, line, err, paths = serve(github([repo(1), repo(2)]))
    # The organization, the list twice, and two questions for each repository: a request and a reply apiece.
    assert (code, err, len(paths), len(made), line["requests"]) == (0, "", 7, 14, 7)
    assert seen == [False] and not any(any(buffer) for buffer in made)


def test_a_failed_call_zeroes_the_token_too(serve, tool, monkeypatch):
    keys: list[bytearray] = []
    real = tool.org.read_frame
    monkeypatch.setattr(tool.org, "read_frame", lambda stream: (keys.append(real(stream)), keys[-1])[1])
    assert serve(github(reply(500, b"{}")))[2] == "other_status"
    assert len(keys) == 1 and not any(keys[0])


def test_every_byte_of_the_line_is_written_however_few_one_write_takes(serve, monkeypatch):
    for most, code, err in ((7, 0, ""), (0, 1, "fault")):
        trickle = Trickle(most)
        monkeypatch.setattr(sys, "stdout", types.SimpleNamespace(buffer=trickle))
        assert serve(github([repo(1)]))[:3] == (code, None, err)
        assert most == 0 or (trickle.got.endswith(b"]}\n") and json.loads(trickle.got)["requests"] == 5)


def test_the_arguments_and_the_frame_are_step_ones_own(serve):
    for args in (lambda port: argv(port, organization="acme/../other"), lambda port: [*argv(port), "--host", "evil.invalid"],
                 lambda port: argv(port, rate=None), lambda port: argv(port, rate="0")):
        assert serve(github([]), args=args) == (1, None, "bad_argument", [])
    assert serve(github([]), stdin=b"\x00\x00") == (1, None, "bad_frame", [])


def test_every_word_the_program_prints_or_ends_with_is_closed(tool):
    tree = ast.parse(SCRIPT.read_text(encoding="utf-8"))
    stops = {n.args[0].value for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "Stop"
             and isinstance(n.args[0], ast.Constant)}
    assert stops and stops <= set(tool.WORDS) and set(tool.org.WORDS) < set(tool.WORDS)
    assert set(tool.UNREAD.values()) < set(tool.READ) and set(tool.UNREAD.values()) < set(tool.OLDER)
