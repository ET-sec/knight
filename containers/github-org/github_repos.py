#!/usr/local/bin/python
"""github-org's second program: what protects the default branch of each repository of one GitHub organization (step
two of the cloud lane). github_org.py reads the organization itself, and this
program sends and reads by that file's code, on the same arguments, the same one frame and the same one host.

It changes nothing and sends GETs alone, each path built here from --organization and from what the one before it said:

    GET /orgs/<organization>
    GET /orgs/<organization>/repos?type=all&sort=created&direction=asc&per_page=50&page=<n>
    GET /repos/<organization>/<name>/rules/branches/<default branch>?per_page=100
    GET /repos/<organization>/<name>/branches/<default branch>/protection

The third holds the rules of GitHub's rulesets that are in force and no more. The fourth holds the older branch protection.
It needs the token's right to read Administration, and the call goes on without it. It is sent only where the rules alone
do not hold all that FULL names. An archived repository, which takes no commit, is asked neither. The list is read once
more at the end.

The rules this program holds, beside github_org.py's own:
- No address GitHub sends is followed. A Link header is read for whether a next page stands, and nothing else of it.
- A repository's name and its default branch come from GitHub's list. The name has GitHub's own form and is no `.` or `..`;
  the branch is percent-encoded whole, and one git itself would refuse is never put in a path (no_branch). Each repository
  of the list names the subject as its owner.
- One call sends at most MAX_REQUESTS requests, the list's pages counted, and holds them all to one deadline. They start at
  least 1 / --rate seconds apart, by github_org.Pace; at the lowest rate, 1 a second, MAX_REQUESTS still fit the deadline
  where GitHub answers each within the second.
- The list is read whole and twice, or the call fails: any page that is no whole 200, a repository that stands twice, more
  than MAX_PAGES pages, or a second reading that differs, since a repository deleted between two pages pushes another one
  off unseen. The second never asks for a page the first did not have, so it stays inside MAX_REQUESTS.
  A rate limit fails the call too, wherever it is met, since every answer after it would say nothing.
- One repository that could not be read does not fail the call. Each one of the list is printed with a word of READ for its
  rules, and a word of OLDER where the older protection was not left unasked, so none is left out as if it had been fine.
- `not_protected` is a 404 with the words UNPROTECTED and no other. Any other 404 is `not_found`: GitHub answers 404 for
  what a token may not see too (its page on troubleshooting its representational state transfer (REST) API). It speaks of
  the older protection alone: GitHub says it of a branch a ruleset protects too, and may say it where an older rule
  covers the branch by a pattern. So beside `rules`, read and empty, it says that no ruleset holds the branch, and no
  older rule by its own name, and no more.
- It prints one line of JSON, and of each reply only the fields named here. Never a reply whole: a repository's holds a
  temp_clone_token, a key to clone it. The buffer of each reply is zeroed as soon as it was read; the
  copy the JSON reader took of it is not, and may stay in this process's memory until it ends.
"""

from __future__ import annotations

import json
import re
import sys
import time
from typing import Any
from urllib.parse import quote

import github_org as org

DEADLINE_SECONDS = 600  # every request of the call together; the profile gives the container more
MAX_REQUESTS = 500
MAX_PAGES = 100
PER_PAGE = 50  # a repository is some six kilobytes of JSON, so a page stays well inside github_org.MAX_BODY
RULES_PER_PAGE = 100  # GitHub's most
MAX_LINE = 4 * 1024 * 1024
NAME = re.compile(r"[A-Za-z0-9._-]{1,100}")
RULE = re.compile(r"[a-z_]{1,64}")
# What git refuses in a branch's name (git check-ref-format), so none of it is ever put in a path.
NO_BRANCH = re.compile(r"[\x00-\x20\x7f~^:?*\[\\]|\.\.|@\{|//|^/|/$|(?:^|/)\.|\.$|\.lock(?:/|$)")
MAX_BRANCH = 255
NEXT = re.compile(rb""";[ \t]*rel="?next"?[ \t]*(?:[;,]|$)""", re.IGNORECASE)
RATE = re.compile(rb"rate limit", re.IGNORECASE)
# How one repository's rules were read, and how its older branch protection was, each printed beside it.
READ = ("rules", "archived", "forbidden", "not_found", "no_branch", "too_many_rules", "past_the_most")
OLDER = ("protected", "not_protected", "no_right", "forbidden", "not_found", "past_the_most")
UNREAD = {403: "forbidden", 451: "forbidden", 404: "not_found"}
# Read from GitHub on 2026-12-25 (tests/fixtures/github-org); its pages do not name these words.
UNPROTECTED = "Branch not protected"
# GitHub's words for a token without the right a request needs ("Troubleshooting the REST API").
NO_RIGHT = ("Resource not accessible by personal access token", "Resource not accessible by integration")
# The rules that together leave nothing to ask of the older protection, each with whether its count must be 1 or more.
FULL = {"pull_request": True, "required_status_checks": True, "non_fast_forward": False, "deletion": False}
# The one parameter each of two rules is counted by.
COUNTED = {"pull_request": "required_approving_review_count", "required_status_checks": "required_status_checks"}
SCANNING = ("secret_scanning", "secret_scanning_push_protection")  # GitHub sends both to an administrator alone
REPOSITORIES = ("public_repos", "total_private_repos")
# The words this program ends with, each on standard error alone.
WORDS = (*org.WORDS, "rate_limited", "list_moved", "list_too_long")

Row = dict[str, Any]


def body_of(reply: org.Reply) -> bytes:
    with memoryview(reply.buffer) as view:
        return b"".join(view[start:end] for start, end in reply.body)


def rate_limited(reply: org.Reply) -> bool:
    """Whether GitHub refused for its rate limit: a 429, or a 403 that says so by its headers or in its words."""
    if reply.status == 429:
        return True
    if reply.status != 403:
        return False
    left = [bytes(reply.buffer[start:end]) for start, end in reply.values(b"x-ratelimit-remaining")]
    return b"0" in left or bool(reply.values(b"retry-after")) or RATE.search(body_of(reply)) is not None


def said(reply: org.Reply) -> Any:
    """The JSON of a reply, whatever its status, held to github_org.document's rules. Raises Stop("bad_reply")."""
    kinds = [bytes(reply.buffer[start:end]) for start, end in reply.values(b"content-type")]
    if len(kinds) != 1 or org.JSON_TYPE.fullmatch(kinds[0]) is None:
        raise org.Stop("bad_reply")
    try:
        return json.loads(body_of(reply).decode("utf-8"), object_pairs_hook=org._once, parse_constant=org._no_constant)
    except (ValueError, RecursionError):
        raise org.Stop("bad_reply") from None


def message(reply: org.Reply) -> str:
    """GitHub's own words in a refusal, "" when it holds none in form."""
    try:
        read = said(reply)
    except org.Stop:
        return ""
    words = read.get("message") if isinstance(read, dict) else None
    return words if isinstance(words, str) else ""


def rows(reply: org.Reply, most: int) -> list[Row]:
    """The one JSON list of a 200 reply, at most `most` objects. Raises Stop: the word of any other status, else
    bad_reply."""
    word = org.word_for(reply.status or 0)
    if word is not None:
        raise org.Stop(word)
    read = said(reply)
    if not isinstance(read, list) or len(read) > most or not all(isinstance(row, dict) for row in read):
        raise org.Stop("bad_reply")
    return read


def more(reply: org.Reply) -> bool:
    """Whether the reply's Link header says a next page stands."""
    return any(NEXT.search(bytes(reply.buffer[start:end])) for start, end in reply.values(b"link"))


def whole(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 2 ** 53


def count_of(value: Any) -> int:
    """A number as it is, a list as its length. Raises Stop("bad_reply")."""
    found = len(value) if isinstance(value, list) else value
    if not whole(found):
        raise org.Stop("bad_reply")
    return int(found)


def under(of: Row, *names: str) -> Row:
    """The object at `names`, {} when it or one above it is missing or null. Raises Stop("bad_reply") for another type."""
    for name in names:
        value = of.get(name)
        if value is None:
            return {}
        if not isinstance(value, dict):
            raise org.Stop("bad_reply")
        of = value
    return of


def repository(row: Row, login: str) -> tuple[Row, str | None]:
    """What is printed of one repository of the list, and its default branch as a path holds it, None when none can. Raises
    Stop: bad_reply for a row out of form, not_the_subject for one another account owns."""
    found = {name: row.get(name) for name in ("id", "name", "private", "archived")}
    name, branch = found["name"], row.get("default_branch")
    if not whole(found["id"]) or not isinstance(name, str) or NAME.fullmatch(name) is None or name in (".", ".."):
        raise org.Stop("bad_reply")
    if not isinstance(found["private"], bool) or not isinstance(found["archived"], bool):
        raise org.Stop("bad_reply")
    if under(row, "owner").get("login") != login:
        raise org.Stop("not_the_subject")
    for setting in SCANNING:
        status = under(row, "security_and_analysis", setting).get("status")
        if status not in (None, "enabled", "disabled"):
            raise org.Stop("bad_reply")
        if status is not None:
            found[setting] = status
    if not isinstance(branch, str) or not 1 <= len(branch) <= MAX_BRANCH or NO_BRANCH.search(branch) is not None:
        return found, None
    try:
        return found, quote(branch, safe="")
    except UnicodeEncodeError:  # half of a surrogate pair, which JSON can carry and UTF-8 cannot
        return found, None


def rule(row: Row) -> Row:
    """What is printed of one rule: its type, and as `count` the approvals a pull_request rule asks for or how many checks a
    required_status_checks rule names, where GitHub sent it. Raises Stop("bad_reply")."""
    kind = row.get("type")
    if not isinstance(kind, str) or RULE.fullmatch(kind) is None:
        raise org.Stop("bad_reply")
    count = under(row, "parameters").get(COUNTED[kind]) if kind in COUNTED else None
    return {"type": kind} if count is None else {"type": kind, "count": count_of(count)}


def full(held: list[Row]) -> bool:
    """Whether the rules alone hold all that FULL names, so the older protection could add nothing."""
    return all(any(r["type"] == kind and (r.get("count", 0) >= 1 or not by_count) for r in held) for kind, by_count in FULL.items())


def rules(reply: org.Reply) -> Row:
    """How one repository's rules were read, and the rules. Raises Stop for a status that is neither a whole 200 nor one of
    UNREAD, since that says nothing of this repository alone."""
    if reply.status in UNREAD:
        return {"read": UNREAD[reply.status]}
    held = [rule(row) for row in rows(reply, RULES_PER_PAGE)]
    return {"read": "too_many_rules"} if more(reply) else {"read": "rules", "rules": held}


def older(reply: org.Reply) -> Row:
    """How the older branch protection was read, and what stands in it: the approvals it asks for, how many checks it names,
    whether it holds administrators too, and whether it allows a forced push and a deletion, each only where GitHub sent it.
    Raises Stop as `rules` does."""
    if reply.status == 404 and message(reply) == UNPROTECTED:
        return {"older": "not_protected"}
    if reply.status == 403 and message(reply) in NO_RIGHT:
        return {"older": "no_right"}
    if reply.status in UNREAD:
        return {"older": UNREAD[reply.status]}
    read = org.document(reply)
    checks = under(read, "required_status_checks")
    counts = {"approvals": under(read, "required_pull_request_reviews").get("required_approving_review_count"),
              "checks": checks.get("checks") if checks.get("checks") is not None else checks.get("contexts")}
    held: Row = {name: count_of(value) for name, value in counts.items() if value is not None}
    for name in ("enforce_admins", "allow_force_pushes", "allow_deletions"):
        enabled = under(read, name).get("enabled")
        if enabled is None:
            continue
        if not isinstance(enabled, bool):
            raise org.Stop("bad_reply")
        held[name] = enabled
    return {"older": "protected", "protection": held}


class Asker:
    """The one organization's requests: each sent with the token, counted, and its reply handed to one reader, its buffer zeroed."""

    def __init__(self, a: dict[str, str], key: bytearray) -> None:
        self.a, self.key, self.sent = a, key, 0
        self.deadline = time.monotonic() + DEADLINE_SECONDS
        self.pace = org.Pace(a["rate"])

    def get(self, path: str, read: Any) -> Any:
        """What `read` makes of the reply, the request held to the scope's rate. Raises Stop, rate_limited among them."""
        self.pace.wait()
        asked, reply = org.request(path, self.a["port"], self.key), org.Reply()
        self.sent += 1
        try:
            org.exchange(self.a, asked, reply, self.deadline)
            if rate_limited(reply):
                raise org.Stop("rate_limited")
            return read(reply)
        finally:
            org.zero(asked)
            org.zero(reply.buffer)


def listed(asker: Asker, login: str, pages: int, past: str) -> list[tuple[Row, str | None]]:
    """Every repository of the organization, in the order each was made. Raises Stop for a list that is not read whole, `past`
    where it does not end within `pages` pages."""
    found: list[tuple[Row, str | None]] = []
    seen: set[int | str] = set()
    path = f"/orgs/{asker.a['organization']}/repos?type=all&sort=created&direction=asc&per_page={PER_PAGE}&page="
    for page in range(1, pages + 1):
        held, following = asker.get(path + str(page), lambda reply: (rows(reply, PER_PAGE), more(reply)))
        for row in held:
            shown, branch = repository(row, login)
            if seen & {shown["id"], shown["name"].lower()}:
                raise org.Stop("list_moved")
            seen |= {shown["id"], shown["name"].lower()}
            found.append((shown, branch))
        # A full page that names no next one asks once more: the end is a page with room left, never a missing header alone.
        if not following and len(held) < PER_PAGE:
            return found
    raise org.Stop(past)


def line_of(a: dict[str, str], key: bytearray) -> Row:
    """The object this program prints. Raises Stop."""
    asker = Asker(a, key)
    of = asker.get(f"/orgs/{a['organization']}", org.document)
    login = of.get("login")
    if not isinstance(login, str) or org.ORGANIZATION.fullmatch(login) is None or login.lower() != a["organization"].lower():
        raise org.Stop("not_the_subject")
    counted = {name: count_of(of[name]) for name in REPOSITORIES if of.get(name) is not None}
    found = listed(asker, login, MAX_PAGES, "list_too_long")
    pages = asker.sent - 1
    before = [(shown["id"], shown["name"], shown["archived"], branch) for shown, branch in found]
    most = MAX_REQUESTS - pages  # as many as the list took are kept for reading it again
    for shown, branch in found:
        if shown["archived"]:
            shown["read"] = "archived"
        elif branch is None:
            shown["read"] = "no_branch"
        elif asker.sent >= most:
            shown["read"] = "past_the_most"
        else:
            path = f"/repos/{a['organization']}/{shown['name']}"
            shown.update(asker.get(f"{path}/rules/branches/{branch}?per_page={RULES_PER_PAGE}", rules))
            if not full(shown.get("rules", [])):
                shown.update(asker.get(f"{path}/branches/{branch}/protection", older) if asker.sent < most
                             else {"older": "past_the_most"})
    again = listed(asker, login, pages, "list_moved")
    if [(shown["id"], shown["name"], shown["archived"], branch) for shown, branch in again] != before:
        raise org.Stop("list_moved")
    return {"knight-github-repos": 1, "host": org.HOST, "login": login, "counted": counted, "requests": asker.sent,
            "most_requests": MAX_REQUESTS, "repositories": [shown for shown, _ in found]}


def main(argv: list[str]) -> int:
    key = bytearray()
    try:
        a = org.arguments(argv)
        key = org.read_frame(sys.stdin.buffer.raw)
        try:
            line = line_of(a, key)
        finally:
            org.zero(key)
        left = json.dumps(line).encode("ascii") + b"\n"
        if len(left) > MAX_LINE:
            raise org.Stop("reply_too_large")
        # Every byte is written, however few one write takes; a write that takes none ends the run fault.
        out = sys.stdout.buffer
        while left:
            wrote = out.write(left)
            if not wrote:
                raise org.Stop("fault")
            left = left[wrote:]
        out.flush()
        return 0
    except org.Stop as stop:
        sys.stderr.write(stop.word + "\n")
        return 1
    except Exception:
        sys.stderr.write("fault\n")
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
