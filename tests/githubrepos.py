"""The one line Knight's reader prints of a GitHub organization's repositories, as a test builds it: made up, never recorded.

The form is the one the reader (containers/github-org/github_repos.py) and the parser agreed on. It is written out
here and not read from src/knight/parse.py, so a parser that drifts turns a
test red.
"""

from __future__ import annotations

import json
from typing import Any

from githuborg import HOST, SUBJECT

# The four rules that leave nothing to ask of the older protection.
FULL = [{"type": "pull_request", "count": 1}, {"type": "required_status_checks", "count": 2}, {"type": "non_fast_forward"}, {"type": "deletion"}]
STRONG = {"approvals": 1, "checks": 1, "enforce_admins": True, "allow_force_pushes": False, "allow_deletions": False}
WEAK = {"approvals": 0, "checks": 0, "enforce_admins": False, "allow_force_pushes": True, "allow_deletions": True}
SCANNED = {"secret_scanning": "enabled", "secret_scanning_push_protection": "enabled"}


def repo(number: int = 1, read: str = "rules", rules: Any = None, older: str | None = None, protection: Any = None, scanning: dict[str, str] | None = None,
         **change: Any) -> dict[str, Any]:
    """One repository of the line: a good one, whose rules ask for all four, unless told otherwise. `rules` alone gives the rules, `older` how
    the older protection was read."""
    held: dict[str, Any] = {"id": number, "name": f"site-{number}", "private": True, "archived": read == "archived", **(SCANNED if scanning is None else scanning),
                            "read": read}
    if read == "rules":
        held["rules"] = FULL if rules is None else rules
    if older is not None:
        held["older"] = older
    if older == "protected":
        held["protection"] = STRONG if protection is None else protection
    return {**held, **change}


def bare(number: int = 1, **change: Any) -> dict[str, Any]:
    """A repository nothing protects: no rule in force, and GitHub's own words that its default branch is not protected."""
    return repo(number, rules=[], older="not_protected", **change)


def line(*repositories: dict[str, Any], counted: Any = None, login: Any = SUBJECT, **change: Any) -> dict[str, Any]:
    """The line's object. GitHub's two counts name as many repositories as the list holds, unless `counted` says otherwise."""
    held = list(repositories)
    return {"knight-github-repos": 1, "host": HOST, "login": login, "counted": {"public_repos": 0, "total_private_repos": len(held)} if counted is None else counted,
            "requests": 3 + 2 * len(held), "most_requests": 500, "repositories": held, **change}


def output(*repositories: dict[str, Any], doc: Any = None, **change: Any) -> bytes:
    """What the image prints: the object on one line and a line feed. `doc` may be the text itself."""
    return ((doc if isinstance(doc, str) else json.dumps(line(*repositories, **change) if doc is None else doc)) + "\n").encode()
