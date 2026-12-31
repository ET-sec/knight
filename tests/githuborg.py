"""The one line Knight's reader prints of a GitHub organization, as a test builds it: made up, never recorded.

No cloud account has been read yet (these are stand-ins). The form is the one the reader and
the parser agreed on, and the keys and values are the ones GitHub's own pages give ("Get an organization" and "Get default workflow
permissions for an organization", read on 2026-12-25). They are written out here and not read from src/knight/parse.py, so
a parser that drifts turns a test red.
"""

from __future__ import annotations

import json
from typing import Any

SUBJECT = "acme-lab"
HOST = "api.github.com"
GOOD: dict[str, Any] = {
    "two_factor_requirement_enabled": True, "default_repository_permission": "read", "members_can_create_repositories": False,
    "members_can_create_public_repositories": False, "members_can_create_private_repositories": False, "members_can_create_internal_repositories": False,
    "members_can_delete_repositories": False, "is_verified": True, "default_workflow_permissions": "read", "can_approve_pull_request_reviews": False,
}
WORKFLOW = ("default_workflow_permissions", "can_approve_pull_request_reviews")
ANYONE = {"members_can_create_repositories": True, "members_can_create_public_repositories": True}  # members may make public repositories
HIDDEN = ...  # stands for a key GitHub did not send


def line(login: Any = SUBJECT, host: Any = HOST, form: Any = 1, **change: Any) -> dict[str, Any]:
    """The line's object: a good organization, but for the keys `change` gives another value, or none (HIDDEN)."""
    held = {k: v for k, v in {**GOOD, **change}.items() if v is not HIDDEN}
    return {"knight-github-org": form, "host": host,
            "organization": {**({} if login is HIDDEN else {"login": login}), **{k: v for k, v in held.items() if k not in WORKFLOW}},
            "workflow": {k: v for k, v in held.items() if k in WORKFLOW}}


def output(doc: Any = None, **change: Any) -> bytes:
    """What the image prints: the object on one line and a line feed. `doc` may be the text itself."""
    return ((doc if isinstance(doc, str) else json.dumps(line(**change) if doc is None else doc)) + "\n").encode()


def unsaid(*keys: str) -> dict[str, Any]:
    """The change that leaves `keys` out of the reply."""
    return dict.fromkeys(keys, HIDDEN)
