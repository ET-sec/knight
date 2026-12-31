"""What containers/directory-paths/paths.py prints, as a test builds it: made up, never recorded."""

from __future__ import annotations

import json
from typing import Any


def output(rows: list[Any]) -> bytes:
    """Whole reader output: each row a mapping printed as JSON, its characters as they are, or a string as is."""
    return "".join((row if isinstance(row, str) else json.dumps(row, ensure_ascii=False)) + "\n" for row in rows).encode()


def rows(slot: str = "", value: str = "") -> list[dict[str, Any]]:
    """One path and the last line, with `value` in one slot."""
    path = {"format": "knight-directory-paths/1", "line": "path", "nodes": ["S-1-5-21-1-2-3-1103", "S-1-5-32-551", "S-1-5-21-1-2-3-1001"], "edges": ["MemberOf", "AdminTo"]}
    end = {"format": "knight-directory-paths/1", "line": "read", "paths": 1, "cut": [],
           **dict.fromkeys(("users", "groups", "computers", "disabled", "enabled_unsaid", "disabled_computers", "deleted", "other_domain",
                           "local_accounts", "unread_ids", "undescribed_ids", "admins_not_collected", "relations_not_collected", "unnamed"), 1), "not_read": ["Aces"]}
    if slot == "node":
        path["nodes"][1] = value
    elif slot == "edge":
        path["edges"][0] = value
    elif slot == "not_read":
        end["not_read"] = [value]
    elif slot == "cut":
        end["cut"] = [value]
    elif slot == "format":
        end["format"] = value
    elif slot == "key":
        path[value] = value
    return [path, end]
