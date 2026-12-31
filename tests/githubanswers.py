"""What GitHub would answer for the made up organization of lab/answers/cloud.yaml: GitHub's own example replies, word for word
but for two addresses (tests/fixtures/github-org/published), with the key's planted values laid on top, and its two recorded
replies on a branch's older protection. Every other key of a reply stays as GitHub wrote it, so a reader that copies more than
it should is seen.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "github-org"
KEY: dict[str, Any] = yaml.safe_load((ROOT / "lab" / "answers" / "cloud.yaml").read_text(encoding="utf-8"))
SUBJECT = KEY["organization"].lower()  # as the signed scope lists it; GitHub answers in the organization's own letters
# GitHub's page says that a repository's reply may carry a key to clone it. Its example leaves it out, so the stand-in adds one that
# is none, and no output may hold it.
CLONE_KEY = "MARK-clone-key"
SCANNING = {"secret_scanning": "secret_scanning", "push_protection": "secret_scanning_push_protection"}
RECORDED = {"not_protected": "branch-not-protected", "not_found": "protection-not-found"}
FOUR = [{"type": "pull_request", "parameters": {"required_approving_review_count": 1}},
        {"type": "required_status_checks", "parameters": {"required_status_checks": [{"context": "MARK-check"}]}}, {"type": "non_fast_forward"}, {"type": "deletion"}]


def published(name: str) -> Any:
    return json.loads((FIXTURES / "published" / f"{name}.json").read_text(encoding="utf-8"))


def _laid(reply: dict[str, Any], part: str) -> dict[str, Any]:
    """`reply` with the values the key plants in the keys it has, or is to have, in this one of the two replies."""
    workflow = {"default_workflow_permissions", "can_approve_pull_request_reviews"}
    for row in KEY["settings"].values():
        for key, value in row["planted"].items():
            if (key in workflow) is not (part == "workflow"):
                continue
            assert key in reply, f"GitHub's example holds no {key}, so planting it would make up a key"
            if value == "left_out":
                del reply[key]
            else:
                reply[key] = value
    return reply


def _listed(row: dict[str, Any], example: dict[str, Any]) -> dict[str, Any]:
    """One repository of GitHub's list: its example with the key's name, number and settings."""
    held = {**copy.deepcopy(example), "id": row["number"], "name": row["name"], "full_name": f"{KEY['organization']}/{row['name']}", "private": row["private"],
            "archived": row.get("archived", False), "default_branch": "main", "temp_clone_token": CLONE_KEY}
    held["owner"]["login"] = KEY["organization"]
    if row["scanning"] == "left_out":
        del held["security_and_analysis"]
    else:
        for setting, word in row["scanning"].items():
            assert SCANNING[setting] in held["security_and_analysis"]
            held["security_and_analysis"][SCANNING[setting]] = {"status": word}
    return held


def _older(word: str) -> tuple[int, Any]:
    if word in RECORDED:
        return 404, json.loads((FIXTURES / f"{RECORDED[word]}.json").read_text(encoding="utf-8"))
    assert word == "strong"
    held = published("get-branch-protection")
    for key in ("allow_force_pushes", "allow_deletions"):
        held[key]["enabled"] = False
    return 200, held


def answers() -> dict[str, tuple[int, Any]]:
    """Every path either reader may ask for, with the status and the body GitHub would give."""
    org, example = f"/orgs/{SUBJECT}", published("list-organization-repositories")[0]
    rules = {"none": [], "four": FOUR, "other": published("get-rules-for-a-branch")}
    held: dict[str, tuple[int, Any]] = {
        org: (200, _laid({**published("get-an-organization"), "login": KEY["organization"], **KEY["counted"]}, "organization")),
        f"{org}/actions/permissions/workflow": (200, _laid(published("get-default-workflow-permissions"), "workflow")),
        f"{org}/repos?type=all&sort=created&direction=asc&per_page=50&page=1": (200, [_listed(row, example) for row in KEY["repositories"]]),
    }
    for row in KEY["repositories"]:
        if row.get("archived"):
            continue
        path = f"/repos/{SUBJECT}/{row['name']}"
        held[f"{path}/rules/branches/main?per_page=100"] = (200, rules[row["rules"]])
        if row["older"] is not None:
            held[f"{path}/branches/main/protection"] = _older(row["older"])
    return held


def texts(value: Any) -> set[str]:
    """Every text a reply holds, its keys' names aside."""
    if isinstance(value, str):
        return {value}
    held = value.values() if isinstance(value, dict) else value if isinstance(value, list) else ()
    return {text for one in held for text in texts(one)}
