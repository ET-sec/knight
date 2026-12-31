"""The cloud lane against its answer key (lab/answers/cloud.yaml): GitHub's own example replies with planted
weaknesses (tests/githubanswers.py), served on loopback to both of Knight's readers, and from there through the parsers, the run
records, the findings and the judge as `knight run` and `knight verify` take them.

Every finding the key names must come out and no other: a control that gives one is a false finding, and a planted one that gives none a
missed one. Nobody has read a real organization yet; the key says what GitHub's pages describe. Each test failed before: there was
no key, and no whole reply of GitHub's had been read by either program.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

import githubanswers
import sealed
from githubanswers import KEY, SUBJECT
from knight import audit, findings, parse, records, run
from knight.verify import cloud
from test_github_org_client import HOST, argv, asked, authority, canary_key, frame, leaked, reply  # noqa: F401 (authority is a fixture)
from test_github_org_client import run as run_program
from test_github_repos_client import tool  # noqa: F401 (a fixture)

ENGAGEMENT = "lab-001"
ROOT = Path(__file__).resolve().parents[1]
READS = {"settings": ("github_org_v1", "cloud_settings"), "repositories": ("github_repos_v1", "cloud_repositories")}


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))


@pytest.fixture
def read(tool, authority, capsysbinary, monkeypatch):  # noqa: F811
    """One run of the program of a profile against the stand-in: the bytes it printed. The stand-in answers the key's paths and no
    other, so a request nobody planned ends the test."""
    from tlsstandin import TLSStandIn

    held, unplanned = githubanswers.answers(), []

    def answer(message, raw):
        path = asked(raw)
        if path not in held:
            unplanned.append(path)
            return reply(500)
        status, body = held[path]
        return reply(status, json.dumps(body).encode())

    def once(profile: str) -> bytes:
        monkeypatch.setattr(tool.org, "BUNDLE", str(authority.bundle))
        context, _ = authority.leaf(HOST)
        token, stand_in = canary_key(), TLSStandIn(context, answer)
        try:
            code, out, err = run_program(tool.org if profile == "settings" else tool, capsysbinary, monkeypatch, argv(stand_in.port), frame(token))
        finally:
            stand_in.close()
        assert (code, err, unplanned) == (0, b"", []) and not leaked(out, token)
        return out

    return once


def keep(profile: str, raw: bytes, run_id: str) -> dict[str, Any]:
    """The run record and the call entry the run loop writes for a read that printed `raw`; the entry."""
    parser, field = READS[profile]
    sealed.key(ENGAGEMENT)
    call = {"engagement": ENGAGEMENT, "run_id": run_id, "lane": "cloud-audit", "tool": "github-org", "profile": profile, "target": HOST, "inputs": {},
            "subject": SUBJECT, "subject_kind": "cloud_subject", "resolved_address": "192.0.2.10"}
    rows = [{"target": HOST, **row} for row in parse.PARSERS[parser](raw)]
    run.write_record(run.Result("done", call, evidence_sha256=run.store_evidence(ENGAGEMENT, raw), **{field: rows}), {"parser": parser})
    return [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call"][-1]


def expected(row: dict[str, Any]) -> dict[str, str]:
    """The state of each setting of one repository of the key: bad, good, or not said when the key names neither."""
    return {setting: "failed" if setting in row.get("bad", ()) else "passed" if setting in row.get("good", ()) else "unsaid" for setting in parse.CLOUD_REPO_SETTINGS}


def test_the_key_holds_every_setting_once_and_each_row_has_one_source() -> None:
    assert list(KEY) == ["version", "host", "organization", "counted", "settings", "repositories", "findings"]
    assert (KEY["version"], KEY["host"]) == (1, parse.CLOUD_HOST) and list(KEY["settings"]) == list(parse.CLOUD_SETTINGS)
    planted = [key for row in KEY["settings"].values() for key in row["planted"]]
    assert len(planted) == len(set(planted)) and all(len(row["planted"]) == 1 for row in KEY["settings"].values())
    for setting, row in KEY["settings"].items():
        assert row["planted"].keys() <= set(parse.CLOUD_SETTINGS[setting].source.split(": ", 1)[1].split(", ")), setting
        assert row["state"] in parse.CLOUD_STATES and ("severity" in row) is (row["state"] == "failed")
        assert row.get("severity") in (None, *parse.CLOUD_SETTINGS[setting].severities)
    # Every state is there, and so is each way a branch can be held or not.
    assert {row["state"] for row in KEY["settings"].values()} == set(parse.CLOUD_STATES)
    assert {row.get("rules") for row in KEY["repositories"]} == {"none", "four", "other", None}
    assert {row.get("older") for row in KEY["repositories"]} == {"not_protected", "not_found", "strong", None}
    for row in KEY["repositories"]:
        named = [*row.get("bad", ()), *row.get("good", ())]
        assert len(named) == len(set(named)) and set(named) <= set(parse.CLOUD_REPO_SETTINGS), row["name"]
    assert sum(KEY["counted"].values()) == len(KEY["repositories"]) == 6


def test_the_keys_findings_are_what_its_own_rows_give() -> None:
    """A finding is written in the key once more, so that a reader sees it; this holds the two to each other."""
    own = [{"setting": setting, "severity": row["severity"], "verdict": "reproduced"} for setting, row in KEY["settings"].items() if row["state"] == "failed"]
    for setting, held in parse.CLOUD_REPO_SETTINGS.items():
        numbers = [row["number"] for row in KEY["repositories"] if setting in row.get("bad", ())]
        if numbers:
            own.append({"setting": setting, "severity": held.severities[0], "repositories": numbers, "verdict": "a person looks" if setting in parse.CLOUD_LOOK_ONCE else "reproduced"})
    assert KEY["findings"] == own and len(own) == 10


def foreign(printed: list[Any]) -> list[str]:
    """The texts of the readers' lines that no reader may print. It may print the organization, a repository's name, a rule's type and the
    program's own words. Everything else GitHub sent stays behind: the mail addresses, the key to clone, a description, a check's
    name, who set a rule."""
    kinds = {rule["type"] for _status, body in githubanswers.answers().values() if isinstance(body, list) for rule in body if "type" in rule}
    own = {parse.CLOUD_HOST, "read", "write", "enabled", "disabled", "archived", "rules", "protected", "not_protected", "not_found"}
    return sorted(githubanswers.texts(printed) - {KEY["organization"], *kinds, *own, *(row["name"] for row in KEY["repositories"])})


def test_both_readers_print_what_the_key_plants_and_nothing_else_of_githubs_replies(read) -> None:
    replies = [body for _status, body in githubanswers.answers().values()]
    lines = {profile: read(profile) for profile in READS}
    assert githubanswers.CLONE_KEY in githubanswers.texts(replies) and "mona@example.com" in githubanswers.texts(replies)
    printed = [json.loads(line) for line in lines.values()]
    assert foreign(printed) == []
    # The check sees a text of any length: the handle of whoever owns a check stands in GitHub's example, and it is seven letters long.
    assert "octocat" in githubanswers.texts(replies)
    printed[1]["repositories"][0]["set_by"] = "octocat"
    assert foreign(printed) == ["octocat"]


def test_the_parsers_give_each_setting_the_state_the_key_plants(read) -> None:
    got = parse.cloud_read(parse.github_org_v1(read("settings")))
    assert got == {setting: (row["state"], row.get("severity")) for setting, row in KEY["settings"].items()}
    repos = parse.cloud_repos_read(parse.github_repos_v1(read("repositories")))
    assert repos is not None
    live = [row for row in KEY["repositories"] if not row.get("archived")]
    for setting, row in repos.items():
        want = {state: sorted(one["number"] for one in live if expected(one)[setting] == state) for state in parse.CLOUD_STATES}
        assert (row.failed_ids, row.passed_ids, row.unsaid_ids) == (want["failed"], want["passed"], want["unsaid"]), setting
        assert (row.whole, row.archived) == (True, 1)
    # Payments: the older protection is hidden for want of one right, the scanning words for want of another.
    assert [repos[setting].not_shown for setting in ("review_required", "secret_scanning")] == [1, 1]
    assert len([words for words in parse.cloud_repos_gaps(repos) if "does not need that right" in words]) == 2


def test_the_lane_finds_every_planted_weakness_and_no_other_and_the_judge_says_what_the_key_says(read) -> None:
    for profile in READS:
        keep(profile, read(profile), f"p-{profile}")
    found = findings.collect(ENGAGEMENT)
    owner = parse.cloud_name_sha256(SUBJECT)

    def of(setting: str, severity: str, numbers: list[int] | None) -> tuple[str, str, str | None]:
        return setting, severity, None if numbers is None else parse.cloud_repos_sha256(owner, numbers)

    want = {of(row["setting"], row["severity"], row.get("repositories")): row["verdict"] for row in KEY["findings"]}
    got = {(f["standards"]["setting"], f["standards"]["severity"], f["standards"].get("which")): f for f in found}
    assert got.keys() == want.keys() and len(found) == len(want)
    assert all(findings.problems(f) == [] for f in found)
    # Three more reads of each kind that answer the same, as knight verify makes them.
    fresh = {profile: [records.open(ENGAGEMENT).read_record(keep(profile, read(profile), f"v-{profile}")["data"]) for _ in range(3)] for profile in READS}
    for key, f in got.items():
        v = findings._cloud_judge(f, fresh[f["found_by"]["profile"]])
        assert ("reproduced" if v.result == "reproduced" else "a person looks" if (v.result, v.reason) == ("inconclusive", cloud.LOOK) else v.reason) == want[key], key


def test_githubs_examples_stand_as_its_pages_gave_them_and_say_where_they_come_from() -> None:
    folder = githubanswers.FIXTURES / "published"
    said = (folder / "README.md").read_text(encoding="utf-8")
    names = sorted(path.name for path in folder.glob("*.json"))
    assert len(names) == 5 and all(f"`{name}`" in said for name in names)
    # Two addresses alone are not GitHub's: example.com is reserved, so they can be nobody's.
    for words in ("word for word", "Two addresses were replaced, and the rest is GitHub's text to the letter", "Knight changed the two addresses",
                  "Nobody here has read a real organization yet", "Creative Commons Attribution 4.0", "lab/answers/cloud.yaml"):
        assert words in said, words
    # The example contradicts itself on who may create repositories: yes, and to no kind. Such a reply is not said, neither good nor bad.
    example = githubanswers.published("get-an-organization")
    assert (example["email"], example["billing_email"]) == ("octocat@example.com", "mona@example.com")
    assert example["members_can_create_repositories"] is True and not any(example[f"members_can_create_{kind}_repositories"] for kind in ("public", "private", "internal"))
    assert parse.cloud_states(example, {})["repository_creation"] == ("unsaid", None)
