"""The cloud-audit lane's findings on an account's repositories: what a read of them becomes, and what knight verify
does with it.

One bad setting is one finding for the whole account, and it names its very repositories by one hash. The hash stands in the document alone:
no listing and no page holds it or a repository's number. Every line is made up (tests/githubrepos.py), and every record is
written as the run loop writes it. Each test failed before: no lane read cloud_repositories.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

import githuborg
import sealed
from githuborg import HOST, SUBJECT
from githubrepos import bare, output, repo
from knight import audit, cli, findings, parse, records, report, run, sarif, verifier
from knight.verify import cloud

ENGAGEMENT, ADDRESS = "lab-001", "192.0.2.10"
OFF = {"secret_scanning": "disabled", "secret_scanning_push_protection": "enabled"}
OWNER = parse.cloud_name_sha256(SUBJECT)
LANE = "cloud-audit"


@pytest.fixture(autouse=True)
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    return tmp_path / "home"


def look(run_id: str, *held: dict[str, Any], status: str = "done", login: str = SUBJECT, counted: Any = None, **call: Any) -> dict[str, Any]:
    """One read's record and call entry, as the run loop writes them; the entry. A read that is not done holds no rows."""
    sealed.key(ENGAGEMENT)
    named = {"engagement": ENGAGEMENT, "run_id": run_id, "lane": LANE, "tool": "github-org", "profile": "repositories", "target": HOST, "inputs": {},
             "subject": login, "subject_kind": "cloud_subject", "resolved_address": ADDRESS, **call}
    raw = output(*held, login=login, counted=counted)
    rows = [{"target": HOST, **r} for r in parse.github_repos_v1(raw)] if status == "done" else None
    run.write_record(run.Result(status, named, evidence_sha256=run.store_evidence(ENGAGEMENT, raw), cloud_repositories=rows), {"parser": "github_repos_v1"})
    return [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call"][-1]


def found(setting: str) -> dict[str, Any]:
    (f,) = [f for f in findings.collect(ENGAGEMENT) if f["standards"]["setting"] == setting]
    return f


def by_id(fid: str) -> dict[str, Any]:
    return next(f for f in findings.collect(ENGAGEMENT) if f["id"] == fid)


def text(lines: list[Any]) -> str:
    return " ".join("".join(p if isinstance(p, str) else p.text for p in line.parts) for line in lines)


def verdict(f: dict[str, Any], fresh: list[dict[str, Any]], kind: str | None = None, **change: Any) -> dict[str, Any]:
    """The verdict entry knight verify writes for `f` on the call entries `fresh`, but for what `change` states."""
    got = findings._cloud_judge(f, [records.open(ENGAGEMENT).read_record(e["data"]) for e in fresh])
    end = fresh[-1]["data"]
    data = {"finding": f["id"], "replay_entry": fresh[-1]["seq"], "run_id": end["run_id"], "record": end["record"], "record_sha256": end["record_sha256"],
            "evidence_sha256": end["evidence_sha256"], "source_entries": [s["chain_seq"] for s in f["sources"]], "named": got.named, "result": got.result,
            "reason": got.reason, "table_sha256": cloud.table().sha256, "by": dict(findings.VERIFIER), "replay_entries": [e["seq"] for e in fresh], **change}
    kinds = {result: name for name, result in findings.VERDICTS.items()}
    return audit.append(ENGAGEMENT, kind or kinds[data["result"]], data)


# --- a bad setting becomes a candidate -------------------------------------------------------------------------------------


def test_a_bad_setting_is_one_candidate_for_the_whole_account_that_names_its_repositories_by_a_hash() -> None:
    entry = look("p1", repo(1), repo(70002, scanning=OFF), repo(70003, scanning=OFF))
    (f,) = findings.collect(ENGAGEMENT)
    which = parse.cloud_repos_sha256(OWNER, [70002, 70003])
    assert (f["lane"], f["status"], f["basis"], f["target"]) == (LANE, "candidate", "observed", HOST)
    assert f["standards"] == {"type": "cloud.repository_setting", "provider": "github", "subject": SUBJECT, "setting": "secret_scanning", "severity": "high", "which": which,
                              "repositories": 2}
    assert f["title"] == "At least one repository is not scanned for secrets, so a key committed there stays unseen"
    assert f["found_by"] == {"lane": LANE, "tool": "github-org", "profile": "repositories", "parser": "github_repos_v1"}
    assert [s["chain_seq"] for s in f["sources"]] == [entry["seq"]] and findings.problems(f) == []
    assert "7000" not in json.dumps({**f, "standards": {**f["standards"], "which": ""}, "id": "", "sources": []}) and "site-" not in json.dumps(f)


def test_a_bare_branch_is_four_candidates_whose_words_say_what_is_known() -> None:
    look("p1", bare(1), repo(2))
    held = findings.collect(ENGAGEMENT)
    assert {f["standards"]["setting"] for f in held} == set(parse.CLOUD_BRANCH) and len({f["standards"]["which"] for f in held}) == 1
    assert all(f["title"].startswith("On at least one repository no ruleset holds the default branch, and no older rule by its own name, so ") for f in held)
    assert all(findings.problems(f) == [] for f in held)


def test_another_set_of_repositories_is_another_finding_and_the_same_one_is_the_same() -> None:
    """Rejecting the one never hides the next repository that opens."""
    look("p1", repo(1, scanning=OFF), repo(2))
    first = found("secret_scanning")
    look("p2", repo(2), repo(1, name="renamed", scanning=OFF), subject=SUBJECT.upper())
    assert [f["id"] for f in findings.collect(ENGAGEMENT)] == [first["id"]] and len(by_id(first["id"])["sources"]) == 2
    look("p3", repo(1, scanning=OFF), repo(2, scanning=OFF))
    assert len(findings.collect(ENGAGEMENT)) == 2


def test_the_two_reads_of_one_account_make_findings_of_their_own_kind() -> None:
    look("p1", repo(1, scanning=OFF))
    raw = githuborg.output(two_factor_requirement_enabled=False)
    call = {"engagement": ENGAGEMENT, "run_id": "p2", "lane": LANE, "tool": "github-org", "profile": "settings", "target": HOST, "inputs": {}, "subject": SUBJECT,
            "subject_kind": "cloud_subject", "resolved_address": ADDRESS}
    run.write_record(run.Result("done", call, evidence_sha256=run.store_evidence(ENGAGEMENT, raw), cloud_settings=[{"target": HOST, **r} for r in parse.github_org_v1(raw)]),
                     {"parser": "github_org_v1"})
    assert {f["standards"]["type"] for f in findings.collect(ENGAGEMENT)} == {cloud.TYPE, cloud.REPO_TYPE}
    groups, skipped = verifier.plan(ENGAGEMENT)
    assert skipped == [] and {tuple({c["profile"] for c in g.calls(ENGAGEMENT, "v1")}) for g in groups} == {("settings",), ("repositories",)}
    for group in groups:
        assert group.signs == (1, 2, 3) and {c["subject"] for c in group.calls(ENGAGEMENT, "v1")} == {SUBJECT}


def test_what_is_good_not_said_or_read_by_a_call_that_failed_makes_no_candidate() -> None:
    look("p1", repo(1), repo(2, read="forbidden", older="no_right", scanning={}))
    look("p2", bare(1), status="failed")
    assert findings.collect(ENGAGEMENT) == []


@pytest.mark.parametrize("spoil", [lambda r: r.pop("failed_ids"), lambda r: r.update(failed_ids=[9]), lambda r: r.update(which="a" * 64), lambda r: r.update(owner="b" * 64)])
def test_a_record_whose_numbers_do_not_add_up_is_refused_by_name(spoil: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    look("p1", repo(1, scanning=OFF))
    real = records.Reader.read_record

    def spoiled(self: records.Reader, data: dict[str, Any]) -> dict[str, Any]:
        body = copy.deepcopy(real(self, data))
        for row in body["cloud_repositories"]:
            spoil(row)
        return body

    monkeypatch.setattr(records.Reader, "read_record", spoiled)
    with pytest.raises(findings.FindingError, match="not the rows of any list|about another cloud account"):
        findings.collect(ENGAGEMENT)


# --- the document's own rules ----------------------------------------------------------------------------------------------


def by_hand(f: dict[str, Any]) -> dict[str, Any]:
    calls = [{"chain_seq": 100 + n, "run_id": "v1", "evidence_sha256": str(n) * 64, "resolved_address": ADDRESS} for n in range(3)]
    end = {k: calls[-1][k] for k in ("chain_seq", "run_id", "evidence_sha256")}
    return {**copy.deepcopy(f), "status": "verified",
            "reproduce": {"lane": LANE, "tool": "github-org", "profile": "repositories", **end, "replays": calls, "named": 3, "criteria_sha256": "a" * 64},
            "verification": {"result": "reproduced", "by": dict(findings.VERIFIER), "time": "2026-12-25T00:00:00Z", "chain_seq": 110, "evidence_sha256": "2" * 64, "reason": cloud.REPRODUCED}}


BROKEN = {
    "no hash of its repositories": lambda f: f["standards"].pop("which"),
    "a hash that is none": lambda f: f["standards"].update(which="a" * 63),
    "another set under the same id": lambda f: f["standards"].update(which="a" * 64),
    "a setting of the account": lambda f: f["standards"].update(setting="two_factor_required", severity="critical"),
    "the other type": lambda f: f["standards"].update(type=cloud.TYPE),
    "the other profile": lambda f: f["found_by"].update(profile="settings"),
    "the other parser": lambda f: f["found_by"].update(parser="github_org_v1"),
    "no count of them": lambda f: f["standards"].pop("repositories"),
    "on none": lambda f: f["standards"].update(repositories=0),
    "a count that is true": lambda f: f["standards"].update(repositories=True),
    "the numbers": lambda f: f["standards"].update(numbers=[1]),
}


@pytest.mark.parametrize("broken", BROKEN)
def test_a_document_that_breaks_a_rule_of_the_lane_is_named(broken: str) -> None:
    look("p1", repo(1, scanning=OFF))
    sound = by_hand(found("secret_scanning"))
    assert findings.problems(sound) == []
    BROKEN[broken](sound)
    assert findings.problems(sound), broken


def test_no_document_says_that_a_branch_setting_was_verified() -> None:
    """A person looks, and no number of reads stands for that."""
    look("p1", bare(1))
    assert any("no read can verify it" in line for line in findings.problems(by_hand(found("review_required"))))


# --- three fresh reads and the verdict -----------------------------------------------------------------------------------------


def test_three_fresh_reads_that_say_it_again_verify_a_scanning_setting_and_never_a_branch() -> None:
    held = (repo(1), bare(2, scanning=OFF))
    look("p1", *held)
    scanning, branch = found("secret_scanning"), found("review_required")
    fresh = [look("v1", *held) for _ in range(3)]
    verdict(scanning, fresh)
    entry = verdict(branch, fresh)
    assert by_id(scanning["id"])["status"] == "verified" and findings.problems(by_id(scanning["id"])) == []
    assert (entry["kind"], entry["data"]["reason"], by_id(branch["id"])["status"]) == ("finding_replay_inconclusive", cloud.LOOK, "candidate")


def test_one_more_repository_leaves_the_finding_standing_and_makes_one_beside_it() -> None:
    look("p1", repo(1), repo(2, scanning=OFF))
    f = found("secret_scanning")
    verdict(f, [look("v1", repo(1, scanning=OFF), repo(2, scanning=OFF)) for _ in range(3)])
    assert by_id(f["id"])["status"] == "verified" and len(findings.collect(ENGAGEMENT)) == 2


def test_a_mended_repository_drops_its_finding_whatever_others_say_and_a_later_read_brings_it_back() -> None:
    look("p1", repo(1), repo(2, scanning=OFF))
    f = found("secret_scanning")
    verdict(f, [look("v1", repo(2), repo(9, read="forbidden", older="no_right", scanning={}), counted={}) for _ in range(3)])
    got = by_id(f["id"])
    assert (got["status"], got["verification"]["reason"]) == ("dropped", cloud.GONE_EACH) and findings.problems(got) == []
    look("p2", repo(2, scanning=OFF))
    assert by_id(f["id"])["status"] == "candidate"


@pytest.mark.parametrize("now", [(repo(1), repo(2, read="archived")), (repo(1),), (repo(1), repo(2, scanning={}))], ids=["archived", "gone", "not said"])
def test_a_repository_that_left_or_was_not_read_drops_nothing(now: tuple[dict[str, Any], ...]) -> None:
    look("p1", repo(1), repo(2, scanning=OFF))
    f = found("secret_scanning")
    entry = verdict(f, [look("v1", repo(1), repo(2)), look("v1", *now), look("v1", repo(1), repo(2))])
    assert entry["kind"] == "finding_replay_inconclusive" and by_id(f["id"])["status"] == "candidate"


@pytest.mark.parametrize("forged", [{"result": "not_reproduced", "reason": cloud.GONE_EACH, "named": 0}, {"result": "reproduced", "reason": cloud.REPRODUCED, "named": 3}])
def test_a_verdict_that_does_not_hold_when_judged_again_stops_the_listing(forged: dict[str, Any]) -> None:
    look("p1", bare(1))
    f = found("force_push_blocked")
    kinds = {result: name for name, result in findings.VERDICTS.items()}
    verdict(f, [look("v1", bare(1)) for _ in range(3)], kinds[forged["result"]], **forged)
    with pytest.raises(findings.FindingError, match="does not hold when its fresh reads are judged again"):
        findings.collect(ENGAGEMENT)


def test_a_verdict_may_not_rest_on_the_other_read_of_the_account() -> None:
    look("p1", repo(1, scanning=OFF))
    f = found("secret_scanning")
    assert findings._cloud_cited(f, 7, {"lane": LANE, "tool": "github-org", "profile": "settings", "target": HOST}) is not None
    assert findings._cloud_cited(f, 7, {"lane": LANE, "tool": "github-org", "profile": "repositories", "target": HOST}) is None


def test_a_record_that_is_away_or_changed_stops_the_judge_aloud_and_writes_no_verdict(home: Path) -> None:
    """"cannot be read" is no answer about the account. Put back, the same reads judge."""
    look("p1", repo(1, scanning=OFF))
    f = found("secret_scanning")
    bodies = [records.open(ENGAGEMENT).read_record(look("v1", repo(1, scanning=OFF))["data"]) for _ in range(3)]
    (path,) = [p for p in home.rglob(f["sources"][0]["record"]) if p.is_file()]
    whole = path.read_bytes()
    path.unlink()
    with pytest.raises(records.RecordError):
        findings._cloud_judge(f, bodies)
    path.write_bytes(whole[:-1] + bytes([whole[-1] ^ 1]))
    path.chmod(0o600)
    with pytest.raises(records.RecordError):
        findings._cloud_judge(f, bodies)
    path.write_bytes(whole)
    assert findings._cloud_judge(f, bodies).result == "reproduced"


def test_the_source_the_judge_is_given_is_one_of_the_findings_own() -> None:
    look("p1", repo(1, scanning=OFF), repo(2))
    f = found("secret_scanning")
    look("p2", repo(1), repo(2, scanning=OFF))
    bodies = [records.open(ENGAGEMENT).read_record(look("v1", repo(1), repo(2, scanning=OFF))["data"]) for _ in range(3)]
    assert findings._cloud_judge(f, bodies).reason == cloud.GONE_EACH and findings._cloud_judge(f, bodies).reason != cloud.UNMATCHED


# --- the listing and the report's lines ---------------------------------------------------------------------------------------


def test_the_listing_says_who_looks_and_what_a_rejection_does_and_holds_no_number_and_no_hash() -> None:
    look("p1", bare(70001, scanning=OFF), repo(2))
    held = {f["standards"]["setting"]: " ".join(findings.LANES[LANE].listing(f)) for f in findings.collect(ENGAGEMENT)}
    for setting, said in held.items():
        assert "one of 6 settings of each repository the token may see, the archived ones aside" in said and "no repository was read" not in said
        assert ("a person looks once" in said and "leave it open when one does today" in said and "a rejection is for good" in said) is (setting in parse.CLOUD_LOOK_ONCE)
        assert not [word for word in (found(setting)["standards"]["which"], "70001", "site-", OWNER) if word in said]


def test_the_findings_of_one_set_of_repositories_stand_side_by_side() -> None:
    """One bare branch is four findings of one fact, and a person looks once for all of them."""
    look("p1", bare(1), repo(2), repo(3))
    look("p2", repo(1), bare(2), repo(3))
    look("p3", repo(1), repo(2), bare(3))
    held = findings.side_by_side(findings.collect(ENGAGEMENT))
    sets = [f["standards"]["which"] for f in held]
    assert len(held) == 12 and [sets[n] for n in range(0, 12, 4)] == list(dict.fromkeys(sets)) and all(len(set(sets[n:n + 4])) == 1 for n in range(0, 12, 4))
    assert held[0]["id"] == findings.collect(ENGAGEMENT)[0]["id"]
    others = [{"id": n, "lane": "web", "standards": {}} for n in (3, 1, 2)]
    assert findings.side_by_side(others) == others


def test_section_6_says_why_a_person_looks_and_holds_no_number_and_no_hash() -> None:
    look("p1", bare(70001), repo(2))
    held = findings.collect(ENGAGEMENT)
    f = found("review_required")
    entry = verdict(f, [look("v1", bare(70001), repo(2)) for _ in range(3)])
    chain = report._Chain(audit.entries(ENGAGEMENT))
    six = text(report.cloud_section6(chain, held, {f["id"]: [entry]}, "any")[0])
    assert cloud.LOOK in six and "Leave it open when an older rule for a pattern holds the branch today" in six and "has made no fresh read" in six
    ten = text([line for one in held for line in report.cloud_section10(chain, one, "any")])
    assert not [word for word in (f["standards"]["which"], "70001", "site-", OWNER) if word in six + ten]


def test_sections_4_and_6_say_what_was_read_of_the_repositories() -> None:
    look("p1", repo(1, scanning=OFF))
    f = found("secret_scanning")
    verdict(f, [look("v1", repo(1, scanning=OFF)) for _ in range(3)])
    chain, got = report._Chain(audit.entries(ENGAGEMENT)), by_id(f["id"])
    four = text(report.cloud_section4(chain, got, {}, "any"))
    assert parse.CLOUD_REPO_SETTINGS["secret_scanning"].source in four and parse.CLOUD_REPO_SCOPE in four and "no repository was read" not in four
    assert "`knight findings repositories` prints them at the operator's terminal" in four and got["standards"]["which"] not in four
    look("p2", repo(1))
    verdict(by_id(f["id"]), [look("v2", repo(1)) for _ in range(3)])
    dropped = {**got, "status": "dropped", "verification": {**got["verification"], "result": "not_reproduced", "reason": cloud.GONE_EACH}}
    assert "in each fresh read the provider said plainly that the setting is good on each of its repositories" in text(report.cloud_section6(chain, [dropped], {}, "any")[0])


def growing() -> list[dict[str, Any]]:
    """Three reads whose set grows, and the scanning findings they make, the oldest first."""
    look("p1", repo(1, scanning=OFF), repo(2), repo(3))
    look("p2", repo(1, scanning=OFF), repo(2, scanning=OFF), repo(3))
    look("p3", repo(1, scanning=OFF), repo(2, scanning=OFF), repo(3, scanning=OFF))
    return sorted(findings.collect(ENGAGEMENT), key=lambda f: f["sources"][0]["chain_seq"])


def test_of_three_sets_of_one_setting_exactly_one_is_of_the_newest_read_and_the_others_say_so() -> None:
    """The lines were alike but for the id, and what looks double is what a person rejects, for good."""
    held = growing()
    entries, (_head, vouched) = audit.entries(ENGAGEMENT), records.open(ENGAGEMENT).vouched_records()
    bodies = {entry["seq"]: body for entry, _data, body in vouched}
    newest, notes = max(bodies), findings.cloud_notes(held, entries, bodies)
    assert [notes.get(f["id"]) for f in held] == [[findings.CLOUD_OLDER_SET.format(seq=newest)]] * 2 + [None]
    assert findings.CLOUD_OLDER_SET.startswith("an older set; the newest read") and "names another" in findings.CLOUD_OLDER_SET
    listed = [" ".join(findings.LANES[LANE].listing(f)) for f in held]
    assert [f"on {n} repositor{'y' if n == 1 else 'ies'}" in said for n, said in enumerate(listed, 1)] == [True] * 3
    assert all(f"newest read in entry {f['sources'][-1]['chain_seq']}" in said and f"knight findings repositories {ENGAGEMENT} {f['id']}" in said for f, said in zip(held, listed, strict=True))
    chain = report._Chain(entries, bodies=bodies)
    six = [text([line]) for line in report.cloud_section6(chain, held, {}, "any")[0]]
    assert ["an older set; the newest read" in said for said in six] == [True, True, False] and all(f"on {n} repositor" in said for n, said in enumerate(six, 1))


@pytest.mark.parametrize(("now", "words"), [((repo(1), repo(2)), "CLOUD_NEWEST_NONE"), ((repo(1, scanning={}), repo(2)), "CLOUD_NEWEST_UNSAID")], ids=["mended", "not said"])
def test_a_newest_read_that_names_no_set_is_said_as_it_is(now: tuple[dict[str, Any], ...], words: str) -> None:
    look("p1", repo(1, scanning=OFF), repo(2))
    f = found("secret_scanning")
    last = look("p2", *now)
    look("p3", bare(1), status="failed")
    look("p4", repo(5, scanning=OFF), login="other-lab")
    bodies = {entry["seq"]: body for entry, _data, body in records.open(ENGAGEMENT).vouched_records()[1]}
    assert findings.cloud_notes([f], audit.entries(ENGAGEMENT), bodies) == {f["id"]: [getattr(findings, words).format(seq=last["seq"])]}


def test_a_finding_of_another_lane_or_of_the_account_gets_no_note() -> None:
    assert findings.cloud_notes([{"id": "F-1", "lane": "web"}], [], {}) == {}


# --- the command that says where ------------------------------------------------------------------------------------------------


def test_the_command_prints_the_numbers_from_the_run_record_at_a_terminal(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """A finding that sends a person to look says where. Nothing opens the evidence for it."""
    entry = look("p1", bare(70001), repo(2), bare(70003))
    f = found("review_required")
    monkeypatch.setattr(cli, "_at_a_terminal", lambda: True)
    monkeypatch.setattr(records.Reader, "evidence_bytes", lambda *_a: pytest.fail("the evidence was opened"))
    assert cli.main(["findings", "repositories", ENGAGEMENT, f["id"]]) == 0
    said = capsys.readouterr().out
    assert [line.strip() for line in said.splitlines() if line.strip().startswith("repositories/")] == ["repositories/70001", "repositories/70003"]
    assert f"review_required on 2 repositories, by the read in audit chain entry {entry['seq']}" in said and "site-" not in said
    assert "Knight never writes it over, and report lint refuses the shareable copy that holds it" in said


def test_the_command_says_when_a_newer_read_names_another_set(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """The numbers may be old, and only the listing said so."""
    held = growing()
    monkeypatch.setattr(cli, "_at_a_terminal", lambda: True)
    said = []
    for f in held:
        assert cli.main(["findings", "repositories", ENGAGEMENT, f["id"]]) == 0
        said.append("an older set; the newest read" in capsys.readouterr().out)
    assert said == [True, True, False]


def test_the_command_writes_into_no_file_and_no_other_program(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    look("p1", bare(70001))
    f = found("review_required")
    monkeypatch.setattr(cli, "_at_a_terminal", lambda: False)
    assert cli.main(["findings", "repositories", ENGAGEMENT, f["id"]]) == 2
    got = capsys.readouterr()
    assert "70001" not in got.out + got.err and "at a terminal alone" in got.err


def test_the_command_refuses_a_finding_that_names_no_repositories(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    look("p1", repo(1))
    monkeypatch.setattr(cli, "_at_a_terminal", lambda: True)
    for fid in ("F-" + "0" * 24, "=1+1"):
        assert cli.main(["findings", "repositories", ENGAGEMENT, fid]) == 2
        assert "lists no finding" in capsys.readouterr().err


def test_an_engagement_may_still_be_named_repositories(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(cli, "_findings", lambda args: print("listed", args.engagement) or 0)
    assert cli.main(["findings", "--", "repositories"]) == 0 and capsys.readouterr().out == "listed repositories\n"


def test_a_verdict_made_by_another_table_moves_nothing_and_says_so() -> None:
    """The lane's table holds every word the parser knows, so any change of it made every older verdict
    an error that stopped the whole engagement. A forged hash gains nobody anything, since it moves nothing."""
    look("p1", repo(1, scanning=OFF))
    f = found("secret_scanning")
    entry = verdict(f, [look("v1", repo(1, scanning=OFF)) for _ in range(3)], table_sha256="0" * 64)
    got, entries = by_id(f["id"]), audit.entries(ENGAGEMENT)
    assert (got["status"], got["reproduce"]) == ("candidate", {})
    assert findings.cloud_notes([got], entries, {})[f["id"]] == [findings.CLOUD_OLD_TABLE.format(seq=entry["seq"])]
    six = text(report.cloud_section6(report._Chain(entries), [got], {f["id"]: [entry]}, "any")[0])
    assert "made by another table of rules than today's, so it moves nothing" in six and "since a later read reported the finding" not in six


def test_the_shareable_copy_learns_the_hash_so_no_free_text_can_print_it() -> None:
    look("p1", repo(1, scanning=OFF))
    f = found("secret_scanning")
    assert f["standards"]["which"] in {v.text for v in report._finding_values([f])}


def test_the_results_file_carries_the_lanes_counts_and_no_hash() -> None:
    said = json.dumps(sarif._other_lane_result(LANE, {"findings": 4, "verified": 1}))
    assert "holds 4 findings, 1 of them verified" in said and "which" not in json.loads(said)["properties"]


def test_limitations_says_what_a_branch_finding_knows_and_how_many_repositories_a_record_holds() -> None:
    lines = (Path(__file__).resolve().parents[1] / "docs/engineering/known-gaps.md").read_text(encoding="utf-8").splitlines()
    rows = {line.split(" | ")[0].removeprefix("| "): line for line in lines if line.startswith("| ")}
    for gap, phrases in {
            "A finding on a branch says what is known, and a person looks once": ("no older rule by its own name", "a pattern", "never `verified`", "a rejection is for good", "`knight findings repositories`"),
            "A finding on repositories names one set of them": ("another finding", "archived or gone", "5,000", "nothing of it is kept", "an administrator", "`knight findings --json`", "counted through"),
            "Report lint finds a repository's name only as it is spelled": ("the parser drops it", "written in other words", "one or two characters", "another script that looks the same", "which word", "`knight findings repositories`")}.items():
        assert rows[gap].count(" | ") == 2 and not [p for p in phrases if p not in rows[gap]], gap


# --- another list of settings --------------------------------------------


@pytest.fixture
def update() -> Iterator[Callable[[tuple[str, ...]], None]]:
    """Called, it is the next version of Knight, whose read of the repositories asks for `asked`: a new setting is good on every one."""
    real, known = parse.cloud_repo_states, dict(parse.CLOUD_REPO_SETTINGS)

    # A patcher of its own: undoing the test's would take the private home and anchor of every test (tests/conftest.py) with it.
    with pytest.MonkeyPatch.context() as own:
        def updated(asked: tuple[str, ...]) -> None:
            new = {name: known["push_protection"] for name in asked if name not in known}
            own.setattr(parse, "CLOUD_REPO_SETTINGS", known | new)
            own.setattr(parse, "CLOUD_REPO_LISTS", (tuple(known), asked), raising=False)
            own.setattr(parse, "cloud_repo_states", lambda held: real(held) | dict.fromkeys(new, "passed"))
            cloud.table.cache_clear()

        yield updated
    cloud.table.cache_clear()


def page() -> tuple[report._Chain, str]:
    vouched = list(records.open(ENGAGEMENT).vouched_records()[1])
    chain = report._Chain(audit.entries(ENGAGEMENT), bodies={entry["seq"]: body for entry, _data, body in vouched})
    return chain, text(report._cloud_reads(chain, vouched))


def test_one_repository_setting_more_stops_no_older_engagement_and_three_new_reads_judge_the_older_finding(update: Callable[[tuple[str, ...]], None]) -> None:
    """Failed before: an older record held "not the parser's six rows", so every command of its engagement stopped."""
    look("p1", repo(1, scanning=OFF), repo(2))
    fid = found("secret_scanning")["id"]
    update((*parse.CLOUD_REPO_SETTINGS, "signed_commits"))
    f = by_id(fid)
    assert (f["status"], findings.problems(f), findings.cloud_numbers(ENGAGEMENT, f)[1]) == ("candidate", [], [1])
    verdict(f, [look("v1", repo(1, scanning=OFF), repo(2)) for _ in range(3)])
    assert by_id(fid)["status"] == "verified"
    said = page()[1]
    assert (said.count(": 6 settings of each repository"), said.count(": 7 settings of each repository"), said.count("not on record")) == (1, 3, 0)


def test_a_repository_finding_of_a_setting_no_read_asks_for_says_so_and_what_the_last_read_of_it_said(update: Callable[[tuple[str, ...]], None]) -> None:
    look("p1", repo(1, scanning=OFF), repo(2))
    f = found("secret_scanning")
    asked = look("p2", repo(1), repo(2))
    update(tuple(name for name in parse.CLOUD_REPO_SETTINGS if name != "secret_scanning"))
    look("p3", repo(1, scanning=OFF), repo(2))
    chain, _said = page()
    assert by_id(f["id"])["status"] == "candidate" and len(by_id(f["id"])["sources"]) == 1
    assert findings.cloud_notes([f], chain.entries, chain.bodies) == {f["id"]: [findings.CLOUD_NEWEST_NONE.format(seq=asked["seq"]), findings.CLOUD_RETIRED]}
    six = text(report.cloud_section6(chain, [f], {}, "any")[0])
    assert findings.CLOUD_RETIRED in six and "has made no fresh read" not in six and "knight findings repositories" in six
