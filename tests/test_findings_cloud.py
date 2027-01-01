"""The cloud-audit lane's findings: what a read of an account becomes, and what knight verify does with it, in
the shape all four of M6's finding lanes share.

One bad setting of one listed account is one finding. What the provider did not say makes none and closes none, on any road below,
and every page says that seven settings were read and no repository. Every line is made up (tests/githuborg.py), and every record
is written as the run loop writes it, on a stand-in call: the gate's half of the lane, its reader and its credential are other
commits. Each test failed before: no lane read cloud_settings.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

import sealed
from githuborg import ANYONE, GOOD, HOST, SUBJECT, output, unsaid
from knight import approval, audit, cli, findings, parse, records, report, run, verifier
from knight.verify import cloud

ENGAGEMENT, ADDRESS = "lab-001", "192.0.2.10"
FACTOR = "two_factor_required"
BAD, HIDDEN = {"two_factor_requirement_enabled": False}, unsaid("two_factor_requirement_enabled")


@pytest.fixture(autouse=True)
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    return tmp_path / "home"


def look(run_id: str, change: dict[str, Any] | None = None, status: str = "done", login: str = SUBJECT, address: str | None = ADDRESS, **call: Any) -> dict[str, Any]:
    """One read's record and call entry, as the run loop writes them, for a good organization but for `change`; the entry. A read
    that is not done holds no rows."""
    sealed.key(ENGAGEMENT)
    named = {"engagement": ENGAGEMENT, "run_id": run_id, "lane": "cloud-audit", "tool": "github-org", "profile": "settings", "target": HOST, "inputs": {},
             "subject": login, "subject_kind": "cloud_subject", "resolved_address": address, **call}
    raw = output(login=login, **(change or {}))
    held = [{"target": HOST, **r} for r in parse.github_org_v1(raw)] if status == "done" else None
    run.write_record(run.Result(status, named, evidence_sha256=run.store_evidence(ENGAGEMENT, raw), cloud_settings=held), {"parser": "github_org_v1"})
    return [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call"][-1]


def only() -> dict[str, Any]:
    (f,) = findings.collect(ENGAGEMENT)
    return f


def by_id(fid: str) -> dict[str, Any]:
    return next(f for f in findings.collect(ENGAGEMENT) if f["id"] == fid)


def text(lines: list[Any]) -> str:
    return " ".join("".join(p if isinstance(p, str) else p.text for p in line.parts) for line in lines)


# --- a bad setting becomes a candidate -------------------------------------------------------------------------------------


def test_a_bad_setting_is_one_candidate_that_validates_and_that_the_judge_can_name() -> None:
    entry = look("p1", BAD)
    f = only()
    assert (f["lane"], f["status"], f["basis"], f["target"]) == ("cloud-audit", "candidate", "observed", HOST)
    assert f["standards"] == {"type": "cloud.account_setting", "provider": "github", "subject": SUBJECT, "setting": FACTOR, "severity": "critical"}
    assert f["severity"] == {"scale": "knight", "level": "critical"} and f["title"] == "Members need no second factor to sign in, so a stolen password is enough to act as one of them"
    assert f["location"] == {"url": "https://api.github.com/", "scheme": "https", "host": HOST, "port": 443, "path": "/", "path_truncated": False, "method": "GET", "param": None}
    assert f["found_by"] == {"lane": "cloud-audit", "tool": "github-org", "profile": "settings", "parser": "github_org_v1"}
    assert [s["chain_seq"] for s in f["sources"]] == [entry["seq"]] and (f["reproduce"], f["verification"]) == ({}, None)
    assert findings.problems(f) == []
    # A finding the judge cannot name would read inconclusive for ever, and nobody would be told.
    assert cloud.judge(f, [parse.github_org_v1(output(**BAD))] * 3, same_place=True).result == "reproduced"


def test_an_organization_with_everything_bad_is_seven_findings_and_each_validates() -> None:
    look("p1", {"two_factor_requirement_enabled": False, "default_repository_permission": "admin", **ANYONE, "members_can_delete_repositories": True, "is_verified": False,
                "default_workflow_permissions": "write", "can_approve_pull_request_reviews": True})
    found = findings.collect(ENGAGEMENT)
    assert [f["standards"]["setting"] for f in sorted(found, key=lambda f: list(parse.CLOUD_SETTINGS).index(f["standards"]["setting"]))] == list(parse.CLOUD_SETTINGS)
    assert len({f["id"] for f in found}) == 7 and all(findings.problems(f) == [] for f in found)


def test_the_same_setting_of_the_same_account_is_one_finding_however_often_it_is_read() -> None:
    first, second = look("p1", BAD), look("p2", BAD, subject=SUBJECT.upper())
    f = only()
    assert [s["chain_seq"] for s in f["sources"]] == [first["seq"], second["seq"]]


def test_a_cloud_id_hashes_its_lane_its_provider_its_account_its_setting_and_its_severity() -> None:
    parts = (ENGAGEMENT, "github", SUBJECT, "repository_creation", "high")
    others = [("lab-002", *parts[1:]), (parts[0], "gitlab", *parts[2:]), (*parts[:2], "other-lab", *parts[3:]), (*parts[:3], FACTOR, parts[4]), (*parts[:4], "low")]
    assert len({findings.cloud_finding_id(*p) for p in (parts, *others)}) == 6
    assert findings.cloud_finding_id(*parts) == findings.cloud_finding_id(ENGAGEMENT, "github", SUBJECT.upper(), *parts[3:])


def test_what_is_good_not_said_or_read_by_a_call_that_failed_makes_no_candidate() -> None:
    look("p1")
    look("p2", unsaid(*GOOD))
    look("p3", BAD, status="failed")
    assert findings.collect(ENGAGEMENT) == []


@pytest.mark.parametrize("call", [{"subject": None}, {"subject": "a/b"}, {"subject_kind": "domain"}, {"subject": "other-lab"}], ids=["none", "no account", "another kind", "another account"])
def test_a_record_that_does_not_say_whose_account_it_read_is_refused_by_name(call: dict[str, Any]) -> None:
    look("p1", BAD, **call)
    with pytest.raises(findings.FindingError, match="does not say which cloud account its call read|about another cloud account than its call's"):
        findings.collect(ENGAGEMENT)


def test_no_finding_and_no_listing_holds_a_value_or_a_hash_of_the_accounts_name() -> None:
    look("p1", {"default_repository_permission": "admin"})
    f = only()
    listed = " ".join(findings.LANES["cloud-audit"].listing(f))
    assert parse.cloud_name_sha256(SUBJECT) not in json.dumps(f) + listed and "admin" not in json.dumps(f) + listed
    assert f"github account {SUBJECT}, setting default_repository_permission  severity high  one of 7 settings of the organization, no repository was read  seen in 1 record" in listed


# --- the document's own rules ----------------------------------------------------------------------------------------------


def verified_by_hand(f: dict[str, Any], named: int = 3, result: str = "reproduced", status: str = "verified") -> dict[str, Any]:
    calls = [{"chain_seq": 100 + n, "run_id": "v1", "evidence_sha256": str(n) * 64, "resolved_address": ADDRESS} for n in range(3)]
    end = {k: calls[-1][k] for k in ("chain_seq", "run_id", "evidence_sha256")}
    return {**copy.deepcopy(f), "status": status,
            "reproduce": {"lane": "cloud-audit", "tool": "github-org", "profile": "settings", **end, "replays": calls, "named": named, "criteria_sha256": "a" * 64},
            "verification": {"result": result, "by": dict(findings.VERIFIER), "time": "2026-12-25T00:00:00Z", "chain_seq": 110, "evidence_sha256": "2" * 64, "reason": cloud.REPRODUCED}}


BROKEN = {
    "a severity the setting never has": lambda f: (f["standards"].update(severity="low"), f["severity"].update(level="low")),
    "two severities": lambda f: f["severity"].update(level="low"),
    "a setting nobody has read": lambda f: f["standards"].update(setting="branch_protection"),
    "another setting under the same id": lambda f: f["standards"].update(setting="verified_domain", severity="medium"),
    "another account under the same id": lambda f: f["standards"].update(subject="other-lab"),
    "the greater wrong's title on the lesser": lambda f: f.update(title=parse.CLOUD_SETTINGS["repository_creation"].bad[1]),
    "a title of its own": lambda f: f.update(title="everything is open"),
    "a value the provider sent": lambda f: f["standards"].update(value="admin"),
    "a tool that finds no cloud finding": lambda f: f["found_by"].update(tool="prowler"),
    "another parser": lambda f: f["found_by"].update(parser="nuclei_jsonl_v1"),
    "a path": lambda f: f["location"].update(path="/repos", url="https://api.github.com/repos"),
    "another port": lambda f: f["location"].update(port=8443, url="https://api.github.com:8443/"),
    "a url that is not its location's": lambda f: f["location"].update(url="https://api.github.com/x"),
    "derived": lambda f: f.update(basis="derived"),
    "verified on two of three": lambda f: f["reproduce"].update(named=2),
    "dropped though one said it": lambda f: (f.update(status="dropped"), f["verification"].update(result="not_reproduced"), f["reproduce"].update(named=1)),
    "two fresh reads": lambda f: f["reproduce"].update(replays=f["reproduce"]["replays"][1:]),
    "fresh reads out of order": lambda f: f["reproduce"].update(replays=[f["reproduce"]["replays"][n] for n in (1, 0, 2)]),
    "a last read that is not the block's": lambda f: f["reproduce"].update(chain_seq=101),
    "a verdict before its last read": lambda f: f["verification"].update(chain_seq=102),
    "another read's evidence": lambda f: f["verification"].update(evidence_sha256="1" * 64),
    "a source after the first fresh read": lambda f: f["sources"].append({**f["sources"][0], "chain_seq": 105}),
    "no fresh reads": lambda f: f.update(reproduce={}),
}


@pytest.mark.parametrize("broken", BROKEN)
def test_a_document_that_breaks_a_rule_of_the_lane_is_named(broken: str) -> None:
    look("p1", BAD)
    sound = verified_by_hand(only())
    assert findings.problems(sound) == [] == findings.problems(verified_by_hand(only(), 0, "not_reproduced", "dropped"))
    BROKEN[broken](sound)
    assert findings.problems(sound), broken


# --- three fresh reads and the verdict -----------------------------------------------------------------------------------------


def verdict(f: dict[str, Any], fresh: list[dict[str, Any]], kind: str | None = None, **change: Any) -> dict[str, Any]:
    """The verdict entry knight verify writes for `f` on the call entries `fresh`, but for what `change` states."""
    got = findings._cloud_judge(f, [records.open(ENGAGEMENT).read_record(e["data"]) for e in fresh])
    end = fresh[-1]["data"]
    data = {"finding": f["id"], "replay_entry": fresh[-1]["seq"], "run_id": end["run_id"], "record": end["record"], "record_sha256": end["record_sha256"],
            "evidence_sha256": end["evidence_sha256"], "source_entries": [s["chain_seq"] for s in f["sources"]], "named": got.named, "result": got.result,
            "reason": got.reason, "table_sha256": cloud.table().sha256, "by": dict(findings.VERIFIER), "replay_entries": [e["seq"] for e in fresh], **change}
    kinds = {result: name for name, result in findings.VERDICTS.items()}
    return audit.append(ENGAGEMENT, kind or kinds[data["result"]], data)


def test_three_fresh_reads_that_say_it_again_verify_it_and_are_its_sources_too() -> None:
    look("p1", BAD)
    f = only()
    fresh = [look("v1", BAD) for _ in range(3)]
    entry = verdict(f, fresh)
    got = by_id(f["id"])
    assert got["status"] == "verified" and findings.problems(got) == []
    assert [r["chain_seq"] for r in got["reproduce"]["replays"]] == [e["seq"] for e in fresh] == findings.LANES["cloud-audit"].replay_seqs(got, "any")
    assert (got["verification"]["result"], got["verification"]["chain_seq"], got["verification"]["reason"]) == ("reproduced", entry["seq"], cloud.REPRODUCED)
    assert "3 of 3 fresh reads said it again" in findings.LANES["cloud-audit"].listing(got)[2]


def test_three_fresh_reads_that_say_it_is_mended_drop_it_and_a_later_read_brings_it_back() -> None:
    look("p1", BAD)
    f = only()
    verdict(f, [look("v1") for _ in range(3)])
    got = by_id(f["id"])
    assert (got["status"], got["verification"]["result"], got["reproduce"]["named"]) == ("dropped", "not_reproduced", 0) and findings.problems(got) == []
    look("p2", BAD)
    assert by_id(f["id"])["status"] == "candidate"


@pytest.mark.parametrize("at", [0, 1, 2])
def test_nothing_is_dropped_while_a_read_did_not_say(at: int) -> None:
    """A token that lost the right to see the setting has not mended it."""
    look("p1", BAD)
    f = only()
    entry = verdict(f, [look("v1", HIDDEN if n == at else None) for n in range(3)])
    assert (entry["kind"], entry["data"]["reason"]) == ("finding_replay_inconclusive", cloud.UNREAD)
    assert (by_id(f["id"])["status"], by_id(f["id"])["reproduce"]) == ("candidate", {})


@pytest.mark.parametrize(("seen", "asked"), [(ADDRESS, "192.0.2.11"), ("2001:db8::5", ADDRESS), (ADDRESS, None), (None, ADDRESS)])
def test_three_reads_of_the_same_account_drop_it_whatever_address_answered(seen: str | None, asked: str | None) -> None:
    """The provider's one name leads to many machines, and the reply is about the account."""
    look("p1", BAD, address=seen)
    f = only()
    verdict(f, [look("v1", address=asked) for _ in range(3)])
    got = by_id(f["id"])
    assert (got["status"], got["verification"]["reason"]) == ("dropped", cloud.GONE) and findings.problems(got) == []


def test_reads_that_are_not_known_to_be_of_the_account_judge_nothing() -> None:
    look("p1", BAD)
    f = only()
    good = records.open(ENGAGEMENT).read_record(look("v1")["data"])
    assert findings._cloud_judge(f, [good] * 3).result == "not_reproduced"
    others = [{**good, "call": {**good["call"], **change}} for change in ({"subject": "other-lab"}, {"subject_kind": "domain"}, {"subject": None})]
    others += [{**good, "cloud_settings": [{**r, **change} for r in good["cloud_settings"]]} for change in ({"host": "github.com"}, {"owner": parse.cloud_name_sha256("other-lab")})]
    for other in others:
        v = findings._cloud_judge(f, [good, other, good])
        assert (v.result, v.reason) == ("inconclusive", cloud.ELSEWHERE)


PUBLIC, PRIVATE = {**ANYONE, "members_can_create_private_repositories": True}, {"members_can_create_repositories": True, "members_can_create_private_repositories": True}


def test_a_half_mended_setting_closes_the_greater_finding_and_the_lesser_one_stands_beside_it() -> None:
    """Through the record, the verdict, the chain, the listing and the page: one of the two is open and says
    what is open, the other is dropped and says what is mended. A later read that finds it bad again brings the greater one back."""
    look("p1", PUBLIC)
    f = only()
    assert (f["severity"]["level"], f["title"]) == ("high", "Members who are no owners may create public repositories")
    verdict(f, [look("v1", PRIVATE) for _ in range(3)])
    greater, (lesser,) = by_id(f["id"]), [g for g in findings.collect(ENGAGEMENT) if g["id"] != f["id"]]
    assert (greater["status"], greater["verification"]["reason"], findings.problems(greater)) == ("dropped", cloud.HALF, [])
    assert (lesser["status"], lesser["severity"]["level"], lesser["title"]) == ("candidate", "low", "Members who are no owners may create private or internal repositories")
    assert findings.LANES["cloud-audit"].listing(greater)[2].endswith("; what it says is mended, and the setting is still bad in a lesser way, which is a finding of its own")
    page = text(report.cloud_section6(report._Chain(audit.entries(ENGAGEMENT)), [greater, lesser], {}, "any")[0])
    assert "Dropped: finding " + greater["id"] in page and "what it says is mended, and the setting is still bad in a lesser way" in page and "Not verified: finding " + lesser["id"] in page
    look("p2", PUBLIC)
    assert by_id(f["id"])["status"] == "candidate"


def test_a_setting_that_got_worse_leaves_the_lesser_finding_open_beside_the_greater() -> None:
    look("p1", PRIVATE)
    f = only()
    entry = verdict(f, [look("v1", PUBLIC) for _ in range(3)])
    assert (entry["kind"], entry["data"]["reason"]) == ("finding_replay_inconclusive", cloud.WORSE)
    assert sorted((g["severity"]["level"], g["status"]) for g in findings.collect(ENGAGEMENT)) == [("high", "candidate"), ("low", "candidate")]


def test_an_inconclusive_verdict_on_a_read_that_failed_or_never_ran_moves_nothing_and_stops_no_listing() -> None:
    look("p1", BAD)
    f = only()
    done, failed = look("v1"), look("v1", status="failed")
    held = {"result": "inconclusive", "named": None, "reason": "fresh read 2 of 3 was failed"}
    data = {"finding": f["id"], "source_entries": [f["sources"][0]["chain_seq"]], "table_sha256": cloud.table().sha256, "by": dict(findings.VERIFIER), **held}
    for ref, refs in ((failed["seq"], [done["seq"], failed["seq"]]), (failed["seq"], [failed["seq"]]), (None, [])):
        audit.append(ENGAGEMENT, "finding_replay_inconclusive", {**data, "replay_entry": ref, "replay_entries": refs})
    assert by_id(f["id"])["status"] == "candidate"


FORGED = {
    "a reproduced verdict nobody bears out": lambda e: {"result": "reproduced", "reason": cloud.REPRODUCED, "named": 3},
    "another count": lambda e: {"named": 2},
    "another reason": lambda e: {"reason": "looked at by hand"},
    "a table that is no hash": lambda e: {"table_sha256": "today's"},
    "two reads": lambda e: {"replay_entries": e[1:]},
    "a read twice": lambda e: {"replay_entries": [e[1], e[1], e[2]]},
    "reads out of order": lambda e: {"replay_entries": [e[1], e[0], e[2]]},
    "another last read": lambda e: {"replay_entry": e[1]},
    "another record": lambda e: {"record_sha256": "0" * 64},
    "somebody else's word": lambda e: {"by": {"kind": "tester", "name": "somebody"}},
    "no source": lambda e: {"source_entries": []},
    "no list of reads": lambda e: {"replay_entries": None},
}


@pytest.mark.parametrize("forged", FORGED)
def test_a_verdict_that_does_not_hold_when_judged_again_stops_the_listing(forged: str) -> None:
    look("p1", BAD)
    f = only()
    fresh = [look("v1") for _ in range(3)]
    entry = verdict(f, fresh, **FORGED[forged]([e["seq"] for e in fresh]))
    with pytest.raises(findings.FindingError) as raised:
        findings.collect(ENGAGEMENT)
    assert str(raised.value).startswith(f"audit entry {entry['seq']}, a {entry['kind']} verdict for finding {f['id']},"), raised.value


def test_a_verdict_made_by_another_table_moves_nothing_and_locks_nothing() -> None:
    look("p1", BAD)
    f = only()
    verdict(f, [look("v1") for _ in range(3)], table_sha256="0" * 64)
    assert by_id(f["id"])["status"] == "candidate"


@pytest.fixture
def new_table(monkeypatch: pytest.MonkeyPatch) -> Callable[[], None]:
    """Called, it changes the hash of today's table and nothing these findings rest on, as an update of Knight would."""
    today = cloud.table()
    return lambda: monkeypatch.setattr(cloud, "table", lambda: today._replace(sha256="e" * 64))


def verify_again(run_id: str, change: dict[str, Any] | None, public_key: Path | None = None) -> verifier.Outcome:
    """What knight verify does for the one finding `only` named first: its plan, three fresh reads, and its own verdict."""
    groups, skipped = verifier.plan(ENGAGEMENT, public_key=public_key)
    assert skipped == []
    (group,) = groups
    names = [look(run_id, change)["data"]["record"] for _ in range(3)]
    _head, vouched = records.open(ENGAGEMENT).vouched_records(statuses=("done", "failed"), run_id=run_id)
    results = [run.Result("done", {}, record=Path(name)) for name in names]
    (out,) = verifier._judge_group(ENGAGEMENT, group, results, verifier._calls(ENGAGEMENT, run_id), {data["record"]: body for _entry, data, body in vouched}, public_key)
    return out


@pytest.mark.parametrize(("change", "moved"), [(BAD, "verified"), (None, "dropped")], ids=["verified", "dropped"])
def test_knight_verify_writes_a_new_verdict_over_one_another_table_made(new_table: Callable[[], None], change: dict[str, Any] | None, moved: str) -> None:
    """Failed before: the verdict that moves nothing barred every later one ("was already moved by audit entry N"),
    so the finding stayed a candidate for good, and each try cost three signed reads."""
    look("p1", BAD)
    fid = only()["id"]
    old = verify_again("v1", change)
    assert old.entry is not None and by_id(fid)["status"] == moved
    new_table()
    assert (by_id(fid)["status"], findings.cloud_old_table(by_id(fid), audit.entries(ENGAGEMENT))) == ("candidate", findings.CLOUD_OLD_TABLE.format(seq=old.entry["seq"]))
    again = verify_again("v2", change)
    got = by_id(fid)
    assert again.entry is not None, again.reason
    assert (got["status"], got["verification"]["chain_seq"], got["reproduce"]["criteria_sha256"]) == (moved, again.entry["seq"], "e" * 64)
    assert findings.cloud_old_table(got, audit.entries(ENGAGEMENT)) is None and findings.problems(got) == []


def test_a_verified_cloud_finding_another_table_made_a_candidate_is_said_once_and_ends_knight_ci_red(new_table: Callable[[], None], capsys: pytest.CaptureFixture[str]) -> None:
    """Failed before: the lane stood outside findings.TABLE_LANES, so `knight findings
    --status verified` said nothing of it and knight ci read the change of the rules as a finding nobody ever verified."""
    look("p1", BAD)
    fid = only()["id"]
    assert verify_again("v1", BAD).entry is not None and by_id(fid)["status"] == "verified"
    new_table()
    f = by_id(fid)
    said = findings.outdated(f, findings.lifecycle(ENGAGEMENT)[fid])
    assert said is not None and said == findings.cloud_old_table(f, audit.entries(ENGAGEMENT)) and findings.old_verified(f, findings.lifecycle(ENGAGEMENT)[fid])
    for argv, listed in (([], True), (["--status", "verified"], False)):
        assert cli.main(["findings", ENGAGEMENT, *argv]) == (0 if listed else 1)
        out, err = capsys.readouterr()
        assert (out.count(said), err.count(said)) == ((1, 0) if listed else (0, 1)), argv


def test_an_older_verdict_that_settled_nothing_does_not_stand_in_for_the_one_before_it(new_table: Callable[[], None]) -> None:
    """The way is open over the newest older verdict that would have moved the finding, whatever inconclusive one came after it."""
    look("p1", BAD)
    fid = only()["id"]
    verify_again("v1", BAD)
    verdict(only(), [look("v2", HIDDEN) for _ in range(3)])
    new_table()
    assert by_id(fid)["status"] == "candidate"
    out = verify_again("v3", BAD)
    assert out.entry is not None, out.reason
    assert by_id(fid)["status"] == "verified"


@pytest.mark.parametrize("since", ["a signed rejection", "another shell's verdict"])
def test_what_moved_the_finding_since_the_listing_still_bars_the_new_verdict(new_table: Callable[[], None], tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                                             since: str) -> None:
    """The wall beside the way: knight verify writes over that one entry, and over nothing that came after it."""
    from test_run import _jwt_scope

    verified, public = _jwt_scope(tmp_path, "close")
    look("p1", BAD)
    f = only()
    verify_again("v1", BAD, public)
    new_table()
    real, landed = verifier._listed, []

    def then_moved(*args: Any, **named: Any) -> Any:
        listed = real(*args, **named)
        if since == "a signed rejection":
            landed.append(findings.reject(ENGAGEMENT, f["id"], "the owner accepts it", "operator-1", tmp_path / "close.key", public, verified_scope=verified))
        else:
            calls = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call"][-3:]
            landed.append(verdict(f, calls, source_entries=[s["chain_seq"] for s in by_id(f["id"])["sources"] if s["chain_seq"] < calls[0]["seq"]]))
        return listed

    monkeypatch.setattr(verifier, "_listed", then_moved)
    out = verify_again("v2", BAD, public)
    (entry,) = landed
    assert (out.entry, out.reason) == (None, f"finding {f['id']} was already moved by audit entry {entry['seq']}, so no second verdict is written")
    (got,) = findings.collect(ENGAGEMENT, public_key=public)
    assert (got["status"], got["verification"]["chain_seq"]) == ("dropped" if since == "a signed rejection" else "verified", entry["seq"])


def test_a_drop_forged_over_a_read_that_did_not_say_stops_the_listing() -> None:
    look("p1", BAD)
    f = only()
    verdict(f, [look("v1"), look("v1"), look("v1", HIDDEN)], "finding_dropped", result="not_reproduced", reason=cloud.GONE, named=0)
    with pytest.raises(findings.FindingError, match="does not hold when its fresh reads are judged again"):
        findings.collect(ENGAGEMENT)


def test_a_verdict_may_not_rest_on_a_read_of_another_account() -> None:
    """The provider's host is one for all of them, so the chain entry alone cannot tell: the record does."""
    look("p1", BAD)
    f = only()
    verdict(f, [look("v1"), look("v1"), look("v1", login="other-lab")], "finding_dropped", result="not_reproduced", reason=cloud.GONE, named=0)
    with pytest.raises(findings.FindingError, match="a read of another account than the finding's"):
        findings.collect(ENGAGEMENT)


def test_a_verdict_a_report_overtook_is_stale_and_not_forged() -> None:
    look("p1", BAD)
    f = only()
    fresh = [look("v1") for _ in range(3)]
    look("p2", BAD)
    verdict(f, fresh)
    assert by_id(f["id"])["status"] == "candidate"


def test_a_later_read_of_another_account_reports_nothing_and_one_nobody_can_read_counts() -> None:
    look("p1", BAD)
    f = only()
    row, first = findings.LANES["cloud-audit"], f["sources"][0]["chain_seq"]
    other = look("p2", login="other-lab")
    entries, read = audit.entries(ENGAGEMENT), records.open(ENGAGEMENT).read_record
    assert row.reported_after(f, first, entries, read) is None
    assert row.reported_after(f, first, entries) == other["seq"] == row.reported_after(f, first, entries, lambda data: {})


# --- knight verify's own calls ------------------------------------------------------------------------------------------------


def test_three_signed_reads_name_the_account_and_judge_every_finding_of_it() -> None:
    look("p1", {**BAD, "is_verified": False})
    look("p2", BAD, login="other-lab")
    groups, skipped = verifier.plan(ENGAGEMENT)
    assert skipped == [] and sorted(len(g.findings) for g in groups) == [1, 2]
    for group in groups:
        subject = group.findings[0]["standards"]["subject"]
        assert group.signed_only and group.signs == (1, 2, 3) and len(group.names()) == 3
        assert group.calls(ENGAGEMENT, "v1") == [{"engagement": ENGAGEMENT, "run_id": "v1", "lane": "cloud-audit", "tool": "github-org", "profile": "settings", "target": HOST,
                                                  "inputs": {}, "subject": subject, "subject_kind": "cloud_subject"}] * 3
    assert {g.findings[0]["standards"]["subject"] for g in groups} == {SUBJECT, "other-lab"}


def test_a_group_with_no_approvals_is_told_that_each_of_its_three_reads_needs_one() -> None:
    """It was told to sign the capture lane's one capture call."""
    look("p1", BAD)
    groups, skipped = verifier.plan(ENGAGEMENT)
    assert verifier._signed(groups, skipped, None) == []
    ((_f, why),) = skipped
    assert why == ("found by github-org/settings, whose fresh looks each read the account with a test account's credential, so it needs a signed approval for each of its "
                   f"three replay calls; they run one after another, so sign each with --ttl {approval.TTL_MAX_MINUTES} and check one organization at a "
                   "time (one knight verify run, with --finding once for each finding of that organization)") and why.code == verifier.SKIP_NEEDS_APPROVAL


def test_the_call_files_of_an_accounts_reads_are_written_with_the_time_their_approvals_need(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                                                            capsys: pytest.CaptureFixture[str]) -> None:
    """Whoever goes straight to --emit-calls read --ttl nowhere before the first call was signed for the usual ten minutes, and the
    third read was then refused. The gate's half of the lane stands in: the scope is a stand-in and so is the dry run."""
    monkeypatch.setattr(cli, "_verify_expected", lambda *a, **k: {"engagement": ENGAGEMENT})
    monkeypatch.setattr(run, "execute", lambda c, *a, **k: run.Result("dry_run", dict(c, args_sha256="e" * 64)))
    asked = ["verify", ENGAGEMENT, "--scope", str(tmp_path / "lab.yaml"), "--pub", str(tmp_path / "op.pub"), "--run-id", "v1", "--emit-calls"]
    look("p1")
    assert cli.main([*asked, str(tmp_path / "none")]) == 0
    assert "--ttl" not in capsys.readouterr().out
    look("p2", BAD)
    assert cli.main([*asked, str(tmp_path / "calls")]) == 0
    *wrote, said, sign = capsys.readouterr().out.splitlines()
    assert len(wrote) == 3 == len(list((tmp_path / "calls").iterdir())) and all(line.startswith("wrote ") for line in wrote)
    assert said == f"3 of them read an account with a test account's credential; {verifier.SIGN_READS}" and f"--ttl {approval.TTL_MAX_MINUTES} " in said
    assert sign.startswith("sign each with knight approve --call")


def test_no_other_lanes_call_names_anything_new() -> None:
    parts = {name: row.verify for name, row in findings.LANES.items()}
    assert [name for name, part in parts.items() if part is not None and part.names is not None] == ["cloud-audit"]


# --- the report's lines -------------------------------------------------------------------------------------------------------


def test_version_18_is_the_first_to_read_a_cloud_finding_and_one_that_left_it_out_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    look("p1")
    assert report.unprinted(ENGAGEMENT, report.RENDERER) is None
    look("p2", BAD)
    assert report.unprinted(ENGAGEMENT, report.RENDERER) is None
    # A renderer that left the lane out would be refused, and the refusal names the lane.
    with monkeypatch.context() as patch:
        patch.setattr(report, "NO_LATER_LANES", report.RENDERERS)
        said = report.unprinted(ENGAGEMENT, report.RENDERER)
    assert said is not None and "of lane cloud-audit, which this version of Knight does not print" in said
    assert len(findings.collect(ENGAGEMENT)) == 1
    for renderer in report.RENDERERS:
        assert len(findings.collect(ENGAGEMENT, without=report.left_out(renderer))) == (renderer in ("knight.report/19", "knight.report/20")), renderer


def test_the_lanes_lines_say_the_setting_its_source_and_that_no_repository_was_read() -> None:
    look("p1", BAD)
    f = only()
    chain = report._Chain(audit.entries(ENGAGEMENT))
    six = text(report.cloud_section6(chain, [f], {}, "any")[0])
    assert "Not verified:" in six and "has made no fresh read of the account for it" in six
    assert f"github account {SUBJECT}, setting {FACTOR}, severity critical in Knight's own table" in text(report.cloud_section10(chain, f, "any"))
    verdict(f, [look("v1", BAD) for _ in range(3)])
    got, chain = by_id(f["id"]), report._Chain(audit.entries(ENGAGEMENT))
    four = text(report.cloud_section4(chain, got, {}, "any"))
    assert "in 3 of the 3 fresh reads the provider said it again. One reader asked, each time: no second tool did." in four and all(f"Fresh read {n} of 3" in four for n in (1, 2, 3))
    assert f"What the setting is: {parse.CLOUD_SETTINGS[FACTOR].source}. This read asks for 7 settings of the organization, no repository was read." in four
    assert "the provider's own reply to Knight's own reader" in four and parse.cloud_name_sha256(SUBJECT) not in four + six


def test_a_dropped_one_says_what_was_said_and_a_rejections_reason_stands_in_a_line_the_shareable_copy_never_holds(monkeypatch: pytest.MonkeyPatch) -> None:
    look("p1", BAD)
    f = only()
    verdict(f, [look("v1") for _ in range(3)])
    chain = report._Chain(audit.entries(ENGAGEMENT))
    assert "in each fresh read the provider said plainly that the setting is mended" in text(report.cloud_section6(chain, [by_id(f["id"])], {}, "any")[0])
    typed = {"seq": f["sources"][0]["chain_seq"], "data": {"reason": "asked jane@corp.example"}}
    monkeypatch.setattr(findings, "standing_no", lambda f, entries, aside: typed)
    lines, _hash = report.cloud_section6(chain, [{**f, "status": "dropped"}], {}, "any")
    held = [line for line in lines if "jane@corp.example" in text([line])]
    assert len(lines) == 2 and len(held) == 1 and held[0].full_only


def sevens() -> str:
    _head, vouched = records.open(ENGAGEMENT).vouched_records()
    return text(report._cloud_reads(report._Chain(audit.entries(ENGAGEMENT)), list(vouched)))


def test_section_7_says_of_every_read_what_was_looked_at_and_what_was_not_said() -> None:
    """7 settings of the organization, no repository was read. A good account gets the line too."""
    look("p1")
    said = sevens()
    assert f"account {SUBJECT}: 7 settings of the organization, no repository was read. The provider spoke of 7 of them." in said and "did not say" not in said
    assert not [word for word in ("clean", "safe", "not vulnerable", "no weakness") if word in said]


def test_section_7_names_each_setting_the_provider_left_out() -> None:
    look("p1", unsaid("two_factor_requirement_enabled", "default_workflow_permissions"))
    assert ("The provider spoke of 5 of them. It did not say, and so neither good nor bad: two_factor_required, workflow_token_permission. A provider leaves out what a "
            "token may not see.") in sevens()


def test_the_shareable_copy_learns_the_account_and_its_reader_from_the_calls_own_entry() -> None:
    """A refused call's subject stands in no scope and in no finding, and the reader's account in the
    scope alone: before, the shareable copy printed either wherever free text quoted it. Knight's own word for a subject that has
    no form of an id is no name, and is not learned."""
    named = look("p1", subject="acme-elsewhere", cloud_account="reader-seven")["data"]
    assert (named["subject"], named["cloud_account"]) == ("acme-elsewhere", "reader-seven")
    withheld = look("p2", subject="=not an id", cloud_account="reader-seven")["data"]
    assert withheld["subject"] == run.CLOUD_SUBJECT_NO_ID
    for renderer in report.RENDERERS:
        learned = {(v.text, v.kind) for v in report._hidden(audit.entries(ENGAGEMENT), {}, [], renderer)}
        assert {("acme-elsewhere", "host"), ("reader-seven", "param")} <= learned and run.CLOUD_SUBJECT_NO_ID not in {text for text, _kind in learned}


def test_the_shareable_copy_gets_no_hash_of_the_lanes_evidence_to_try_values_on() -> None:
    """The evidence is the account's name and ten values of a few words each: whoever knows the name could try them all."""
    entry = look("p1", BAD)
    entries = audit.entries(ENGAGEMENT)
    for renderer in (report.RENDERER, "a renderer that prints every lane"):
        assert entry["data"]["evidence_sha256"] in [v.text for v in report._public_hashes(entries, [], renderer)]


def test_limitations_says_what_the_cloud_lane_does_not_read_and_cannot_say() -> None:
    lines = (Path(__file__).resolve().parents[1] / "docs/engineering/known-gaps.md").read_text(encoding="utf-8").splitlines()
    rows = {line.split(" | ")[0].removeprefix("| "): line for line in lines if line.startswith("| ")}
    for gap, phrases in {
            "The cloud lane reads 7 settings of an organization and 6 of its repositories": ("no repository was read", "secret scanning", "Section 7 says", "`proposed`"),
            "No cloud provider has answered yet": ("made up lines", "made up tokens", "a false critical one", "One read of a real account"),
            "What a cloud provider does not say is neither good nor bad": ("`unsaid`", "408", "429", "a 403", "fails the whole call", "it closes none"),
            "A cloud finding is dropped when three fresh reads each say plainly that the setting is mended": (
                "the checked certificate", "leads to many machines", "no second tool looks", "mended in half", "the lesser one stands beside it", "no later call brings back a finding a person rejected"),
            "A report an older Knight wrote leaves five lanes out": ("`knight ci`", "`report.unprinted`", "rather than leave it out in silence")}.items():
        assert rows[gap].count(" | ") == 2 and not [p for p in phrases if p not in rows[gap]], gap


# --- another list of settings --------------------------------------------
NEW = "members_may_fork"


@pytest.fixture
def update() -> Iterator[Callable[..., None]]:
    """Called, it is the next version of Knight, which asks for `asked` and gives the settings `rows`: a new one passes in every reply."""
    real, known = parse.cloud_states, dict(parse.CLOUD_SETTINGS)

    # A patcher of its own: undoing the test's would take the private home and anchor of every test (tests/conftest.py) with it.
    with pytest.MonkeyPatch.context() as own:
        def updated(asked: tuple[str, ...], **rows: parse.CloudSetting) -> None:
            own.setattr(parse, "CLOUD_SETTINGS", known | rows)
            own.setattr(parse, "CLOUD_LISTS", (tuple(known), asked), raising=False)
            own.setattr(parse, "cloud_states", lambda org, workflow: real(org, workflow) | {name: ("passed", None) for name in rows if name not in known})
            cloud.table.cache_clear()

        yield updated
    cloud.table.cache_clear()


def one_more(update: Callable[..., None]) -> None:
    update((*parse.CLOUD_SETTINGS, NEW), **{NEW: parse.CloudSetting(("low",), ("Members may fork private repositories",), "GitHub's REST reference, Get an organization: x")})


@pytest.mark.parametrize("before", ["a candidate", "a verified finding", "a dropped finding"])
def test_one_setting_more_stops_no_older_engagement_and_the_finding_stands(update: Callable[..., None], before: str) -> None:
    """Failed before: an older record held "not the parser's seven rows", so every command of its engagement stopped."""
    first = look("p1", BAD)
    fid = only()["id"]
    if before != "a candidate":
        verify_again("v1", BAD if before == "a verified finding" else None)
        assert by_id(fid)["status"] == before.split()[1]
    one_more(update)
    f = by_id(fid)
    assert (f["status"], f["sources"][0]["chain_seq"], f["verification"], findings.problems(f)) == ("candidate", first["seq"], None, [])
    old = findings.cloud_old_table(f, audit.entries(ENGAGEMENT))
    assert old is None if before == "a candidate" else old is not None and old.endswith("moves nothing; verify the finding again")
    out = verify_again("v2", BAD)
    assert out.entry is not None, out.reason
    assert by_id(fid)["status"] == "verified"
    said = sevens()
    assert (said.count(": 7 settings of the organization"), said.count(": 8 settings of the organization")) == (1 if before == "a candidate" else 4, 3)


def test_a_new_output_with_a_setting_missing_is_still_refused(update: Callable[..., None]) -> None:
    look("p1", BAD)
    short = parse.github_org_v1(output(**BAD))
    one_more(update)
    result = run.Result("done", {"target": HOST})
    run._file_cloud(result, {}, short, "cloud_settings")
    assert (result.status, result.cloud_settings) == ("failed", None)
    assert cloud.judge(only(), [short] * 3, same_place=True).reason == cloud.SHAPE
    assert not findings._cloud_place(only(), {"cloud_settings": short, "call": {"subject": SUBJECT, "subject_kind": "cloud_subject"}})


@pytest.mark.parametrize("what", ["the setting", "its severity"])
def test_a_finding_of_what_no_read_asks_for_any_more_stays_listed_says_so_and_a_person_closes_it(update: Callable[..., None], what: str, monkeypatch: pytest.MonkeyPatch,
                                                                                               capsys: pytest.CaptureFixture[str]) -> None:
    """Failed before: a setting taken off the list stopped the engagement, and nothing said that no read could judge the finding."""
    look("p1", BAD)
    fid = only()["id"]
    old = verify_again("v1", BAD)
    assert old.entry is not None and by_id(fid)["status"] == "verified"
    row, rest = parse.CLOUD_SETTINGS[FACTOR], tuple(name for name in parse.CLOUD_SETTINGS if name != FACTOR)
    if what == "the setting":
        update(rest)
    else:
        update(tuple(parse.CLOUD_SETTINGS), **{FACTOR: row._replace(severities=("critical", "high"), bad=row.bad * 2, retired=("critical",))})
    later = look("p2", BAD)
    f = by_id(fid)
    assert f["status"] == "candidate" and later["seq"] not in [s["chain_seq"] for s in f["sources"]] and findings.problems(f) == []
    others = [g["standards"]["severity"] for g in findings.collect(ENGAGEMENT) if g["id"] != fid]
    assert others == ([] if what == "the setting" else ["high"])
    said = findings.cloud_old_table(f, audit.entries(ENGAGEMENT))
    assert said == findings.CLOUD_OLD_RETIRED.format(seq=old.entry["seq"]) and "a person closes it" in said and said.endswith(cloud.STAYS) and "verify the finding again" not in said
    assert "no longer asked for" in " ".join(findings.LANES["cloud-audit"].listing(f)) and "one of 7 settings" not in " ".join(findings.LANES["cloud-audit"].listing(f))
    groups, skipped = verifier.plan(ENGAGEMENT)
    assert fid not in {g["id"] for group in groups for g in group.findings} and [findings.CLOUD_RETIRED in why for g, why in skipped if g["id"] == fid] == [True]
    six = text(report.cloud_section6(report._Chain(audit.entries(ENGAGEMENT)), [f], {}, "any")[0])
    assert f"{said}." in six
    # One nobody ever judged says it too.
    fresh = {**f, "id": "F-" + "0" * 24}
    assert findings.cloud_old_table(fresh, audit.entries(ENGAGEMENT)) == findings.CLOUD_RETIRED
    assert cli.main(["findings", ENGAGEMENT]) == 0
    assert "a person closes it" in capsys.readouterr().out


def test_a_person_can_close_a_finding_no_read_can_judge(update: Callable[..., None], tmp_path: Path) -> None:
    from test_run import _jwt_scope

    verified, public = _jwt_scope(tmp_path, "close")
    look("p1", BAD)
    f = only()
    update(tuple(name for name in parse.CLOUD_SETTINGS if name != FACTOR))
    findings.reject(ENGAGEMENT, f["id"], "the owner accepts it", "operator-1", tmp_path / "close.key", public, verified_scope=verified)
    (got,) = findings.collect(ENGAGEMENT, public_key=public)
    assert got["status"] == "dropped" and findings.cloud_old_table(got, audit.entries(ENGAGEMENT)) is None


def test_limitations_says_what_a_change_of_the_list_does_to_older_findings() -> None:
    lines = (Path(__file__).resolve().parents[1] / "docs/engineering/known-gaps.md").read_text(encoding="utf-8").splitlines()
    (row,) = [line for line in lines if line.startswith("| A cloud finding is dropped when three fresh reads each say plainly that the setting is mended |")]
    for phrase in ("made by another table of rules", "by the list it was read with", "no longer asks for", "a person closes it"):
        assert phrase in row, phrase
