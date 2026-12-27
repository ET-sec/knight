"""A race's verdict: a finished race call files a finding of its own, and
`knight verify` judges it on its bursts' sealed records and sends nothing.

The burst's scan finding is another weakness, an SQL injection here, and neither one's verdict moves the other's. One won
burst verifies the race, whatever came after it. Three clean ones and no won one drop it, and the words are "not shown",
since a burst that is not won shows no more than that.

Every record is written by the run loop's own writer from a line the race parser takes, and the last test walks the road
as a person types it, from the scan to the verdict's last line.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

import sealed
import test_run as run_lab
from knight import audit, ci, cli, dispatch, findings, metrics, parse, records, run, verifier
from knight.verify import web
from opabin import needs_opa
from test_run import home, net_scope, verified  # noqa: F401  # fixtures
from test_upgrade import section_6, tiers

ENGAGEMENT, HOST = "lab-001", "juice-shop.lab.test"
COUPON, GIFT = "/api/coupons/redeem", "/api/gift-cards/redeem"
TITLE = "More uses of one action at once than it allows (race condition)"
SHA = "ab" * 32
WON, CLEAN, SPENT = (200, 200, 200, 409, 409), (200, 409, 409, 409, 409), (409, 409, 409, 409, 409)


@pytest.fixture(autouse=True)
def nothing_is_sent(monkeypatch):
    """No test here but the walk lets a call run: knight verify judges a race and sends nothing."""
    def refuse(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("knight verify made a call to judge a race")

    monkeypatch.setattr(dispatch, "execute_many", refuse)


def injection(path: str = COUPON, run_id: str = "scan-1") -> dict:
    """The candidate a finished API scan left: an SQL injection it saw with POST at `path`."""
    sealed.key(ENGAGEMENT)
    at = f"http://{HOST}:3000"
    alert = {"pluginid": "40018", "alertRef": "40018", "alert": "SQL Injection", "riskcode": "3", "confidence": "2", "cweid": "89", "wascid": "19",
             "desc": "<p>x</p>", "instances": [{"uri": at + path, "method": "POST", "param": "code", "attack": "'",
                                                "evidence": "HTTP/1.1 500 Internal Server Error", "otherinfo": ""}]}
    raw = json.dumps({"@programName": "ZAP", "@version": "2.17.0",
                      "site": [{"@name": at, "@host": HOST, "@port": "3000", "@ssl": "false", "alerts": [alert]}]}).encode()
    alerts = [{"target": HOST, **a} for a in parse.zap_json_v1(raw)]
    scanned = {**run_lab.API_SCAN, "inputs": {**run_lab.API_SCAN["inputs"], "port": 3000}, "run_id": run_id, "resolved_address": "172.18.0.2",
               "api_methods": "write"}
    run.write_record(run.Result("done", scanned, evidence_sha256=run.store_evidence(ENGAGEMENT, raw), alerts=alerts),
                     {"origin": {"scheme": "http", "port": 3000}})
    (f,) = [f for f in findings.collect(ENGAGEMENT) if f["location"]["path"] == path and f["found_by"]["tool"] == "zap"]
    return f


def lines(statuses: tuple[int, ...], uses: tuple[int | None, int | None] | None, sha256: str) -> bytes:
    """What the race tool prints for a burst whose copies got `statuses`, a 200 with the marker the lab's rows read."""
    took = base64.b64encode(b'{"redeemed": true}').decode()
    count = {} if uses is None else {"uses_before": uses[0], "uses_after": uses[1]}
    return b"".join(json.dumps({"send": n, "request_sha256": sha256, "status": status, "headers": [], "body_b64": took if status == 200 else "",
                                "body_truncated": False, "started": "2026-12-24T10:00:00.000000Z", **count}).encode() + b"\n"
                    for n, status in enumerate(statuses, 1))


def argv(path: str, copies: int, limit: int, method: str = "POST", uses: str | None = None) -> list[str]:
    """The words of the sealed command line a race record is read by, among some it is not. The read of the action's uses is the
    one the harness fills in from the table, unless `uses` names another."""
    uses = web.race_uses({"location": {"method": method, "path": path}}) if uses is None else uses
    return ["replay", "--address", "172.18.0.2", "--scheme", "http", "--port", "3000", "--method", method, "--path", path,
            "--sends", str(copies), "--state", "--burst", "--limit", str(limit), "--uses", uses]


def burst(f: dict, run_id: str, statuses: tuple[int, ...] = WON, *, limit: int = 1, uses: Any = "count", status: str = "done",
          line: list[str] | None = None, **call: Any) -> dict:
    """One race call's record as the run loop writes it, resending the request of finding `f`; returns its call entry. The
    action's own count grows by the copies that took a use, unless `uses` says otherwise."""
    if uses == "count":
        uses = (0, statuses.count(200))
    raw = lines(statuses, uses, SHA)
    path = f["location"]["path"]
    whole = {"engagement": ENGAGEMENT, "run_id": run_id, "lane": "web", "tool": "replay", "profile": "race", "target": HOST, "resolved_address": "172.18.0.2",
             "inputs": {"finding": f["id"], "port": 3000, "body": "cd" * 32},
             "replay_of": {"finding": f["id"], "tool": "zap", "profile": "api", "api_methods": "write", "request_sha256": SHA}, **call}
    run.write_record(run.Result(status, whole, evidence_sha256=run.store_evidence(ENGAGEMENT, raw), argv=argv(path, len(statuses), limit) if line is None else line,
                                responses=[{"target": HOST, **r} for r in parse.replay_burst_v1(raw)]), {"replay_of": whole["replay_of"]})
    return [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call"][-1]


def races() -> list[dict]:
    return [f for f in findings.collect(ENGAGEMENT) if findings.judged_kind(f) is findings.RACE_KIND]


def race() -> dict:
    (f,) = races()
    return f


def injected() -> str:
    """The scan's findings as `knight findings --json` gives them, to the byte."""
    return json.dumps([f for f in findings.collect(ENGAGEMENT) if f["found_by"]["tool"] == "zap"], sort_keys=True)


def verify(at: Any, run_id: str = "v1", **more: Any) -> verifier.Report:
    return verifier.verify(ENGAGEMENT, run_id, at[0], at[2], **more)


def said(at: Any, run_id: str = "v1", **more: Any) -> tuple[str, str]:
    (one,) = verify(at, run_id, **more).outcomes
    return one.result, one.reason


def verdicts() -> list[dict]:
    return [e for e in audit.entries(ENGAGEMENT) if e["kind"] in findings.VERDICTS]


# --- the finding -------------------------------------------------------------------------------------------------------


def test_a_finished_race_files_a_finding_of_its_own_and_leaves_the_injection_as_it_was(home):
    scan = injection()
    before = injected()
    entry = burst(scan, "r1")
    f = race()
    assert injected() == before and f["id"] != scan["id"]
    assert findings.problems(f) == []
    assert (f["schema"], f["lane"], f["status"], f["reproduce"], f["verification"]) == ("knight.finding/2", "web", "candidate", {}, None)
    assert f["title"] == TITLE == findings.RACE_TITLE
    assert f["location"] == {"url": f"http://{HOST}:3000{COUPON}", "scheme": "http", "host": HOST, "port": 3000, "path": COUPON, "path_truncated": False,
                             "method": "POST", "param": None}
    # It names the request it raced, the uses the call allowed and the scan's finding it came from.
    assert f["standards"] == {"type": "web.race_condition", "cwe": 362, "limit": 1, "scan_finding": scan["id"]}
    assert f["severity"] == {"scale": "race_condition", "taken": "above_the_limit"}
    assert f["found_by"] == {"lane": "web", "tool": "replay", "profile": "race", "parser": "replay_burst_v1"}
    (source,) = f["sources"]
    assert (source["chain_seq"], source["run_id"], source["record"], source["resolved_address"]) == (entry["seq"], "r1", entry["data"]["record"], "172.18.0.2")
    assert (f["evidence_excerpt"], f["attack"], f["basis"]) == (None, None, "observed")
    key = {"engagement": ENGAGEMENT, "target": HOST, "type": "web.race_condition", "scheme": "http", "port": 3000, "method": "POST", "path": COUPON, "limit": 1}
    assert f["id"] == "F-" + hashlib.sha256(json.dumps(key, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:24]


def test_a_later_burst_of_the_action_joins_the_finding_whatever_scan_finding_it_names_and_another_limit_is_another(home):
    scan = injection()
    burst(scan, "r1")
    other = dict(scan, id="F-" + "0" * 24)
    burst(other, "r2", CLEAN)
    f = race()
    assert [s["run_id"] for s in f["sources"]] == ["r1", "r2"] and f["standards"]["scan_finding"] == scan["id"]
    burst(scan, "r3", CLEAN, limit=3)
    assert sorted(g["standards"]["limit"] for g in races()) == [1, 3]


@pytest.mark.parametrize("change", [
    {"status": "failed"}, {"profile": "send"}, {"line": []}, {"line": argv(COUPON, 5, 5)}, {"line": argv(COUPON, 5, 1, "GET")},
    {"line": argv("//other.example/x", 5, 1)}, {"line": argv(COUPON, 11, 1)}, {"line": [*argv(COUPON, 5, 1), "--path", "/other"]},
    {"line": argv(COUPON, 5, 1)[:-6]}, {"inputs": {"finding": "F-" + "0" * 24, "port": 0}}, {"inputs": {"port": 3000, "scheme": "https"}},
    {"inputs": None}, {"replay_of": None}, {"replay_of": {"finding": "scan", "request_sha256": SHA}},
    {"replay_of": {"finding": "F-" + "0" * 24, "request_sha256": "no hash"}},
], ids=str)
def test_a_record_out_of_the_race_profiles_form_files_no_race(home, change):
    burst(injection(), "r1", **change)
    assert races() == []


def test_race_unread_names_why_a_record_files_no_race():
    call = {"tool": "replay", "profile": "race", "target": HOST, "inputs": {"port": 3000}, "replay_of": {"finding": "F-" + "0" * 24, "request_sha256": SHA}}
    body = {"status": "done", "call": call, "argv": argv(COUPON, 5, 1), "responses": [{"send": 1}]}
    assert findings.race_unread(body) is None
    assert findings.race_unread({**body, "status": "halted"}) == "call"
    assert findings.race_unread({**body, "call": {**call, "profile": "request"}}) == "call"
    assert findings.race_unread({**body, "argv": None}) == "place"
    for wrong in (None, [], {}, ["x"]):
        assert findings.race_unread({**body, "responses": wrong}) == "responses", wrong
    with pytest.raises(findings.FindingError, match="files no race condition finding"):
        findings.candidate_race(ENGAGEMENT, {**body, "argv": []}, {})
    assert findings._judge_burst({**body, "argv": []}) == ("inconclusive", "the race call's record is out of the profile's form")


def test_another_replays_replies_file_no_race(home):
    """The replay tool's request and active records hold the same field, and no row of theirs is a race."""
    scan = injection()
    raw = run_lab.replies(SHA)
    call = {"engagement": ENGAGEMENT, "run_id": "q1", "lane": "web", "tool": "replay", "profile": "request", "target": HOST, "resolved_address": "172.18.0.2",
            "inputs": {"finding": scan["id"], "scheme": "http", "port": 3000}}
    run.write_record(run.Result("done", call, evidence_sha256=run.store_evidence(ENGAGEMENT, raw), argv=argv(COUPON, 3, 1),
                                responses=[{"target": HOST, **r} for r in parse.replay_v1(raw)]), {})
    assert races() == []


# --- the verdict -------------------------------------------------------------------------------------------------------


def test_a_won_race_verifies_the_race_and_the_injections_own_verdict_is_the_same_to_the_byte(home, verified):
    entry = burst(injection(), "r1")
    before = injected()
    result, reason = said(verified)
    assert result == "reproduced"
    assert reason == ("1 of 1 burst won the race; in the last won one all 5 copies arrived and 3 succeeded, and the action's uses went from 0 to 3, "
                      "both more than the 1 use the action allows")
    f = race()
    assert f["status"] == "verified" and findings.problems(f) == [] and injected() == before
    (v,) = verdicts()
    assert v["kind"] == "finding_replayed" and v["data"]["finding"] == f["id"]
    assert v["data"]["race"] == f["reproduce"]["race"] == {"source_entry": entry["seq"], "bursts": [entry["seq"]], "clean_needed": 3, "criteria_sha256": web.race_table().sha256}
    assert (v["data"]["replay_entry"], "replay_entries" in v["data"], "severity" in v["data"]) == (None, False, False)
    assert v["data"]["evidence_sha256"] == entry["data"]["evidence_sha256"] == f["verification"]["evidence_sha256"]
    # A second knight verify finds no race left to judge.
    assert verify(verified, "v2").outcomes == [] and len(verdicts()) == 1


def test_three_clean_bursts_drop_the_race_alone_as_not_shown_and_fewer_leave_it(home, verified):
    scan = injection(GIFT)
    before = injected()
    for n in (1, 2):
        burst(scan, f"r{n}", CLEAN)
        result, reason = said(verified, f"v{n}")
        assert result == "inconclusive" and race()["status"] == "candidate"
        assert reason.startswith(f"not shown in {n} burst{'' if n == 1 else 's'}; 3 clean bursts, each on a use not yet spent, are needed before it is dropped; "
                                 "in the last all 5 copies arrived, 1 succeeded")
    burst(scan, "r3", CLEAN)
    result, reason = said(verified, "v3")
    assert result == "not_reproduced" and reason.startswith("not shown in 3 bursts; in the last all 5 copies arrived, 1 succeeded")
    f = race()
    assert f["status"] == "dropped" and findings.problems(f) == [] and len(f["reproduce"]["race"]["bursts"]) == 3
    # The scan's finding is a real injection all the same, and nothing moved it.
    assert injected() == before and json.loads(before)[0]["status"] == "candidate"


# Each read judges a verdict again, and the number stood in its words, so the day somebody changed it every chain
# with a drop, or with "3 clean bursts are needed", would have stopped listing. Failed before: the entry held no number.
def test_a_verdict_is_read_by_the_number_it_was_judged_by_when_another_is_in_force(home, verified, monkeypatch):
    coupon, gift = injection(COUPON), injection(GIFT, "scan-2")
    for n in range(3):
        burst(coupon, f"c{n}", CLEAN)
    burst(gift, "g0", CLEAN)
    verify(verified)
    before = json.dumps(races(), sort_keys=True)
    assert sorted(f["status"] for f in races()) == ["candidate", "dropped"]
    monkeypatch.setattr(findings, "RACE_CLEANS", (3, 5))
    assert json.dumps(races(), sort_keys=True) == before
    # A verdict written from now on counts to five, and says so.
    burst(gift, "g1", CLEAN)
    burst(gift, "g2", CLEAN)
    (one,) = verify(verified, "v2").outcomes
    assert one.result == "inconclusive" and one.reason.startswith("not shown in 3 bursts; 5 clean bursts, each on a use not yet spent, are needed")
    assert verdicts()[-1]["data"]["race"]["clean_needed"] == 5 and len(races()) == 2


@pytest.mark.parametrize("order", [(WON, CLEAN, SPENT), (CLEAN, SPENT, WON), (CLEAN, WON, CLEAN, CLEAN, CLEAN), (WON, SPENT)], ids=str)
def test_a_won_burst_verifies_whatever_came_after_it_and_every_burst_is_cited(home, verified, order):
    scan = injection()
    entries = [burst(scan, f"r{n}", statuses)["seq"] for n, statuses in enumerate(order)]
    result, reason = said(verified)
    assert result == "reproduced" and reason.startswith(f"1 of {len(order)} bursts won the race; in the last won one all 5 copies arrived and 3 succeeded")
    f = race()
    assert f["status"] == "verified" and findings.problems(f) == []
    assert f["reproduce"]["race"]["bursts"] == entries and f["reproduce"]["chain_seq"] == entries[order.index(WON)]
    assert f["reproduce"]["run_id"] == f"r{order.index(WON)}"


def test_bursts_that_show_nothing_count_neither_way(home, verified):
    scan = injection()
    for n in range(3):
        burst(scan, f"r{n}", SPENT)
    result, reason = said(verified)
    assert result == "inconclusive" and reason.startswith("nothing shown in 3 bursts: in the last all 5 copies arrived and none succeeded")
    burst(scan, "c1", CLEAN)
    burst(scan, "c2", CLEAN)
    burst(scan, "s4", SPENT)
    assert said(verified, "v2")[1].startswith("not shown in 2 bursts; ") and race()["status"] == "candidate"
    # The replies say a race and the action's own count does not: the judge backs neither.
    burst(scan, "x1", WON, uses=(0, 1))
    assert said(verified, "v3")[0] == "inconclusive"


@pytest.mark.parametrize("uses", ["none", '{"member":"uses","path":"/api/other"}'], ids=["no-read", "another-read"])
@pytest.mark.parametrize("statuses", [WON, CLEAN], ids=["won", "clean"])
def test_a_burst_signed_with_another_read_of_the_uses_than_the_tables_is_not_judged(home, verified, statuses, uses):
    # The table may name another read, or a first one, after a call was signed. Its counts would then be judged by a rule nobody signed.
    scan = injection()
    before = injected()
    for n in range(3):
        burst(scan, f"r{n}", statuses, line=argv(COUPON, 5, 1, uses=uses))
    result, reason = said(verified)
    assert result == "inconclusive" and reason.endswith(findings.RACE_USES_MOVED), reason
    assert race()["status"] == "candidate" and injected() == before
    # One burst signed with the table's own read is judged beside them.
    burst(scan, "r3", WON)
    result, reason = said(verified, "v2")
    assert result == "reproduced" and reason.startswith("1 of 4 bursts won the race; ") and race()["status"] == "verified"


@pytest.mark.parametrize(("statuses", "status"), [(WON, "verified"), (CLEAN, "dropped")], ids=["won", "clean"])
def test_a_verdict_stands_when_the_table_later_names_another_read_of_the_uses(home, verified, monkeypatch, statuses, status):
    # Failed before: the old bursts were held to the new row, so the verdict no longer came out as written and every listing of the
    # engagement ended there.
    scan = injection()
    for n in range(3):
        burst(scan, f"r{n}", statuses)
    said(verified)
    before = race()
    assert before["status"] == status
    today = web.race_table()
    moved = {name: {**row, "uses": {**row["uses"], "path": "/api/another"}} if row.get("uses") else row for name, row in today.rows.items()}
    monkeypatch.setattr(web, "race_table", lambda: today._replace(sha256="0" * 64, rows=moved))
    assert race() == before
    # A new verdict is judged by the row of its own day, which none of these bursts was signed under.
    tally = findings.race_tally(records.open(ENGAGEMENT), before, {e["seq"]: e for e in audit.entries(ENGAGEMENT)}, verdicts()[-1]["data"]["race"]["bursts"])
    assert tally.result == "inconclusive" and tally.reason.endswith(findings.RACE_USES_MOVED)


def test_a_clean_burst_that_allowed_more_uses_never_speaks_against_one_use(home, verified):
    scan = injection()
    for n in range(3):
        burst(scan, f"r{n}", WON, limit=4)
    burst(scan, "one", CLEAN)
    got = {o.finding: o.result for o in verify(verified).outcomes}
    by_limit = {f["standards"]["limit"]: f for f in races()}
    assert (got[by_limit[4]["id"]], got[by_limit[1]["id"]]) == ("not_reproduced", "inconclusive")
    assert (by_limit[4]["status"], by_limit[1]["status"]) == ("dropped", "candidate")


def test_a_dropped_race_a_later_burst_wins_is_verified(home, verified):
    scan = injection()
    for n in range(3):
        burst(scan, f"r{n}", CLEAN)
    assert said(verified)[0] == "not_reproduced"
    burst(scan, "again", WON)
    assert race()["status"] == "candidate"
    both = tiers(verified)
    for tier, (text, found) in both.items():
        assert found == [] and "reported it again, so it is a candidate for the next knight verify" in section_6(text), tier
    assert said(verified, "v2")[0] == "reproduced" and race()["status"] == "verified"
    assert len(race()["reproduce"]["race"]["bursts"]) == 4


def test_a_verified_race_keeps_its_verdict_when_later_bursts_are_clean(home, verified):
    scan = injection()
    burst(scan, "r1")
    verify(verified)
    for n in range(3):
        burst(scan, f"c{n}", CLEAN)
    f = race()
    assert f["status"] == "verified" and len(f["sources"]) == 4 and findings.problems(f) == [] and verify(verified, "v2").outcomes == []


def test_an_action_with_no_row_is_skipped_by_name_and_gets_no_verdict(home, verified, capsys):
    burst(injection("/api/orders"), "r1", uses=None)
    f = race()
    why = ("no row of catalog/verification.yaml race says what a use of this action looks like, so knight verify cannot count its uses; "
           "read each copy's status in section 9 of the report")
    for dry in (True, False):
        report = verify(verified, dry_run=dry)
        (skip,) = [s for s in report.skipped if s[0]["id"] == f["id"]]
        assert (str(skip[1]), skip[1].code) == (why, verifier.SKIP_NOT_REPLAYABLE) and report.outcomes == []
    assert verdicts() == [] and race()["status"] == "candidate"
    for tier, (text, found) in tiers(verified).items():
        assert found == [] and why in section_6(text), tier


def test_naming_one_race_judges_that_one_alone(home, verified):
    burst(injection(), "r1")
    burst(injection(GIFT, "scan-2"), "r2")
    one, two = races()
    assert [o.finding for o in verify(verified, only=[one["id"]]).outcomes] == [one["id"]]
    assert {f["id"]: f["status"] for f in races()} == {one["id"]: "verified", two["id"]: "candidate"}


def test_a_retest_of_a_race_is_refused_by_name(home, verified):
    burst(injection(), "r1")
    verify(verified)
    with pytest.raises(verifier.VerifierError) as refused:
        verify(verified, "v2", retest=[race()["id"]])
    assert str(refused.value) == (f"finding {race()['id']} is a race condition finding, judged on its bursts' records, and a retest replays one request, "
                                  "so it is not retested; sign another race call to race the action again")


# --- what the verdict refuses ------------------------------------------------------------------------------------------


def forge(f: dict, bursts: list[int], *, kind: str = "finding_replayed", source: int | None = None, block: dict | None = None, **more: Any) -> None:
    """A verdict entry written by hand, true to its bursts but for what the caller changes."""
    reader, by_seq = records.open(ENGAGEMENT), {e["seq"]: e for e in audit.entries(ENGAGEMENT)}
    tally = findings.race_tally(reader, f, by_seq, bursts)
    data = {"finding": f["id"], "replay_entry": None, "run_id": "v9", "record": None, "record_sha256": None,
            "evidence_sha256": by_seq[tally.source]["data"]["evidence_sha256"],
            "race": {"source_entry": tally.source if source is None else source, "bursts": bursts, "clean_needed": tally.needed, "criteria_sha256": web.race_table().sha256} if block is None else block,
            "result": findings.VERDICTS[kind], "reason": tally.reason, "by": dict(findings.VERIFIER), **more}
    audit.append(ENGAGEMENT, kind, data)


def test_a_verdict_the_bursts_do_not_give_stops_the_listing(home):
    seq = burst(injection(), "r1", CLEAN)["seq"]
    forge(race(), [seq])
    with pytest.raises(findings.FindingError, match="does not hold when its bursts are judged again: verify/web.judge_race gives inconclusive"):
        findings.collect(ENGAGEMENT)


@pytest.mark.parametrize(("change", "said_"), [
    ({"reason": "all 5 copies won"}, "does not hold when its bursts are judged again"),
    ({"evidence_sha256": SHA}, "names evidence that is not its race call's"),
    ({"replay_entry": 1}, "holds a race block and names a replay or a callback"),
    ({"callback": {}}, "callback block"),
    ({"swap": {"source_entry": 1}}, "holds both a swap and a race block"),
    ({"block": {"source_entry": 1}}, "does not hold exactly source_entry, bursts, clean_needed, criteria_sha256"),
    ({"block": {"source_entry": 1, "bursts": [], "clean_needed": 3, "criteria_sha256": SHA}}, "names bursts that are not one or more chain entries in chain order"),
    ({"block": {"source_entry": 1, "bursts": [2, 1], "clean_needed": 3, "criteria_sha256": SHA}}, "names bursts that are not one or more chain entries in chain order"),
    ({"block": {"source_entry": 1, "bursts": [2], "clean_needed": 3, "criteria_sha256": SHA}}, "names a source entry that is not one of its bursts"),
    ({"block": {"source_entry": 1, "bursts": [1], "clean_needed": 3, "criteria_sha256": "x"}}, "names no SHA-256 of the table's race part"),
    ({"block": {"source_entry": 1, "bursts": [1], "clean_needed": 1, "criteria_sha256": SHA}}, "counts with a number of clean bursts Knight never asked for"),
    ({"block": {"source_entry": 1, "bursts": [1], "clean_needed": True, "criteria_sha256": SHA}}, "counts with a number of clean bursts Knight never asked for"),
    ({"block": {"source_entry": 99, "bursts": [99], "clean_needed": 3, "criteria_sha256": SHA}}, "names burst entry 99, which is not an entry before it"),
    ({"block": {"source_entry": 0, "bursts": [0], "clean_needed": 3, "criteria_sha256": SHA}}, "names a burst whose record cannot be read"),
    ({"block": {"source_entry": 1, "bursts": [1], "clean_needed": 3, "criteria_sha256": SHA}}, "is no race record it may be judged on (it is not a call of the replay tool's race profile)"),
], ids=str)
def test_a_forged_race_verdict_stops_the_listing(home, change, said_):
    seq = burst(injection(), "r1")["seq"]
    forge(race(), [seq], **change)
    with pytest.raises(findings.FindingError) as stopped:
        findings.collect(ENGAGEMENT)
    assert said_ in str(stopped.value)


def test_a_race_block_on_the_injection_stops_the_listing(home):
    """The one way a won race could verify the injection: a verdict that names it. The reader refuses it."""
    scan = injection()
    seq = burst(scan, "r1")["seq"]
    forge(race(), [seq], finding=scan["id"])
    with pytest.raises(findings.FindingError, match="holds a race block, and the finding is no race condition finding"):
        findings.collect(ENGAGEMENT)


def test_a_verdict_that_left_a_burst_out_moves_nothing(home):
    scan = injection()
    first = burst(scan, "r1")["seq"]
    burst(scan, "r2", CLEAN)
    forge(race(), [first])
    assert race()["status"] == "candidate"


def test_a_burst_that_finishes_while_knight_verify_judges_stops_the_verdict(home, verified, monkeypatch):
    scan = injection()
    burst(scan, "r1")
    real = findings.race_tally

    def meanwhile(*args: Any) -> Any:
        got = real(*args)
        monkeypatch.setattr(findings, "race_tally", real)
        burst(scan, "r2", CLEAN)
        return got

    monkeypatch.setattr(findings, "race_tally", meanwhile)
    result, reason = said(verified)
    assert result == "unrecorded" and "may have been reported again by audit entry" in reason and verdicts() == []


def test_a_burst_whose_record_is_gone_or_a_halt_gives_no_verdict(home, verified, monkeypatch):
    burst(injection(), "r1")
    found = races()

    def gone(*args: Any) -> None:
        raise records.RecordError("the record is missing")

    with monkeypatch.context() as m:
        m.setattr(findings, "race_tally", gone)
        assert said(verified) == ("unrecorded", f"a burst of finding {found[0]['id']} cannot be judged, so no verdict is written: the record is missing")
    monkeypatch.setattr(audit, "halted", lambda engagement: True)
    (one,) = verifier._judge_races(ENGAGEMENT, "v2", found, verified[2])
    assert (one.result, one.reason) == ("unrecorded", f"engagement '{ENGAGEMENT}' is halted, so no verdict is written") and verdicts() == []


def test_a_race_finding_out_of_its_rules_names_its_fault(home, verified):
    burst(injection(), "r1")
    burst(injection(), "r2", CLEAN)
    verify(verified)
    whole = race()
    assert findings.problems(whole) == []

    def wrong(change: Any) -> str:
        f = copy.deepcopy(whole)
        change(f)
        return " | ".join(findings.problems(f))

    first, last = whole["reproduce"]["race"]["bursts"]
    assert findings.RACE_NOT_RACE in wrong(lambda f: f["found_by"].update(profile="send"))
    assert findings.ACCESS_URL in wrong(lambda f: f["location"].update(url="http://other.example/"))
    assert "holds exactly race, run_id, chain_seq, evidence_sha256" in wrong(lambda f: f["reproduce"].pop("run_id"))
    assert "names a source entry that is not one of its bursts" in wrong(lambda f: f["reproduce"]["race"].update(source_entry=0))
    assert "is not the race call's entry" in wrong(lambda f: f["reproduce"].update(chain_seq=last))
    assert "is not after the last burst's entry" in wrong(lambda f: f["verification"].update(chain_seq=last))
    assert "are not the race calls that reported the finding before its verdict" in wrong(lambda f: f["reproduce"]["race"].update(bursts=[first]))
    assert "its run or evidence is not the race call's" in wrong(lambda f: f["reproduce"].update(run_id="other"))
    assert "is not the race call's evidence" in wrong(lambda f: f["verification"].update(evidence_sha256=SHA))
    for change in ({"limit": 0}, {"limit": 10}, {"scan_finding": "x"}, {"cwe": 89}):
        assert wrong(lambda f, change=change: f["standards"].update(change)), change
    assert wrong(lambda f: f["location"].update(method="GET")) and wrong(lambda f: f["severity"].update(risk="High"))


# --- what a person reads -----------------------------------------------------------------------------------------------


def test_the_report_says_what_a_won_burst_proves_and_what_it_does_not(home, verified):
    from knight import report

    scan = injection()
    first = burst(scan, "r1")["seq"]
    second = burst(scan, "r2", SPENT)["seq"]
    verify(verified)
    f = race()
    for tier, (text, found) in tiers(verified).items():
        assert found == [], (tier, found)
        assert "Raced: the request of finding " in text and ", and the signed call allows the action 1 use." in text, tier
        assert "Weakness: CWE-362." in text
        assert (f"judged on the race call's own record at audit chain entry {first}, with no request sent again; finished bursts counted, "
                f"at audit chain entries {first} and {second}: ") in text, tier
        assert "Differential: the 5 copies got 200, 200, 200, 409 and 409; the action's own count of its uses went from 0 to 3." in text, tier
        assert " ".join(report.RACE_LIMIT.split()) in text and "It does not show what a person could gain by it" in text, tier
        # The injection is still said not to be verified, and no line calls the race a replay of it.
        six = section_6(text)
        assert six.count("Not verified: finding ") == 1 and "replayed at audit chain entry" not in six, tier
        # The sanitized tier names neither the shop nor the path of the action raced.
        assert (COUPON in text, HOST in text) == ((True, True) if tier == "full" else (False, False)), tier
    full = tiers(verified)["full"][0]
    assert f"Raced: the request of finding {scan['id']}, " in full and f"Not verified: finding {scan['id']}, SQL Injection" in full and f["id"] not in section_6(full)


def test_the_report_says_of_a_dropped_race_that_it_was_not_shown_and_never_that_there_is_none(home, verified):
    from knight import report

    scan = injection(GIFT)
    for n in range(3):
        burst(scan, f"r{n}", CLEAN)
    verify(verified)
    for tier, (text, found) in tiers(verified).items():
        six = section_6(text)
        assert found == [] and "not shown in 3 bursts" in six and report.RACE_NOT_SHOWN in six, (tier, found)
        assert six.count("Dropped: finding ") == 1 and six.count("Not verified: finding ") == 1, tier
    assert f"Not verified: finding {scan['id']}, SQL Injection" in tiers(verified)["full"][0]


def test_the_report_lists_a_race_not_yet_judged(home, verified):
    scan = injection()
    burst(scan, "r1")
    both = tiers(verified)
    for tier, (text, found) in both.items():
        assert found == [] and "not yet judged by knight verify on its race call's own record" in section_6(text), tier
    assert f"Candidate {race()['id']}: {TITLE} at http://{HOST}:3000{COUPON}, allowed 1 use, raced from finding {scan['id']}, 1 burst." in both["full"][0]


def test_a_report_of_an_older_version_reads_a_chain_that_holds_a_race_as_it_did(home, verified):
    from knight import report

    scan = injection()
    burst(scan, "r1")
    verify(verified)
    fid = race()["id"]
    notes = report.load_notes(Path(__file__).parent / "fixtures" / "report" / "notes-lab.yaml")
    assert report.NO_RACES[-1] == "knight.report/13"
    for renderer, seen in ((report.NO_RACES[-1], False), (report.RENDERER, True)):
        model = report.build(ENGAGEMENT, verified[0], None, notes, renderer, public_key=verified[2])
        assert (fid in str(report.render(model, "full"))) is seen, renderer
    assert [f["id"] for f in findings.collect(ENGAGEMENT, races=False)] == [scan["id"]] == list(findings.lifecycle(ENGAGEMENT, races=False))


def test_an_operators_no_to_a_race_stops_no_reader_that_knows_none(home, verified):
    # Failed before: the verdicts on a race were left out and the signed no was not, so it named a finding nobody knew.
    scan = injection()
    burst(scan, "r1")
    verify(verified)
    findings.reject(ENGAGEMENT, race()["id"], "the shop allows three uses by design", "operator-1", verified[1], verified[2], verified_scope=verified[0])
    assert race()["status"] in ("verified", "dropped") and [f["id"] for f in findings.collect(ENGAGEMENT, races=False)] == [scan["id"]]
    assert list(findings.lifecycle(ENGAGEMENT, races=False)) == [scan["id"]]


def test_knight_ci_refuses_a_verified_race_in_its_own_words_and_the_metrics_count_it(home, verified):
    # A race holds no ZAP risk and no ZAP rule. Failed before with a KeyError in each.
    from knight import report

    burst(injection(), "r1")
    verify(verified)
    notes = report.load_notes(Path(__file__).parent / "fixtures" / "report" / "notes-lab.yaml")
    model = report.build(ENGAGEMENT, verified[0], None, notes, public_key=verified[2])
    with pytest.raises(ci.CiError, match="a verified race condition finding holds none"):
        ci.highest(model, verified[0])
    key = metrics.load_key(Path(__file__).resolve().parents[1] / "lab" / "answer-key.yaml")
    doc = metrics.score(findings.collect(ENGAGEMENT), [], key, {"seq": 1, "hash": "ab" * 32})
    assert doc["findings"] == {"verified": 1, "dropped": 0, "candidate": 1}


def test_a_dry_run_names_the_race_it_would_judge_and_writes_nothing(home, verified, capsys):
    # Failed before: a dry run named what it would skip and was silent about what it would judge.
    burst(injection(), "r1")
    fid, before = race()["id"], len(audit.entries(ENGAGEMENT))
    assert [f["id"] for f in verify(verified, dry_run=True).races] == [fid] and len(audit.entries(ENGAGEMENT)) == before
    code = cli.main(["verify", ENGAGEMENT, "--scope", str(verified[3]), "--pub", str(verified[2]), "--run-id", "v1", "--dry-run"])
    said_ = capsys.readouterr().out.splitlines()
    assert code == 0 and [line for line in said_ if fid in line] == [f"judge {fid}: on the record of its own race call, with nothing sent"], said_
    assert len(audit.entries(ENGAGEMENT)) == before


@needs_opa
def test_the_live_tests_scan_and_race_are_calls_the_real_gate_lets_a_person_sign(home, tmp_path, monkeypatch):
    """The scope entry and the two calls the live test makes from a real API scan, dry run on the real gate with
    knight-net's daemon stood in, so a slip in one of its helpers is found without a lab."""
    import yaml

    import test_m3b_state_change as live
    import test_replay as walk
    from knight import scope

    _lanes, net = walk.net_lab(monkeypatch, tmp_path)
    net.names[live.API_HOST] = "172.18.0.9"
    doc = yaml.safe_load(run_lab.EXAMPLE.read_text())
    doc["scope"].update(web_daemon="knight-net", targets=[live.TARGET, live.API_HOST], limits={"requests_per_second_per_target": 10}, api_definitions=[live.api_entry()])
    path, private, public = tmp_path / "live.yaml", tmp_path / "live.key", tmp_path / "live.pub"
    path.write_text(yaml.safe_dump(doc))
    scope.generate_key(private, public)
    scope.sign(path, private)
    at = scope.verify(path, public)
    assert cli.main(["input", "add", str(live.DEFINITION_FILE)]) == 0
    dry = run.execute(json.loads(live.scan_call(tmp_path, ENGAGEMENT, "scan").read_text()), at, public, dry_run=True)
    assert dry.status == "dry_run", dry.reasons
    # The definition the scan reads names the redeem action's POST, and no code of it.
    assert live.REDEEMS["coupon_redeem"]["path"].removeprefix("/api") in live.DEFINITION_FILE.read_text()
    assert not any(code in live.DEFINITION_FILE.read_text() for code in live.REDEEMS["coupon_redeem"]["codes"])


@needs_opa
def test_a_person_walks_from_the_scan_and_the_race_to_the_verdicts_last_line(net_scope, home, tmp_path, monkeypatch, capsys):
    """The road as a person types it: scan, race, verify, findings, on the real gate and run loop with
    knight-net's daemon stood in. knight verify's last lines are the race's verdict, and it starts no tool."""
    import test_replay as walk

    lanes, net = walk.net_lab(monkeypatch, tmp_path)
    walk.api_scope(tmp_path, "staging", "staging")
    at = ["--scope", str(tmp_path / "staging.yaml"), "--pub", str(tmp_path / "net.pub")]

    def knight(*argv_: str, exits: int = 0) -> str:
        capsys.readouterr()
        code = cli.main(list(argv_))
        out = capsys.readouterr()
        assert code == exits, out.out + out.err
        return out.out

    def signed_run(name: str, call: dict) -> None:
        file, approved = tmp_path / f"{name}.json", tmp_path / f"{name}.approval.json"
        file.write_text(json.dumps(call), encoding="utf-8")
        file.write_text(knight("run", *at, "--call", str(file), "--dry-run"), encoding="utf-8")
        knight("approve", *at, "--key", str(tmp_path / "net.key"), "--call", str(file), "--out", str(approved))
        assert knight("run", *at, "--call", str(file), "--approval", str(approved), "--allow-rootful").splitlines()[0] == "done"

    definition, body = tmp_path / "shop.json", tmp_path / "body.json"
    definition.write_bytes(run_lab.API_BODY)
    body.write_bytes(walk.RACE_BODY)
    knight("input", "add", str(definition))
    knight("input", "add", str(body))
    net.answers["zap.api"] = lambda r: run_lab.zap_report(("POST", COUPON))
    signed_run("scan", {**run_lab.API_SCAN, "run_id": "scan", "inputs": {**run_lab.API_SCAN["inputs"], "port": 3000, "methods": "write"}})
    (scan,) = json.loads(knight("findings", ENGAGEMENT, "--json"))
    sent = walk.built(scan, "application/json", walk.RACE_BODY)
    # The first burst takes the code's one use and no more; the second, on a fresh code, wins the race.
    pin = hashlib.sha256(walk.RACE_BODY).hexdigest()
    for name, statuses in (("clean", CLEAN), ("won", WON)):
        net.answers["replay.race"] = lambda r, statuses=statuses: lines(statuses, (0, statuses.count(200)), sent)
        signed_run(name, {**walk.race_call(scan, pin), "run_id": name})
        tools = len(net.tools)
        judged = knight("verify", ENGAGEMENT, *at, "--run-id", f"judge-{name}", exits=1 if name == "clean" else 0).splitlines()
        assert len(net.tools) == tools and lanes.tools == []
        if name == "clean":
            assert "inconclusive" in judged[-2] and "not shown in 1 burst; 3 clean bursts" in judged[-2]
            assert judged[-1] == "0 reproduced, 0 not reproduced, 1 inconclusive"
    fid = next(f["id"] for f in json.loads(knight("findings", ENGAGEMENT, "--json")) if f["id"] != scan["id"])
    assert judged[-2].startswith(f"{fid}  reproduced     1 of 2 bursts won the race; in the last won one all 5 copies arrived and 3 succeeded")
    assert judged[-1] == "1 reproduced, 0 not reproduced, 0 inconclusive"
    listed = knight("findings", ENGAGEMENT)
    assert f"{fid}  verified  race" in listed and TITLE in listed and f"allows 1 use, raced from finding {scan['id']}  CWE-362  2 bursts" in listed
    assert next(line for line in listed.splitlines() if line.startswith(scan["id"])).split()[1] == "candidate"
