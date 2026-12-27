"""The two-account read's finding: a finished swap call files one access control
candidate of the web lane through the web row's further reading of the record field `swaps`, and knight verify alone
moves it, judging it on the swap call's own record.

The setup writes records and chain entries the way the run loop does, with run.write_record, so what each test
exercises is the reader. Each test below failed before the fix: the web row read no `swaps`, so no swap record gave a
finding.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

import pytest
import sealed

from knight import audit, findings, parse, records, run
from knight.verify import web
from test_run import home, verified  # noqa: F401  # fixtures

ENGAGEMENT = "lab-001"
TARGET = "apishop.lab.test"
OBJECT, MARKER = "/api/notes/1", "knight-lab-note-of-owner"
NONCE = "c" * 64
SWAP_CALL = {
    "engagement": ENGAGEMENT,
    "run_id": "s1",
    "lane": "web",
    "tool": "signin",
    "profile": "swap",
    "target": TARGET,
    "account": "other",
    "owner_account": "owner",
    "resolved_address": "172.18.0.9",
    "inputs": {"scheme": "http", "port": 8080, "method": "GET", "object": OBJECT, "marker": MARKER},
}
BODY = hashlib.sha256(b"the owner's note, knight-lab-note-of-owner").hexdigest()


def swap_line(actor_status: int = 200, error: str | None = None, none_status: int = 401) -> bytes:
    """The swap mode's one line: three rounds of the owner's, the actor's and the sessionless read, or an error word."""
    owner = {"status": 200, "body_sha256": BODY, "body_bytes": 42, "marker_seen": True}
    actor = owner if actor_status == 200 else {"status": actor_status, "body_sha256": "d" * 64, "body_bytes": 20, "marker_seen": False}
    none = owner if none_status == 200 else {"status": none_status, "body_sha256": "e" * 64, "body_bytes": 30, "marker_seen": False}
    one = {"owner": owner, "actor": actor, "none": none}
    return json.dumps({"owner_signin_status": 401 if error else 200, "actor_signin_status": None if error else 200,
                       "checks": None if error else [SHOWN, SHOWN],
                       "rounds": None if error else [one, one, one], "error": error, "nonce": NONCE}).encode() + b"\n"


# Both sessions answered 2xx on the check path, and a request with none was not.
SHOWN = {"owner": 200, "actor": 200, "none": 401}


def last_call() -> dict[str, Any]:
    return [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call"][-1]


def swap_scan(run_id: str = "s1", line: bytes | None = None, status: str = "done", swaps: Any = "parsed", **call: Any) -> dict[str, Any]:
    """A finished swap call: its line stored as evidence, its record written with the swaps the run loop files (each
    row naming the call's target), and its call entry. `swaps` None writes a record with no swaps, as the run loop does
    for a call whose line held an error word or failed its parse; a list writes those rows as they are."""
    raw = swap_line() if line is None else line
    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, raw)
    whole = dict(SWAP_CALL, run_id=run_id, **call)
    if swaps == "parsed":
        swaps = [{"target": whole["target"], **r} for r in parse.swap_v1(raw)]
    extra = {"account": whole["account"], "owner_account": whole["owner_account"]}
    run.write_record(run.Result(status, whole, evidence_sha256=ev, swaps=swaps), extra)
    return last_call()


def values(doc: Any) -> list[Any]:
    """Every value in a document, walked, so a check for a value never reads a serialization (memory: json dumps)."""
    if isinstance(doc, dict):
        return [v for x in doc.values() for v in values(x)]
    if isinstance(doc, list):
        return [v for x in doc for v in values(x)]
    return [doc]


# --- the candidate ----------------------------------------------------------------------------------------------------


def test_the_web_row_reads_swaps_from_the_sign_in_tool_with_the_swap_parser():
    reading = findings.EXTRA_READINGS["web"][0]
    assert (reading.field, dict(reading.parsers), reading.build) == ("swaps", {"signin": "swap_v1"}, findings._web_swap_candidates)
    assert "swaps" in run.ROUTED_FIELDS


def test_a_finished_swap_call_files_one_access_control_candidate_of_the_web_lane(home):
    entry = swap_scan()
    (f,) = findings.collect(ENGAGEMENT)
    assert findings.problems(f) == []
    assert (f["schema"], f["lane"], f["status"], f["reproduce"], f["verification"]) == ("knight.finding/2", "web", "candidate", {}, None)
    assert f["title"] == findings.ACCESS_TITLE and f["target"] == TARGET and f["basis"] == "observed"
    assert f["found_by"] == {"lane": "web", "tool": "signin", "profile": "swap", "parser": "swap_v1"}
    assert f["location"] == {"url": "http://apishop.lab.test:8080/api/notes/1", "scheme": "http", "host": TARGET, "port": 8080,
                             "path": OBJECT, "path_truncated": False, "method": "GET", "param": None}
    assert f["standards"] == {"type": "web.access_control", "cwe": 639, "owasp_top10_2021": ["A01:2021"], "owasp_api_2023": ["API1:2023"],
                              "account": "other", "owner_account": "owner"}
    assert f["severity"] == {"scale": "access", "read_by": "another_account"}
    assert (f["evidence_excerpt"], f["attack"]) == (None, None)
    (source,) = f["sources"]
    data = entry["data"]
    assert source["chain_seq"] == entry["seq"] and source["run_id"] == "s1" and source["record"] == data["record"]
    assert source["record_sha256"] == data["record_sha256"] and source["resolved_address"] == "172.18.0.9"
    assert f["id"] == findings.access_finding_id(ENGAGEMENT, TARGET, f["location"], "other", "owner")


def test_the_candidate_holds_no_marker_body_hash_or_nonce_of_the_swap(home):
    swap_scan()
    (f,) = findings.collect(ENGAGEMENT)
    held = values(f)
    assert MARKER not in held and BODY not in held and NONCE not in held
    assert not any(isinstance(v, str) and (MARKER in v or BODY in v or NONCE in v) for v in held)


def test_a_candidate_is_filed_whatever_the_rounds_say_since_knight_verify_alone_judges_it(home):
    # The actor refused in every round: still one candidate, which knight verify drops on the record.
    swap_scan(line=swap_line(actor_status=403))
    (f,) = findings.collect(ENGAGEMENT)
    assert f["status"] == "candidate"


def test_a_second_swap_of_the_same_pair_and_object_adds_its_source_to_the_one_finding(home):
    first, second = swap_scan("s1"), swap_scan("s2")
    (f,) = findings.collect(ENGAGEMENT)
    assert [s["chain_seq"] for s in f["sources"]] == [first["seq"], second["seq"]]


@pytest.mark.parametrize("change", [{"account": "third"}, {"owner_account": "boss"},
                                    {"inputs": dict(SWAP_CALL["inputs"], object="/api/notes/2")},
                                    {"inputs": dict(SWAP_CALL["inputs"], method="HEAD")},
                                    {"inputs": dict(SWAP_CALL["inputs"], port=8081)}])
def test_another_actor_owner_object_method_or_port_is_another_finding(home, change):
    swap_scan("s1")
    swap_scan("s2", **change)
    assert len({f["id"] for f in findings.collect(ENGAGEMENT)}) == 2


def test_the_marker_is_no_part_of_the_id(home):
    swap_scan("s1")
    swap_scan("s2", inputs=dict(SWAP_CALL["inputs"], marker="another-marker-word"))
    assert len(findings.collect(ENGAGEMENT)) == 1


def test_a_method_left_to_its_default_is_get():
    inputs = {k: v for k, v in SWAP_CALL["inputs"].items() if k != "method"}
    assert findings.access_place(dict(SWAP_CALL, inputs=inputs))["method"] == "GET"


# The run of the marker fix's changed lines left four mutants alive, each in an arm no filed call
# reaches, since every one names a marker in form: the echo check's answer for a call with no marker or with a place
# out of form, and the run loop's check, which is the swap's alone and reads a marker only when the call names one.
def test_the_echo_check_reads_a_call_with_no_marker_or_a_place_out_of_form_as_no_echo():
    import copy

    from test_run_signin import CUSTOMER, OWNER, SWAP, item_of, swap_profile

    # The helper both judge callers take (marked, echoed) from, each arm.
    no_marker = {k: v for k, v in SWAP_CALL["inputs"].items() if k != "marker"}
    assert findings.swap_marker(dict(SWAP_CALL, inputs=no_marker)) == (False, False)
    assert findings.swap_marker(dict(SWAP_CALL, inputs=dict(SWAP_CALL["inputs"], object="no-slash-" + MARKER))) == (True, False)
    assert findings.swap_marker(SWAP_CALL) == (True, False)
    assert findings.swap_marker(dict(SWAP_CALL, inputs=dict(SWAP_CALL["inputs"], object="/api/notes/" + MARKER))) == (True, True)
    assert findings.swap_marker(None) == (False, False)
    # A swap call that names no marker is not the object the signed list names, so the run loop refuses
    # it; the profile's own check refuses it too, before the run loop.
    from knight import profile

    call = copy.deepcopy(SWAP)
    del call["inputs"]["marker"]
    with pytest.raises(profile.ProfileError) as refused:
        run.account_slots(swap_profile(), call, 3000, {"accounts": [CUSTOMER, OWNER], "access_control": [item_of(SWAP)]})
    assert str(refused.value) == run.ACCESS_UNLISTED


# --- what gives no candidate ------------------------------------------------------------------------------------------


def test_a_swap_whose_line_held_an_error_word_gives_no_candidate(home):
    swap_scan(line=swap_line(error="no_session"), status="failed", swaps=None)
    assert findings.collect(ENGAGEMENT) == []


def test_a_swap_whose_line_failed_its_parse_gives_no_candidate(home):
    # The run loop files no swaps for a line its parser refuses, and the call fails.
    line = b"not the swap mode's line\n"
    with pytest.raises(parse.ParseError):
        parse.swap_v1(line)
    swap_scan(line=line, status="failed", swaps=None)
    assert findings.collect(ENGAGEMENT) == []


@pytest.mark.parametrize("change", [
    {"status": "failed"},
    {"swaps": []},
    {"swaps": "two"},
])
def test_a_swap_record_that_is_not_one_finished_read_gives_no_candidate(home, change):
    swaps = change.get("swaps", "parsed")
    if swaps == "two":
        swaps = [{"target": TARGET, **r} for r in parse.swap_v1(swap_line())] * 2
    swap_scan(status=change.get("status", "done"), swaps=swaps)
    assert findings.collect(ENGAGEMENT) == []


@pytest.mark.parametrize("why", ["error", "target", "rounds"])
def test_a_swap_row_out_of_step_with_its_call_gives_no_candidate(home, why):
    (row,) = [{"target": TARGET, **r} for r in parse.swap_v1(swap_line())]
    row = {"error": dict(row, error="timeout"), "target": dict(row, target="other.lab.test"), "rounds": dict(row, rounds=None)}[why]
    swap_scan(swaps=[row])
    assert findings.collect(ENGAGEMENT) == []


@pytest.mark.parametrize("call", [{"owner_account": None}, {"account": "owner"}, {"inputs": dict(SWAP_CALL["inputs"], object="no-slash")},
                                  {"inputs": dict(SWAP_CALL["inputs"], method="POST")}])
def test_a_swap_call_out_of_form_gives_no_candidate(home, call):
    swap_scan(**call)
    assert findings.collect(ENGAGEMENT) == []


# --- the finding's own rules ------------------------------------------------------------------------------------------


def test_an_access_finding_holds_the_access_standards_and_severity_and_no_zap_rule(home):
    swap_scan()
    (f,) = findings.collect(ENGAGEMENT)
    zap = dict(f, standards={"cwe": 639, "owasp_top10_2021": ["A01:2021"], "wasc": None, "zap_plugin_id": 1, "zap_alert_ref": "1"})
    assert findings.problems(zap) != []
    assert findings.problems(dict(f, severity={"scale": "zap", "risk": "high", "confidence": "high"})) != []
    assert findings.problems(dict(f, standards=dict(f["standards"], account="Not An Id"))) != []
    assert findings.problems(dict(f, found_by=dict(f["found_by"], tool="zap", profile="baseline", parser="zap_json_v1"))) != []


def test_an_access_finding_whose_actor_is_its_owner_breaks_its_rules(home):
    swap_scan()
    (f,) = findings.collect(ENGAGEMENT)
    assert findings.problems(dict(f, standards=dict(f["standards"], account="owner"))) == [findings.ACCESS_SAME_ACCOUNT]


def test_the_web_replay_does_not_take_an_access_finding(home):
    swap_scan()
    (f,) = findings.collect(ENGAGEMENT)
    assert web.replayable(f) is not None


def test_knight_findings_lists_an_access_finding_in_fixed_words_and_its_place(home):
    swap_scan()
    (f,) = findings.collect(ENGAGEMENT)
    lines = findings.LANES["web"].listing(f)
    assert lines[0].startswith(f"{f['id']}  candidate") and findings.ACCESS_TITLE in lines[0]
    assert "GET http://apishop.lab.test:8080/api/notes/1" in lines[1] and "CWE-639" in lines[1] and "API1:2023" in lines[1]
    assert "other" in lines[1] and "owner" in lines[1] and MARKER not in "\n".join(lines)


def test_a_report_prints_an_access_candidate_in_the_full_tier_alone_and_both_tiers_lint(home, verified):
    # Each tier renders and lints with an access candidate in the chain; the full tier names the two accounts, the
    # sanitized tier names neither, and neither holds the marker or a body hash.
    from pathlib import Path

    from knight import report

    swap_scan(target="juice-shop.lab.test", account="actorzzq", owner_account="ownerzzq")
    notes = Path(__file__).parent / "fixtures" / "report" / "notes-lab.yaml"
    model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(notes))
    text = {}
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        raw = report.render(m, tier)
        text[tier] = raw.decode() if isinstance(raw, bytes) else str(raw)
        path, _ = report.write(m, tier, raw)
        assert report.lint(path, ENGAGEMENT, pub=verified[2], scope=verified[3], notes=notes) == [], tier
        assert MARKER not in text[tier] and BODY not in text[tier] and NONCE not in text[tier], tier
    line = next(x for x in text["full"].splitlines() if "reading what account" in x)
    assert re.search(r"account \S*actorzzq\S* reading what account \S*ownerzzq\S* owns", line), line
    assert "reading what account" not in text["sanitized"]
    assert [x for x in text["sanitized"].splitlines() if "actorzzq" in x or "ownerzzq" in x] == []
    # Section 6 says why it is a candidate in both tiers: knight verify has not yet judged it on its swap call's record.
    assert all("not yet judged by knight verify on its swap or seed call" in text[tier] for tier in text)


# --- the verdict: knight verify judges the candidate on the swap call's own record ------------------------
# knight verify judges each access candidate with verify/access.judge on the swap record of the last swap call that
# reported it, sends no request and makes no call, and writes the usual verdict entry, with a swap block naming that
# call's entry in place of a replay's fields. The verifier stays the only writer of verdicts. Each test below failed
# before the fix: knight verify skipped an access candidate as one no replay judges, and the reader refused a verdict
# that held a swap block.


def verify_now(verified: Any, run_id: str = "v1", **kw: Any) -> Any:
    from knight import verifier

    return verifier.verify(ENGAGEMENT, run_id, verified[0], verified[2], **kw)


def judged_scan(line: bytes | None = None, **call: Any) -> dict[str, Any]:
    return swap_scan(line=line, target="juice-shop.lab.test", **call)


def verdicts() -> list[dict[str, Any]]:
    return [e for e in audit.entries(ENGAGEMENT) if e["kind"] in findings.VERDICTS]


def test_knight_verify_verifies_an_access_candidate_on_its_swap_calls_own_record_and_sends_nothing(home, verified, monkeypatch):
    from knight import dispatch
    from knight.verify import access

    def no_call(*a: Any, **k: Any) -> Any:
        raise AssertionError("knight verify made a call for an access finding")

    monkeypatch.setattr(dispatch, "execute_many", no_call)
    entry = judged_scan()
    calls = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call"]
    report = verify_now(verified)
    (out,) = report.outcomes
    assert (out.result, out.reason) == ("reproduced", access.ACTOR_READS)
    assert [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call"] == calls
    (v,) = verdicts()
    d = v["data"]
    assert v["kind"] == "finding_replayed" and d["by"] == findings.VERIFIER and d["swap"] == {"source_entry": entry["seq"]}
    assert (d["replay_entry"], d["record"], d["result"], d["reason"], d["run_id"]) == (None, None, "reproduced", access.ACTOR_READS, "v1")
    (f,) = findings.collect(ENGAGEMENT)
    assert f["status"] == "verified" and findings.problems(f) == []
    assert d["evidence_sha256"] == f["sources"][0]["evidence_sha256"]
    assert f["reproduce"] == {"swap": {"source_entry": entry["seq"]}, "run_id": "s1", "chain_seq": entry["seq"],
                              "evidence_sha256": f["sources"][0]["evidence_sha256"]}
    assert (f["verification"]["result"], f["verification"]["chain_seq"], f["verification"]["reason"]) == ("reproduced", v["seq"], access.ACTOR_READS)
    # A second run finds no candidate left and writes no second verdict.
    assert verify_now(verified, "v2").outcomes == [] and len(verdicts()) == 1


@pytest.mark.parametrize(("line", "reason"), [("refused", "ACTOR_REFUSED"), ("public", "PUBLIC")])
def test_knight_verify_drops_an_access_candidate_the_record_does_not_hold(home, verified, line, reason):
    from knight.verify import access

    judged_scan(line=swap_line(actor_status=403) if line == "refused" else swap_line(none_status=200))
    (out,) = verify_now(verified).outcomes
    assert (out.result, out.reason) == ("not_reproduced", getattr(access, reason))
    (f,) = findings.collect(ENGAGEMENT)
    assert f["status"] == "dropped" and f["verification"]["result"] == "not_reproduced" and findings.problems(f) == []


def test_an_inconclusive_judgment_writes_its_entry_and_moves_nothing(home, verified):
    from knight.verify import access

    (row,) = [{"target": "juice-shop.lab.test", **r} for r in parse.swap_v1(swap_line())]
    refused = {"status": 403, "body_sha256": "d" * 64, "body_bytes": 20, "marker_seen": False}
    row["rounds"] = [row["rounds"][0], dict(row["rounds"][0], actor=refused), row["rounds"][0]]
    judged_scan(swaps=[row])
    (out,) = verify_now(verified).outcomes
    assert (out.result, out.reason) == ("inconclusive", access.ROUNDS_DISAGREE)
    (v,) = verdicts()
    assert v["kind"] == "finding_replay_inconclusive"
    (f,) = findings.collect(ENGAGEMENT)
    assert f["status"] == "candidate" and f["reproduce"] == {} and f["verification"] is None


def test_the_verdict_rests_on_the_newest_swap_call_that_reported_the_finding(home, verified):
    judged_scan(run_id="s1", line=swap_line(actor_status=403))
    newest = judged_scan(run_id="s2")
    (out,) = verify_now(verified).outcomes
    assert out.result == "reproduced"
    (v,) = verdicts()
    assert v["data"]["swap"] == {"source_entry": newest["seq"]}


# Only a swap call can report an access finding again, so the check under the append
# lock counts a done swap call on the finding's target after the verifier's read, and no ZAP call. Before the fix the
# web row's reported_after counted ZAP alone: a swap call in that window let a verdict be written on the older record,
# and a ZAP call there held the verdict back.


def zap_scan(run_id: str = "z1", target: str = "juice-shop.lab.test") -> dict[str, Any]:
    """A finished ZAP baseline call on `target` whose record holds no alert, and its call entry."""
    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, b"{}\n")
    call = {"engagement": ENGAGEMENT, "run_id": run_id, "lane": "web", "tool": "zap", "profile": "baseline", "target": target}
    run.write_record(run.Result("done", call, evidence_sha256=ev, alerts=[]), {})
    return last_call()


def landing(monkeypatch: Any, make: Any) -> list[dict[str, Any]]:
    """Make one call (`make`) after knight verify has read the chain and before it appends its first verdict."""
    from knight import verifier

    real, late = verifier._append_swap, []

    def first(*a: Any, **k: Any) -> Any:
        if not late:
            late.append(make())
        return real(*a, **k)

    monkeypatch.setattr(verifier, "_append_swap", first)
    return late


def test_a_swap_call_that_lands_between_the_read_and_the_verdict_writes_no_verdict(home, verified, monkeypatch):
    judged_scan(run_id="s1", line=swap_line(actor_status=403))
    late = landing(monkeypatch, lambda: judged_scan(run_id="s2"))
    (out,) = verify_now(verified).outcomes
    assert out.result == "unrecorded" and f"may have been reported again by audit entry {late[0]['seq']}" in out.reason
    assert verdicts() == []
    (f,) = findings.collect(ENGAGEMENT)
    assert f["status"] == "candidate" and [s["chain_seq"] for s in f["sources"]][-1] == late[0]["seq"]
    # The next knight verify judges it on the newer swap call, so the state clears by itself.
    (again,) = verify_now(verified, "v2").outcomes
    assert again.result == "reproduced"
    (v,) = verdicts()
    assert v["data"]["swap"] == {"source_entry": late[0]["seq"]}


def test_a_zap_call_that_lands_between_the_read_and_the_verdict_does_not_hold_an_access_verdict_back(home, verified, monkeypatch):
    judged_scan()
    landing(monkeypatch, zap_scan)
    (out,) = verify_now(verified).outcomes
    assert out.result == "reproduced"
    assert len(verdicts()) == 1


def test_reported_after_counts_a_swap_call_for_an_access_finding_and_zap_for_every_other_web_finding():
    access_f = {"target": TARGET, "standards": {"type": findings.ACCESS_TYPE}}
    alert_f = {"target": TARGET, "standards": {"cwe": 79, "zap_plugin_id": 40012}}
    swap = {"status": "done", "lane": "web", "tool": "signin", "profile": "swap", "target": TARGET}
    zap = {"status": "done", "lane": "web", "tool": "zap", "profile": "baseline", "target": TARGET}

    def later(f: dict[str, Any], data: dict[str, Any], seq: int = 5) -> Any:
        return findings.reported_after(f, 2, [{"kind": "call", "seq": seq, "data": data}])

    assert later(access_f, swap) == 5
    assert later(access_f, zap) is None
    for wrong in ({"status": "failed"}, {"profile": "account"}, {"target": "other.lab.test"}):
        assert later(access_f, dict(swap, **wrong)) is None, wrong
    assert later(access_f, swap, seq=2) is None
    # Every other web finding is held back by a later ZAP call as before, and never by a swap call.
    assert later(alert_f, zap) == 5
    assert later(alert_f, swap) is None


def test_a_dry_run_lists_an_access_candidate_and_writes_nothing(home, verified):
    judged_scan()
    report = verify_now(verified, dry_run=True)
    assert [f["id"] for f in report.swaps] == [f["id"] for f in findings.collect(ENGAGEMENT)] and report.outcomes == []
    assert verdicts() == []


# A verdict cites only a swap record of the same engagement and target, and a record whose parse failed
# gives no verdict.


def forged(f: dict[str, Any], source: int, result: str = "reproduced", reason: str | None = None) -> dict[str, Any]:
    """A verdict entry written by hand with a swap block citing `source`, as knight verify writes one."""
    from knight.verify import access

    kind = {v: k for k, v in findings.VERDICTS.items()}[result]
    data = {"finding": f["id"], "replay_entry": None, "run_id": "v9", "record": None, "record_sha256": None,
            "evidence_sha256": f["sources"][0]["evidence_sha256"], "swap": {"source_entry": source}, "result": result,
            "reason": reason or access.ACTOR_READS, "by": dict(findings.VERIFIER)}
    return audit.append(ENGAGEMENT, kind, data)


def test_a_verdict_citing_a_swap_record_of_another_target_stops_the_listing(home):
    judged_scan(run_id="s1")
    (f,) = findings.collect(ENGAGEMENT)
    other = swap_scan(run_id="s2", target="other.lab.test")
    forged(f, other["seq"])
    with pytest.raises(findings.FindingError, match="source entry"):
        findings.collect(ENGAGEMENT)


def test_a_verdict_citing_a_call_that_is_no_swap_stops_the_listing(home):
    judged_scan(run_id="s1")
    (f,) = findings.collect(ENGAGEMENT)
    sign_in = swap_scan(run_id="s2", target="juice-shop.lab.test", profile="account", swaps=None)
    forged(f, sign_in["seq"])
    with pytest.raises(findings.FindingError, match="source entry"):
        findings.collect(ENGAGEMENT)


@pytest.mark.parametrize("change", ["engagement", "target", "profile", "account", "object"])
def test_the_source_check_refuses_a_record_of_another_engagement_target_call_pair_or_object(home, change):
    entry = judged_scan()
    (f,) = findings.collect(ENGAGEMENT)
    body = records.open(ENGAGEMENT).read_record(entry["data"])
    assert findings.swap_source_problem(f, entry, body) is None
    call = dict(body["call"])
    call.update({"engagement": {"engagement": "lab-002"}, "target": {"target": "other.lab.test"}, "profile": {"profile": "account"},
                 "account": {"account": "third"}, "object": {"inputs": dict(call["inputs"], object="/api/notes/2")}}[change])
    assert findings.swap_source_problem(f, entry, dict(body, call=call)) is not None


def test_a_record_whose_parse_failed_gives_no_verdict(home, verified):
    judged_scan(run_id="s1")
    (f,) = findings.collect(ENGAGEMENT)
    # A later swap call of the same pair and object whose line its parser refused: the run loop files no swaps for it.
    bad = judged_scan(run_id="s2", line=b"not the swap mode's line\n", status="failed", swaps=None)
    body = records.open(ENGAGEMENT).read_record(bad["data"])
    assert findings.swap_source_problem(f, bad, body) is not None
    forged(f, bad["seq"])
    with pytest.raises(findings.FindingError, match="source entry"):
        findings.collect(ENGAGEMENT)


def test_an_engagement_whose_only_swap_failed_its_parse_gets_no_verdict(home, verified):
    judged_scan(line=b"not the swap mode's line\n", status="failed", swaps=None)
    assert verify_now(verified).outcomes == [] and verdicts() == []


def test_a_verdict_the_judge_does_not_repeat_stops_the_listing(home):
    entry = judged_scan(line=swap_line(actor_status=403))
    (f,) = findings.collect(ENGAGEMENT)
    forged(f, entry["seq"])
    with pytest.raises(findings.FindingError, match="judged again"):
        findings.collect(ENGAGEMENT)


def test_a_verdict_with_a_swap_block_and_a_replay_stops_the_listing(home):
    entry = judged_scan()
    (f,) = findings.collect(ENGAGEMENT)
    v = forged(f, entry["seq"])
    assert v["data"]["replay_entry"] is None
    audit.append(ENGAGEMENT, "finding_replayed", dict(v["data"], replay_entries=[entry["seq"]]))
    with pytest.raises(findings.FindingError):
        findings.collect(ENGAGEMENT)


@pytest.mark.parametrize("line", ["reads", "refused"])
def test_a_report_prints_a_verified_or_dropped_access_finding_and_both_tiers_lint(home, verified, line):
    # The verified finding prints in section 4 through the access printer, the dropped one in section 6; the full tier
    # names the two accounts on the verified finding's own line, the sanitized tier never, and neither tier holds the
    # marker, a body hash or the nonce.
    from pathlib import Path

    from knight import report

    judged_scan(line=swap_line(actor_status=200 if line == "reads" else 403), account="actorzzq", owner_account="ownerzzq")
    verify_now(verified)
    notes = Path(__file__).parent / "fixtures" / "report" / "notes-lab.yaml"
    model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(notes))
    text = {}
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        raw = report.render(m, tier)
        text[tier] = raw.decode() if isinstance(raw, bytes) else str(raw)
        path, _ = report.write(m, tier, raw)
        assert report.lint(path, ENGAGEMENT, pub=verified[2], scope=verified[3], notes=notes) == [], tier
        assert MARKER not in text[tier] and BODY not in text[tier] and NONCE not in text[tier], tier
    assert [x for x in text["sanitized"].splitlines() if "actorzzq" in x or "ownerzzq" in x] == []
    if line == "reads":
        assert all("judged on the swap call" in text[tier] and "OWASP API Security Top 10 2023" in text[tier] for tier in text)
        assert any("actorzzq" in x and "ownerzzq" in x for x in text["full"].splitlines())
    else:
        assert all("Dropped" in text[tier] and "The replay is a separate request" not in text[tier] for tier in text)


def test_knight_findings_lists_the_verdict_on_an_access_finding(home, verified):
    entry = judged_scan()
    verify_now(verified)
    (f,) = findings.collect(ENGAGEMENT)
    lines = findings.LANES["web"].listing(f)
    assert lines[0].startswith(f"{f['id']}  verified")
    assert f"judged on the call entry {entry['seq']}" in lines[2] and lines[2].strip().startswith("reproduced by knight verify")


# --- refusals no test had seen ----------------------------------------------------------------------------
# The tests before left each refusal of verifier._judge_swaps and _append_swap unseen: deleting the
# refusal, or the `continue` after it, or turning its test, changed nothing these tests saw. Each test below holds one
# of them in its own words, called on _judge_swaps directly where knight verify cannot reach the state on its own.
OTHER_OBJECT = "/api/notes/2"


def judge_now(found: list[dict[str, Any]], run_id: str = "v1") -> list[Any]:
    from knight import verifier

    return verifier._judge_swaps(ENGAGEMENT, run_id, found)


def test_verify_judges_only_the_access_candidates_it_is_named_and_a_verdict_on_one_does_not_hold_back_another(home, verified):
    judged_scan(run_id="s1")
    judged_scan(run_id="s2", inputs=dict(SWAP_CALL["inputs"], object=OTHER_OBJECT))
    first, second = sorted(findings.collect(ENGAGEMENT), key=lambda f: f["location"]["path"])
    assert (first["location"]["path"], second["location"]["path"]) == (OBJECT, OTHER_OBJECT)
    (out,) = verify_now(verified, only=[first["id"]]).outcomes
    assert (out.finding, out.result) == (first["id"], "reproduced")
    # The verdict on the first moves it; the check under the append lock reads that entry as another finding's.
    (again,) = verify_now(verified, "v2").outcomes
    assert (again.finding, again.result) == (second["id"], "reproduced")
    assert sorted(v["data"]["finding"] for v in verdicts()) == sorted([first["id"], second["id"]])


def test_a_halted_engagement_gets_no_access_verdict(home, idle_daemons):
    judged_scan()
    (f,) = findings.collect(ENGAGEMENT)
    audit.halt(ENGAGEMENT, "a pin of part 6", "tester")
    (out,) = judge_now([f])
    assert out.result == "unrecorded" and out.reason == f"engagement {ENGAGEMENT!r} is halted, so no verdict is written"
    assert verdicts() == []


def test_a_listing_that_fails_at_the_head_gives_no_access_verdict(home, monkeypatch):
    judged_scan()
    (f,) = findings.collect(ENGAGEMENT)
    real = findings.collect_complete

    def failing(engagement: str, upto: Any = None, **kw: Any) -> Any:
        if upto is not None:
            raise findings.FindingError("a listing the pin refuses")
        return real(engagement, **kw)

    monkeypatch.setattr(findings, "collect_complete", failing)
    (out,) = judge_now([f])
    assert out.result == "unrecorded" and "findings.collect lists no finding at the head" in out.reason
    assert "a listing the pin refuses" in out.reason and verdicts() == []


def test_the_verdict_takes_the_finding_as_listed_at_the_head_not_as_handed_in(home):
    judged_scan(run_id="s1", line=swap_line(actor_status=403))
    (stale,) = findings.collect(ENGAGEMENT)
    newest = judged_scan(run_id="s2")
    (out,) = judge_now([stale])
    assert out.result == "reproduced"
    (v,) = verdicts()
    assert v["data"]["swap"] == {"source_entry": newest["seq"]}


def test_a_source_entry_the_chain_does_not_hold_gives_no_access_verdict(home):
    judged_scan()
    (f,) = findings.collect(ENGAGEMENT)
    lost = dict(f, id="lab-001-not-listed", sources=[dict(f["sources"][0], chain_seq=9999)])
    (out,) = judge_now([lost])
    assert out.result == "unrecorded" and "(it is not in the audit chain)" in out.reason and verdicts() == []


def test_a_source_record_that_cannot_be_read_gives_no_access_verdict(home, monkeypatch):
    judged_scan()
    (f,) = findings.collect(ENGAGEMENT)
    listed = findings.collect_complete(ENGAGEMENT)
    monkeypatch.setattr(findings, "collect_complete", lambda engagement, upto=None, **kw: listed)

    def unreadable(self: Any, data: Any) -> Any:
        raise records.RecordError("a record the pin refuses")

    monkeypatch.setattr(records.Reader, "read_record", unreadable)
    (out,) = judge_now([f])
    assert out.result == "unrecorded" and "cannot be read, so no verdict is written: a record the pin refuses" in out.reason
    # Commit 4's mutation: it is named as the swap call's record, since the choice of source reads a seed call's alone.
    assert out.reason.startswith(f"the record of the swap call that reported finding {f['id']} cannot be read"), out.reason
    assert verdicts() == []


def test_a_source_that_is_no_swap_call_gives_no_access_verdict(home):
    judged_scan()
    (f,) = findings.collect(ENGAGEMENT)
    zap = zap_scan()
    wrong = dict(f, id="lab-001-not-listed", sources=[dict(f["sources"][0], chain_seq=zap["seq"])])
    (out,) = judge_now([wrong])
    assert out.result == "unrecorded" and "is no swap record it may be judged on (it is not a call of the sign-in tool's swap, swaplist or seed profile)" in out.reason
    assert verdicts() == []


def test_a_record_the_judge_refuses_gives_no_access_verdict(home, monkeypatch):
    from knight import verifier
    from knight.verify import access

    judged_scan()
    (f,) = findings.collect(ENGAGEMENT)

    def refuses(row: Any, *, marked: bool, echoed: bool, older: bool = False) -> Any:
        raise access.JudgeError("a row the pin refuses")

    monkeypatch.setattr(verifier.access, "judge", refuses)
    (out,) = judge_now([f])
    assert out.result == "unrecorded" and "is one the judge refuses, so no verdict is written: a row the pin refuses" in out.reason
    assert verdicts() == []


def test_a_finding_the_head_does_not_list_gets_no_access_verdict(home, monkeypatch):
    judged_scan()
    (f,) = findings.collect(ENGAGEMENT)
    monkeypatch.setattr(findings, "collect_complete", lambda engagement, upto=None, **kw: [])
    (out,) = judge_now([f])
    assert out.result == "unrecorded" and f"finding {f['id']} is not one findings.collect lists at audit entry" in out.reason
    assert verdicts() == []


def test_knight_verify_judges_an_access_candidate_after_its_replays(home, verified, monkeypatch):
    # The path with replays to make (verifier.verify past `if not groups`): one stand-in group of one call, answered done
    # with no record, whose own judging is stubbed; the access candidate is still judged after it.
    from types import SimpleNamespace

    from knight import dispatch, verifier

    judged_scan()
    group = SimpleNamespace(findings=[], calls=lambda engagement, run_id: [{"run_id": run_id}])
    monkeypatch.setattr(verifier, "plan", lambda engagement, only=None, **kw: ([group], []))
    monkeypatch.setattr(verifier, "_judged", lambda groups: None)
    monkeypatch.setattr(verifier, "_signed", lambda groups, skipped, approvals: groups)
    monkeypatch.setattr(verifier, "_keyed", lambda groups, skipped, scope, engagement, run_id: groups)
    monkeypatch.setattr(dispatch, "execute_many", lambda calls, *a, **k: dispatch.Results(run.Result("done", dict(c)) for c in calls))
    monkeypatch.setattr(verifier, "_judge_group", lambda *a, **k: [])
    (out,) = verify_now(verified).outcomes
    assert out.result == "reproduced" and len(verdicts()) == 1


# The findings.py lines for access findings that no test reached (by the line trace): the rules an access
# finding's reproduce block keeps, its url rule, the profile-form refusals, and the refusals of a verdict entry's swap
# block. Each is held in its own words.


def verified_access(verified: Any) -> dict[str, Any]:
    judged_scan()
    verify_now(verified)
    (f,) = findings.collect(ENGAGEMENT)
    assert f["status"] == "verified" and findings.problems(f) == []
    return f


def test_each_rule_of_an_access_findings_reproduce_block_names_its_own_fault(home, verified):
    f = verified_access(verified)
    rep, ver = f["reproduce"], f["verification"]
    source = rep["swap"]["source_entry"]

    def faults(**change: Any) -> list[str]:
        return findings._access_reproduce_problems(dict(f, **change))

    assert faults(reproduce="not a block") == []
    assert faults(reproduce=dict(rep, replay_entry=None)) == [
        f"finding.reproduce: a block a swap verdict filled holds exactly {', '.join(findings.SWAP_REPRODUCE_FIELDS)}"]
    assert faults(reproduce=dict(rep, swap=5)) == [
        f"finding.reproduce.swap: does not hold exactly {', '.join(findings.SWAP_FIELDS)}, a chain entry"]
    assert f"finding.reproduce.chain_seq: {source + 1} is not the swap call's entry {source}" in faults(reproduce=dict(rep, chain_seq=source + 1))
    lost = dict(rep, swap={"source_entry": 9999}, chain_seq=9999)
    assert "finding.reproduce.swap.source_entry: 9999 is not a swap call that reported the finding" in faults(reproduce=lost)
    # A newer source before the verdict is no fault of the document: the document does not say which source is a seed
    # call, and a planted seed's verdict may cite it under a newer swap. Which source a verdict rests on the chain
    # reader holds (findings.access_source, the stale test above it).
    later = dict(f["sources"][0], chain_seq=source + 5)
    assert faults(sources=[*f["sources"], later], verification=dict(ver, chain_seq=source + 10)) == []
    assert faults(verification=dict(ver, chain_seq=source)) == [f"finding.verification.chain_seq: {source} is not after the swap call's entry {source}"]
    assert faults(verification=dict(ver, evidence_sha256="0" * 64)) == [
        f"finding.verification.evidence_sha256: {'0' * 64} is not the swap call's evidence {rep['evidence_sha256']}"]


def test_an_access_finding_whose_url_is_not_the_one_its_fields_give_breaks_its_rules(home, verified):
    f = verified_access(verified)
    moved = dict(f, location=dict(f["location"], url="http://elsewhere.lab.test/"))
    assert "finding.location.url: it is not the url the finding's own fields give" in findings.problems(moved)


def test_a_swap_call_out_of_the_profiles_form_has_no_place_and_files_no_access_finding():
    assert findings.access_place({"target": TARGET}) is None
    assert findings.access_place({"inputs": dict(SWAP_CALL["inputs"])}) is None
    with pytest.raises(findings.FindingError, match="a swap call out of the profile's form files no access finding"):
        findings.candidate_access(ENGAGEMENT, {"target": TARGET, "inputs": dict(SWAP_CALL["inputs"], scheme="ftp")}, {})


def test_a_verdict_swap_block_on_no_access_finding_or_out_of_form_is_refused_in_its_own_words(home):
    entry = judged_scan()
    (f,) = findings.collect(ENGAGEMENT)
    reader = records.open(ENGAGEMENT).unlock()
    verdict = {"seq": entry["seq"] + 1, "kind": "finding_replayed", "time": entry["time"], "data": {"swap": {"source_entry": entry["seq"]}}}
    with pytest.raises(findings.FindingError, match="holds a swap block, and the finding is no access finding"):
        findings._swap_judged_again(reader, {"id": "lab-001-zap", "standards": {"cwe": 79}}, verdict, {entry["seq"]: entry})
    wide = dict(verdict, data={"swap": {"source_entry": entry["seq"], "replay": 1}})
    with pytest.raises(findings.FindingError, match="holds a swap block that does not hold exactly source_entry"):
        findings._swap_judged_again(reader, f, wide, {entry["seq"]: entry})

    class Unreadable:
        def read_record(self, data: Any) -> Any:
            raise records.RecordError("a record the pin refuses")

    with pytest.raises(findings.FindingError, match="whose record cannot be read: a record the pin refuses"):
        findings._swap_judged_again(Unreadable(), f, verdict, {entry["seq"]: entry})  # type: ignore[arg-type]


def test_a_verdict_naming_evidence_that_is_not_its_swap_calls_stops_the_listing(home):
    entry = judged_scan()
    (f,) = findings.collect(ENGAGEMENT)
    v = forged(f, entry["seq"])
    audit.append(ENGAGEMENT, v["kind"], dict(v["data"], evidence_sha256="0" * 64))
    with pytest.raises(findings.FindingError, match="names evidence that is not its swap call's"):
        findings.collect(ENGAGEMENT)


def test_a_verdict_on_a_record_the_judge_refuses_stops_the_listing(home, monkeypatch):
    from knight.verify import access

    entry = judged_scan()
    (f,) = findings.collect(ENGAGEMENT)
    forged(f, entry["seq"])

    def refuses(row: Any, *, marked: bool, echoed: bool, older: bool = False) -> Any:
        raise access.JudgeError("a row the pin refuses")

    monkeypatch.setattr(findings.access, "judge", refuses)
    with pytest.raises(findings.FindingError, match="names a swap record the judge refuses: a row the pin refuses"):
        findings.collect(ENGAGEMENT)


def test_a_verdict_on_a_swap_call_older_than_the_newest_moves_nothing(home):
    older = judged_scan(run_id="s1")
    judged_scan(run_id="s2")
    (f,) = findings.collect(ENGAGEMENT)
    forged(f, older["seq"])
    (after,) = findings.collect(ENGAGEMENT)
    assert after["status"] == "candidate" and after["reproduce"] == {} and after["verification"] is None


# Stage 1's run 2 survivors, run at b2205cac1 without the pins above.


def test_an_access_finding_moved_with_an_empty_reproduce_block_names_it_unjudged(home, verified):
    f = verified_access(verified)
    assert findings._access_reproduce_problems(dict(f, reproduce={})) == [
        "finding.reproduce: no verdict fills an access finding's reproduce block yet"]
    assert findings._access_reproduce_problems(dict(f, reproduce={}, status="candidate", verification=None)) == []


@pytest.mark.parametrize("change", [
    {"scheme": "ftp"}, {"port": "8080"}, {"port": 0}, {"port": 65536}, {"method": "POST"}, {"object": 7}, {"object": "/api/../notes"},
], ids=["scheme", "port not a number", "port 0", "port over 65535", "method", "object not text", "object out of form"])
def test_each_part_of_a_swap_calls_place_out_of_form_alone_gives_no_place(change):
    assert findings.access_place({"target": TARGET, "inputs": dict(SWAP_CALL["inputs"])}) is not None
    assert findings.access_place({"target": TARGET, "inputs": dict(SWAP_CALL["inputs"], **change)}) is None


def test_an_access_findings_id_is_the_hash_of_its_sorted_key_and_stays_what_the_chain_holds():
    # Verdict entries name a finding by this id, so the same call must give the same id in every version.
    place = findings.access_place({"target": TARGET, "inputs": dict(SWAP_CALL["inputs"])})
    assert findings.access_finding_id(ENGAGEMENT, TARGET, place, "other", "owner") == "F-4c15105e51423bf032a5881e"




def test_an_access_finding_with_no_found_by_or_location_mapping_is_read_without_a_fault(home, verified):
    f = verified_access(verified)
    assert findings.ACCESS_NOT_SWAP in findings._access_problems(dict(f, found_by=None))
    assert findings.ACCESS_URL not in findings._access_problems(dict(f, location=None, found_by=dict(f["found_by"])))


@pytest.mark.parametrize("change", [{"host": 7}, {"scheme": "ftp"}, {"port": "8080"}, {"path": None}],
                         ids=["host", "scheme", "port", "path"])
def test_the_url_rule_reads_only_a_whole_location(home, verified, change):
    f = verified_access(verified)
    loc = dict(f["location"], url="http://elsewhere.lab.test/", **change)
    assert findings.ACCESS_URL not in findings._access_problems(dict(f, location=loc))


def test_each_part_of_a_swap_block_and_its_sources_is_held_alone(home, verified):
    f = verified_access(verified)
    rep, ver = f["reproduce"], f["verification"]
    source = rep["swap"]["source_entry"]
    out_of_form = f"finding.reproduce.swap: does not hold exactly {', '.join(findings.SWAP_FIELDS)}, a chain entry"

    def faults(**change: Any) -> list[str]:
        return findings._access_reproduce_problems(dict(f, **change))

    assert faults(reproduce=dict(rep, swap={"source_entry": source, "replay": 1})) == [out_of_form]
    assert faults(reproduce=dict(rep, swap={"source_entry": str(source)})) == [out_of_form]
    # A source that is no mapping, or whose entry is no whole number, is no source a block may name.
    assert faults(sources=[*f["sources"], "not a source"]) == []
    assert faults(sources=[*f["sources"], dict(f["sources"][0], chain_seq=str(source + 1))]) == []
    # A source newer than the verdict does not make the block's call stale.
    assert faults(sources=[*f["sources"], dict(f["sources"][0], chain_seq=ver["chain_seq"] + 5)]) == []
    # A rejection is held to come after the call too.
    rejected = dict(ver, result="rejected", chain_seq=source)
    assert faults(verification=rejected) == [f"finding.verification.chain_seq: {source} is not after the swap call's entry {source}"]


# The verifier pass's last survivors, in _append_swap's check under the append lock.


@pytest.mark.parametrize("result", ["reproduced", "not_reproduced"])
def test_a_verdict_that_lands_on_the_finding_between_the_read_and_the_append_holds_the_second_back(home, verified, monkeypatch, result):
    from knight.verify import access

    entry = judged_scan()
    (f,) = findings.collect(ENGAGEMENT)
    reason = access.ACTOR_READS if result == "reproduced" else access.ACTOR_REFUSED
    late = landing(monkeypatch, lambda: forged(f, entry["seq"], result=result, reason=reason))
    (out,) = verify_now(verified).outcomes
    assert out.result == "unrecorded" and f"finding {f['id']} was already moved by audit entry {late[0]['seq']}" in out.reason
    assert [v["seq"] for v in verdicts()] == [late[0]["seq"]]


def test_a_dropped_access_finding_a_later_swap_reports_again_gets_its_new_verdict(home, verified):
    judged_scan(run_id="s1", line=swap_line(actor_status=403))
    (dropped,) = verify_now(verified).outcomes
    assert dropped.result == "not_reproduced"
    newer = judged_scan(run_id="s2")
    (again,) = verify_now(verified, "v2").outcomes
    assert again.result == "reproduced", again.reason
    assert [v["data"]["swap"] for v in verdicts()][-1] == {"source_entry": newer["seq"]}


def test_a_verified_access_finding_a_later_swap_reports_again_is_not_moved_twice(home):
    first = judged_scan(run_id="s1")
    (f,) = findings.collect(ENGAGEMENT)
    moved = forged(f, first["seq"])
    judged_scan(run_id="s2")
    (f,) = findings.collect(ENGAGEMENT)
    (out,) = judge_now([f])
    assert out.result == "unrecorded" and f"was already moved by audit entry {moved['seq']}" in out.reason
    assert len(verdicts()) == 1


def test_a_swap_call_whose_entry_is_not_the_chains_gives_no_access_verdict(home):
    from knight import verifier
    from knight.verify import access

    entry = judged_scan()
    (f,) = findings.collect(ENGAGEMENT)
    out = verifier._append_swap(ENGAGEMENT, f, dict(entry, hash="0" * 64), f["sources"][0]["evidence_sha256"], "reproduced",
                                access.ACTOR_READS, "v1", {f["id"]: f}, entry["seq"])
    assert out.result == "unrecorded"
    assert out.reason == f"source entry {entry['seq']} for finding {f['id']} is not that call in the audit chain, so no verdict is written"
    assert verdicts() == []


def test_a_verdict_that_would_break_the_findings_schema_is_not_written(home, monkeypatch):
    from knight import verifier
    from knight.verify import access

    entry = judged_scan()
    (f,) = findings.collect(ENGAGEMENT)
    monkeypatch.setattr(findings, "problems", lambda doc: ["a fault the pin plants"])
    out = verifier._append_swap(ENGAGEMENT, f, entry, f["sources"][0]["evidence_sha256"], "reproduced", access.ACTOR_READS, "v1",
                                {f["id"]: f}, entry["seq"])
    assert out.result == "unrecorded" and "with this verdict (a fault the pin plants), so no verdict is written" in out.reason
    assert verdicts() == []


# Stage 1's later survivors, run at b2205cac1 with the tests above: the source check's refusals were
# seen only as "some refusal", so turning one test let the next refusal answer in its place; a verdict citing no entry
# before it, or no swap block at all, was never written; and the listing's count and reason were never read in full.


def test_each_refusal_of_the_source_check_answers_in_its_own_words(home):
    entry = judged_scan()
    (f,) = findings.collect(ENGAGEMENT)
    body = records.open(ENGAGEMENT).read_record(entry["data"])
    assert findings.swap_source_problem(f, entry, body) is None
    not_done = "it is not a done call the audit chain vouches for"
    assert findings.swap_source_problem(f, dict(entry, data=None), body) == not_done
    assert findings.swap_source_problem(f, dict(entry, kind="finding_replayed"), body) == not_done
    assert findings.swap_source_problem(f, dict(entry, data=dict(entry["data"], status="failed")), body) == not_done
    assert findings.swap_source_problem(dict(f, sources=[]), entry, body) == "it is not a swap call that reported the finding"
    elsewhere = dict(body, call=dict(body["call"], target="other.lab.test"))
    assert findings.swap_source_problem(f, entry, elsewhere) == "its record is not of the finding's engagement and target"


@pytest.mark.parametrize("source", ["same", "absent", "text"])
def test_a_verdict_naming_a_source_that_is_no_entry_before_it_is_refused(home, source):
    entry = judged_scan()
    (f,) = findings.collect(ENGAGEMENT)
    reader = records.open(ENGAGEMENT).unlock()
    named = {"same": entry["seq"], "absent": entry["seq"], "text": str(entry["seq"])}[source]
    seq = entry["seq"] if source == "same" else entry["seq"] + 1
    by_seq = {} if source == "absent" else {entry["seq"]: entry}
    verdict = {"seq": seq, "kind": "finding_replayed", "time": entry["time"],
               "data": {"swap": {"source_entry": named}, "evidence_sha256": f["sources"][0]["evidence_sha256"]}}
    with pytest.raises(findings.FindingError, match=f"names source entry {re.escape(repr(named))}, and it is not an entry before the verdict"):
        findings._swap_judged_again(reader, f, verdict, by_seq)


def test_a_verdict_on_an_access_finding_with_no_swap_block_stops_the_listing(home):
    entry = judged_scan()
    (f,) = findings.collect(ENGAGEMENT)
    v = forged(f, entry["seq"])
    audit.append(ENGAGEMENT, v["kind"], {k: x for k, x in v["data"].items() if k != "swap"})
    with pytest.raises(findings.FindingError, match="holds a swap block that does not hold exactly source_entry"):
        findings.collect(ENGAGEMENT)


def test_an_access_findings_listing_counts_its_records_and_quotes_its_verdicts_reason(home, verified):
    from knight.verify import access

    f = verified_access(verified)
    ver, rep = f["verification"], f["reproduce"]
    lines = findings.LANES["web"].listing(f)
    assert lines[1].endswith("  seen in 1 record")
    assert lines[2] == (f"{'':<28}reproduced by knight verify in entry {ver['chain_seq']}, judged on the call entry {rep['chain_seq']}: "
                        f"{access.ACTOR_READS}")
    assert findings.LANES["web"].listing(dict(f, sources=f["sources"] * 2))[1].endswith("  seen in 2 records")
    # A tester's rejection of a candidate gives a verification block and leaves the reproduce block empty: no verdict line.
    assert len(findings.LANES["web"].listing(dict(f, status="dropped", reproduce={}))) == 2


# findings.collect_complete needs the operator's public key
# once the chain holds a finding rejection, and verifier.swaps and _judge_swaps pass the key verify was given. Failed
# without it (both reads keyless): the listing of the access candidates refused the engagement, so no verdict.


@pytest.mark.parametrize("replays", [False, True], ids=["no replays", "after replays"])
def test_knight_verify_judges_an_access_candidate_beside_a_signed_rejection_of_another(home, verified, capsys, monkeypatch, replays):
    from types import SimpleNamespace

    from knight import cli, dispatch, verifier

    if replays:
        # The path with replays to make, as the after-replays test above stands it in: one group of one call, answered
        # done with no record, whose own judging is stubbed; the access candidate is judged after it.
        group = SimpleNamespace(findings=[], calls=lambda engagement, run_id: [{"run_id": run_id}])
        monkeypatch.setattr(verifier, "plan", lambda engagement, only=None, **kw: ([group], []))
        monkeypatch.setattr(verifier, "_judged", lambda groups: None)
        monkeypatch.setattr(verifier, "_signed", lambda groups, skipped, approvals: groups)
        monkeypatch.setattr(verifier, "_keyed", lambda groups, skipped, scope, engagement, run_id: groups)
        monkeypatch.setattr(dispatch, "execute_many", lambda calls, *a, **k: dispatch.Results(run.Result("done", dict(c)) for c in calls))
        monkeypatch.setattr(verifier, "_judge_group", lambda *a, **k: [])
    judged_scan(run_id="s1")
    judged_scan(run_id="s2", inputs=dict(SWAP_CALL["inputs"], object=OTHER_OBJECT))
    kept, rejected = sorted(findings.collect(ENGAGEMENT), key=lambda f: f["location"]["path"])
    assert (kept["location"]["path"], rejected["location"]["path"]) == (OBJECT, OTHER_OBJECT)
    _, private, public, path = verified
    assert cli.main(["findings", "reject", ENGAGEMENT, rejected["id"], "--reason", "the second note is the owner's to share",
                     "--scope", str(path), "--key", str(private), "--pub", str(public)]) == 0, capsys.readouterr().err
    assert [e["data"]["finding"] for e in audit.entries(ENGAGEMENT) if e["kind"] == "finding_rejected"] == [rejected["id"]]
    (out,) = verify_now(verified).outcomes
    assert (out.finding, out.result) == (kept["id"], "reproduced"), out
    assert [v["data"]["finding"] for v in verdicts()] == [kept["id"]]
    got = {f["id"]: f for f in findings.collect(ENGAGEMENT, public_key=public)}
    assert (got[kept["id"]]["status"], got[rejected["id"]]["status"]) == ("verified", "dropped")


# A marker that is also in the read's own request, here its
# object path, and an honest target that answers the non-owner's read with a 200 refusal page echoing the path. The
# tool found the marker in that page, the judge took the refusal for the owner's object, and knight verify wrote a
# verified access finding on a target that refused the read. Failed before: reproduced, and the finding verified.
def test_a_marker_the_read_itself_carries_is_refused_before_any_password_and_never_judged(home, verified):
    import copy

    from knight import profile
    from knight.verify import access
    from test_run_signin import CUSTOMER, OWNER, SWAP, item_of, swap_profile

    # A record the tool wrote before the call side refused such a call: the actor's 200 page, another body than the
    # owner's, held the marker only because it echoed the path.
    (row,) = [{"target": "juice-shop.lab.test", **r} for r in parse.swap_v1(swap_line())]
    echoed_page = {"status": 200, "body_sha256": "f" * 64, "body_bytes": 60, "marker_seen": True}
    row["rounds"] = [dict(r, actor=echoed_page) for r in row["rounds"]]
    judged_scan(swaps=[row], inputs=dict(SWAP_CALL["inputs"], object="/api/notes/" + MARKER))
    (out,) = verify_now(verified).outcomes
    assert out.result == "inconclusive", out
    assert out.reason == access.MARKER_ECHOED
    (f,) = findings.collect(ENGAGEMENT)
    assert f["status"] == "candidate" and f["verification"] is None
    # The call side: a swap whose marker its read would carry is refused in fixed words before any password is
    # opened, whether the marker is in the path, letter case aside, in its query, in the Host header's name, in the
    # tool's own header words, or the session's name.
    scope_accounts = {"accounts": [CUSTOMER, OWNER], "access_control": [item_of(SWAP)]}
    marker = SWAP["inputs"]["marker"]
    for change in ({"object": "/api/notes/" + marker}, {"object": "/api/notes/" + marker.upper()}, {"object": "/api/notes/1?q=" + marker},
                   {"marker": "juice-shop"}, {"marker": "knight-replay"}):
        with pytest.raises(profile.ProfileError) as refused:
            run.account_slots(swap_profile(), dict(copy.deepcopy(SWAP), inputs=dict(SWAP["inputs"], **change)), 3000, scope_accounts)
        assert str(refused.value) == run.MARKER_IN_REQUEST, change
    step = dict(CUSTOMER["signin"], session={"kind": "bearer", "name": "session_token"})
    named = {"accounts": [dict(CUSTOMER, signin=step), dict(OWNER, signin=step)], "access_control": [item_of(SWAP)]}
    with pytest.raises(profile.ProfileError) as refused:
        run.account_slots(swap_profile(), dict(copy.deepcopy(SWAP), inputs=dict(SWAP["inputs"], marker="session_token")), 3000, named)
    assert str(refused.value) == run.MARKER_IN_REQUEST
    # The control: the swap's own marker, on none of those, still fills its slots.
    assert run.account_slots(swap_profile(), copy.deepcopy(SWAP), 3000, scope_accounts)["account.session_name"] == "token"


# A session sent as a named cookie puts the scope's
# cookie_name on the wire, `Cookie: <cookie_name>=`, and the run loop read the session's name alone. A marker inside
# the cookie's name was sent on every actor read and refused by neither check. Failed before: the slots were filled.
def test_a_marker_in_the_cookie_name_a_swap_read_sends_is_refused_before_any_password():
    import copy

    from knight import profile
    from test_run_signin import CUSTOMER, OWNER, SWAP, item_of, swap_profile

    step = dict(CUSTOMER["signin"], session={"kind": "bearer", "name": "token", "send": "cookie", "cookie_name": "shop_session_id"})
    named = {"accounts": [dict(CUSTOMER, signin=step), dict(OWNER, signin=step)], "access_control": [item_of(SWAP)]}
    for marker in ("shop_session", "SHOP_SESSION_ID"):
        with pytest.raises(profile.ProfileError) as refused:
            run.account_slots(swap_profile(), dict(copy.deepcopy(SWAP), inputs=dict(SWAP["inputs"], marker=marker)), 3000, named)
        assert str(refused.value) == run.MARKER_IN_REQUEST, marker
    # The control: the swap's own marker is in no part of that read, and the cookie's name is in its send slot.
    assert run.account_slots(swap_profile(), copy.deepcopy(SWAP), 3000, named)["account.session_send"] == "cookie:shop_session_id"


# The judge once took its mode from the record, not the call. A call naming a marker, filed with a record whose reads
# held no marker's answer and whose actor got the owner's body, was judged on body hashes alone and verified. Failed
# before: reproduced, and the finding verified.
def test_a_record_that_answers_no_marker_for_a_call_that_named_one_gets_no_verdict(home, verified):
    (row,) = [{"target": "juice-shop.lab.test", **r} for r in parse.swap_v1(swap_line())]
    row["rounds"] = [{who: dict(read, marker_seen=None) for who, read in r.items()} for r in row["rounds"]]
    assert "marker" in SWAP_CALL["inputs"]
    judged_scan(swaps=[row])
    (out,) = verify_now(verified).outcomes
    assert out.result == "unrecorded" and "as the call named it" in out.reason, out
    (f,) = findings.collect(ENGAGEMENT)
    assert f["status"] == "candidate" and f["verification"] is None


# Each caller of the judge passing marked=True, whatever the call
# said, survived, since every call the tests above file names a marker. The swap profile requires one, so the run loop
# makes no call without it, but the judge's docstring and known-gaps.md' marker row keep the body hash mode for a call
# that names none. This holds both callers to the call's own word: knight verify judges such a call on body hashes, and
# the reader judges the verdict again the same way.
def test_a_call_that_names_no_marker_is_judged_on_body_hashes_by_both_callers(home, verified):
    from knight.verify import access

    (row,) = [{"target": "juice-shop.lab.test", **r} for r in parse.swap_v1(swap_line())]
    row["rounds"] = [{who: dict(read, marker_seen=None) for who, read in r.items()} for r in row["rounds"]]
    judged_scan(swaps=[row], inputs={k: v for k, v in SWAP_CALL["inputs"].items() if k != "marker"})
    (out,) = verify_now(verified).outcomes
    assert (out.result, out.reason) == ("reproduced", access.ACTOR_READS), out
    (f,) = findings.collect(ENGAGEMENT)
    assert f["status"] == "verified" and f["verification"]["reason"] == access.ACTOR_READS


# --- The seeded read's finding and its verdict ------------------------
# A finished seed call files the same access finding a swap call of the same pair and object files, with its own
# found_by, and knight verify judges it on the seed call's own record with access.judge_seed, the judge its call's
# profile names. Once a seeded read planted its canary on a finding, the
# verdict rests on the newest such read and no swap call decides it (findings.access_source).
# Each test below failed before 4c: the reader filed no candidate from a seed call, and the
# judge had no seed table; those marked round 1 failed on the fix before as well.

SEED_CALL = dict(SWAP_CALL, run_id="d1", profile="seed",
                 inputs={"scheme": "http", "port": 8080, "object": OBJECT, "seed_field": "knight_seed"})
CANARY_SHA256 = hashlib.sha256(b"0123456789abcdef0123456789abcdef").hexdigest()


def seed_line(actor_status: int = 200, none_status: int = 401, written: int = 204, owner_seen: bool = True) -> bytes:
    """The seed mode's one line: the write's status, the canary's hash and three rounds, the canary seen where served
    (with `owner_seen` False, nowhere: an object that ignored the write)."""
    owner = {"status": 200, "body_sha256": BODY, "body_bytes": 42, "canary_seen": owner_seen}
    actor = owner if actor_status == 200 else {"status": actor_status, "body_sha256": "d" * 64, "body_bytes": 20, "canary_seen": False}
    none = owner if none_status == 200 else {"status": none_status, "body_sha256": "e" * 64, "body_bytes": 30, "canary_seen": False}
    one = {"owner": owner, "actor": actor, "none": none}
    return json.dumps({"owner_signin_status": 200, "actor_signin_status": 200, "checks": [SHOWN, SHOWN], "seed_status": written, "canary_sha256": CANARY_SHA256,
                       "rounds": [one, one, one], "error": None, "nonce": NONCE}).encode() + b"\n"


def seed_scan(run_id: str = "d1", line: bytes | None = None, **call: Any) -> dict[str, Any]:
    """A finished seed call on the verify target, its line stored and its record written as the run loop writes one."""
    raw = seed_line() if line is None else line
    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, raw)
    whole = dict(SEED_CALL, run_id=run_id, target="juice-shop.lab.test", **call)
    rows = [{"target": whole["target"], **r} for r in parse.seed_v1(raw)]
    extra = {"account": whole["account"], "owner_account": whole["owner_account"]}
    run.write_record(run.Result("done", whole, evidence_sha256=ev, swaps=rows), extra)
    return last_call()


def test_a_seed_call_files_the_access_finding_under_its_own_profile_and_verify_judges_it_on_the_canary(home, verified):
    from knight.verify import access

    entry = seed_scan()
    (f,) = findings.collect(ENGAGEMENT)
    assert f["status"] == "candidate" and findings.is_access(f) and findings.problems(f) == []
    assert f["found_by"] == {"lane": "web", "tool": "signin", "profile": "seed", "parser": "seed_v1"}
    # One id for the pair and the object, whatever profile read it: a swap of them adds its source to the one finding.
    judged_scan(run_id="s9")
    (both,) = findings.collect(ENGAGEMENT)
    assert both["id"] == f["id"] and len(both["sources"]) == 2 and both["found_by"]["profile"] == "seed"
    # The verdict rests on the seeded read that planted its canary, though a swap call
    # reported the finding after it, and the reader judges the verdict again the same way.
    (out,) = verify_now(verified).outcomes
    assert (out.result, out.reason) == ("reproduced", access.CANARY_READS), out
    (g,) = findings.collect(ENGAGEMENT)
    assert g["status"] == "verified" and g["verification"]["reason"] == access.CANARY_READS and findings.problems(g) == []
    assert g["reproduce"]["swap"]["source_entry"] == entry["seq"] != last_call()["seq"]


@pytest.mark.parametrize(("line", "reason"), [("refused", "CANARY_REFUSED"), ("public", "CANARY_PUBLIC")])
def test_knight_verify_drops_a_seeded_finding_the_canary_does_not_hold(home, verified, line, reason):
    from knight.verify import access

    seed_scan(line=seed_line(actor_status=403) if line == "refused" else seed_line(none_status=200))
    (out,) = verify_now(verified).outcomes
    assert (out.result, out.reason) == ("not_reproduced", getattr(access, reason))
    (f,) = findings.collect(ENGAGEMENT)
    assert f["status"] == "dropped" and findings.problems(f) == []


def test_a_failed_plant_never_drops_a_finding(home, verified):
    from knight.verify import access

    seed_scan(line=seed_line(actor_status=403, written=403))
    (out,) = verify_now(verified).outcomes
    assert (out.result, out.reason) == ("inconclusive", access.CANARY_NOT_PLANTED)
    (f,) = findings.collect(ENGAGEMENT)
    assert f["status"] == "candidate"


def test_once_a_seeded_read_dropped_a_finding_a_later_marker_read_never_verifies_it(home, verified):
    # The target serves the marker to the actor and refuses the actor the
    # object. The seeded read drops the finding rightly; a later swap call of the same pair and object files it again
    # (a later source reopens a drop), and its marker would verify it. The verdict rests on the seeded read again.
    from knight.verify import access

    entry = seed_scan(line=seed_line(actor_status=403))
    (out,) = verify_now(verified).outcomes
    assert out.result == "not_reproduced"
    judged_scan(run_id="s2")
    (out,) = verify_now(verified, "v2").outcomes
    assert (out.result, out.reason) == ("not_reproduced", access.CANARY_REFUSED), out
    (f,) = findings.collect(ENGAGEMENT)
    assert f["status"] == "dropped" and f["reproduce"]["swap"]["source_entry"] == entry["seq"] and findings.problems(f) == []


# The natural order, a swap first. A target that serves the marker to the actor gets a
# verified finding from the swap; a seeded read that planted its canary after that verdict returns the finding to a
# candidate, and knight verify then judges it on the canary, which the actor was refused, so it is dropped.
def test_a_seeded_read_that_planted_after_a_swap_verdict_returns_the_finding_and_the_canary_decides_it(home, verified):
    from knight.verify import access

    judged_scan()
    (out,) = verify_now(verified).outcomes
    assert (out.result, out.reason) == ("reproduced", access.ACTOR_READS)
    entry = seed_scan(line=seed_line(actor_status=403))
    (f,) = findings.collect(ENGAGEMENT)
    assert f["status"] == "candidate" and f["verification"] is None and findings.problems(f) == []
    # Without the reopen a reader keeps the first verdict: collect(reopen=False) reads the chain as before the rule.
    (kept,) = findings.collect(ENGAGEMENT, reopen=False)
    assert kept["status"] == "verified"
    (out,) = verify_now(verified, "v2").outcomes
    assert (out.result, out.reason) == ("not_reproduced", access.CANARY_REFUSED), out
    (g,) = findings.collect(ENGAGEMENT)
    assert g["status"] == "dropped" and g["reproduce"]["swap"]["source_entry"] == entry["seq"] and findings.problems(g) == []
    assert len(verdicts()) == 2


# Only a verdict on a swap is reopened by a later planted seed; a finding verified on a seed keeps its verdict,
# as every verified finding keeps its verdict on a later scan.
def test_a_later_planted_seed_leaves_a_seed_verified_finding_verified(home, verified):
    from knight.verify import access

    seed_scan()
    (out,) = verify_now(verified).outcomes
    assert (out.result, out.reason) == ("reproduced", access.CANARY_READS)
    seed_scan(run_id="d2", line=seed_line(actor_status=403))
    (f,) = findings.collect(ENGAGEMENT)
    assert f["status"] == "verified" and f["verification"]["reason"] == access.CANARY_READS and findings.problems(f) == []
    assert verify_now(verified, "v2").outcomes == []


# A seeded read that planted nothing showed nothing, so it
# neither reopens a swap's verdict nor keeps a later swap from deciding; and a seeded read after a verdict is no source
# that verdict rests on, so the reader judges the verdict on what was before it.
def test_a_seeded_read_that_planted_nothing_leaves_the_swap_to_decide(home, verified):
    from knight.verify import access

    judged_scan()
    (out,) = verify_now(verified).outcomes
    assert (out.result, out.reason) == ("reproduced", access.ACTOR_READS)
    seed_scan(line=seed_line(actor_status=403, written=405))
    (f,) = findings.collect(ENGAGEMENT)
    assert f["status"] == "verified" and f["verification"]["reason"] == access.ACTOR_READS and findings.problems(f) == []


def test_a_swap_after_a_seeded_read_that_planted_nothing_verifies_the_finding(home, verified):
    from knight.verify import access

    seed_scan(line=seed_line(written=200, owner_seen=False))
    (out,) = verify_now(verified).outcomes
    assert (out.result, out.reason) == ("inconclusive", access.CANARY_NOT_PLANTED)
    entry = judged_scan(run_id="s2")
    (out,) = verify_now(verified, "v2").outcomes
    assert (out.result, out.reason) == ("reproduced", access.ACTOR_READS), out
    (f,) = findings.collect(ENGAGEMENT)
    assert f["status"] == "verified" and f["reproduce"]["swap"]["source_entry"] == entry["seq"] and findings.problems(f) == []


def test_a_verdict_on_a_swap_after_a_planted_seed_is_stale_and_moves_nothing(home, verified):
    # A verdict entry the verifier would never write (it judges the planted seed) names the swap: the reader reads it as
    # stale, as it reads a verdict on a source that is not the newest, and it moves nothing.
    from knight.verify import access

    seed_scan(line=seed_line(actor_status=403))
    swap = judged_scan(run_id="s2")
    (f,) = findings.collect(ENGAGEMENT)
    audit.append(ENGAGEMENT, "finding_replayed", {
        "finding": f["id"], "replay_entry": None, "run_id": "v9", "record": None, "record_sha256": None,
        "evidence_sha256": f["sources"][-1]["evidence_sha256"], "swap": {"source_entry": swap["seq"]},
        "result": "reproduced", "reason": access.ACTOR_READS, "by": dict(findings.VERIFIER)})
    (g,) = findings.collect(ENGAGEMENT)
    assert g["status"] == "candidate" and g["verification"] is None


def test_a_seeded_record_handed_to_the_marker_judge_or_a_swap_record_to_the_seed_judge_is_refused():
    from knight.verify import access

    (seed,) = parse.seed_v1(seed_line())
    (swap,) = parse.swap_v1(swap_line())
    with pytest.raises(access.JudgeError, match="judge_seed judges"):
        access.judge(seed, marked=True, echoed=False)
    with pytest.raises(access.JudgeError, match="not a seed record"):
        access.judge_seed(swap)


def test_a_seed_verified_finding_is_never_retested_by_name(home, verified):
    from knight import verifier

    seed_scan()
    (out,) = verify_now(verified).outcomes
    assert out.result == "reproduced", out
    (f,) = findings.collect(ENGAGEMENT)
    with pytest.raises(verifier.VerifierError) as refused:
        verifier.verify(ENGAGEMENT, "r1", verified[0], verified[2], retest=[f["id"]])
    assert str(refused.value) == verifier.RETEST_ACCESS.format(fid=f["id"])


# A seed call is a call that may report an access finding again, so one that lands
# between knight verify's read and its verdict holds the verdict back, as a swap call does.
def test_a_seed_call_that_lands_between_the_read_and_the_verdict_writes_no_verdict(home, verified, monkeypatch):
    judged_scan(run_id="s1")
    late = landing(monkeypatch, lambda: seed_scan(run_id="d9"))
    (out,) = verify_now(verified).outcomes
    assert out.result == "unrecorded" and f"may have been reported again by audit entry {late[0]['seq']}" in out.reason
    assert verdicts() == []


# Two knight verify runs meet on a finding that a planted seed
# returned to a candidate. Both read it a candidate; the second's verdict on the seed call lands between the first's
# read and its append, and the first must then write none: its seed arm admits only a verdict on a source after the
# last verdict, and this seed call is before the second's.
def test_two_verify_runs_that_meet_on_a_seed_reopened_finding_write_one_verdict(home, verified, monkeypatch):
    from knight import verifier
    from knight.verify import access

    swap = judged_scan()
    (out,) = verify_now(verified).outcomes
    assert (out.result, out.reason) == ("reproduced", access.ACTOR_READS)
    seed = seed_scan(line=seed_line(actor_status=403))
    real, ran = verifier._append_swap, []

    def second_first(*a: Any, **k: Any) -> Any:
        # Marked before the second run starts, so its own append, which comes through here too, goes straight on.
        if not ran:
            ran.append(None)
            ran[0] = verify_now(verified, "v3").outcomes
        return real(*a, **k)

    monkeypatch.setattr(verifier, "_append_swap", second_first)
    (out,) = verify_now(verified, "v2").outcomes
    ((inner,),) = ran
    assert (inner.result, inner.reason) == ("not_reproduced", access.CANARY_REFUSED), inner
    (moved,) = [e for e in verdicts() if e["data"]["run_id"] == "v3"]
    assert out.result == "unrecorded" and out.reason == (f"finding {out.finding} was already moved by audit entry {moved['seq']}, "
                                                         "so no second verdict is written"), out
    assert [(e["data"]["run_id"], e["data"]["swap"]["source_entry"]) for e in verdicts()] == [("v1", swap["seq"]), ("v3", seed["seq"])]


def test_reported_after_counts_a_seed_call_for_an_access_finding():
    access_f = {"target": TARGET, "standards": {"type": findings.ACCESS_TYPE}}
    seed = {"status": "done", "lane": "web", "tool": "signin", "profile": "seed", "target": TARGET}
    assert findings.reported_after(access_f, 2, [{"kind": "call", "seq": 5, "data": seed}]) == 5
    assert findings.reported_after(access_f, 2, [{"kind": "call", "seq": 5, "data": dict(seed, lane="ai")}]) is None


# An access finding's found_by names one of the two pairs with that pair's own parser.
def test_an_access_finding_whose_found_by_crosses_a_profile_and_a_parser_breaks_its_rules(home):
    seed_scan()
    (f,) = findings.collect(ENGAGEMENT)
    for by in ({"lane": "web", "tool": "signin", "profile": "seed", "parser": "swap_v1"},
               {"lane": "web", "tool": "signin", "profile": "swap", "parser": "seed_v1"},
               {"lane": "web", "tool": "signin", "profile": "account", "parser": "seed_v1"},
               {"lane": "web", "tool": "signin", "profile": ["seed"], "parser": "seed_v1"}):
        assert findings.ACCESS_NOT_SWAP in findings._access_problems(dict(f, found_by=by)), by
    assert findings.ACCESS_NOT_SWAP not in findings._access_problems(f)


# A seed call wrote into the client's object, so the report of a finding verified on one
# says so, names the seed call, and never says the test only read.
def test_a_report_of_a_seed_verified_finding_says_the_call_wrote_a_canary_and_both_tiers_lint(home, verified):
    from pathlib import Path

    from knight import report

    seed_scan()
    (out,) = verify_now(verified).outcomes
    assert out.result == "reproduced", out
    notes = Path(__file__).parent / "fixtures" / "report" / "notes-lab.yaml"
    model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(notes))
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        raw = report.render(m, tier)
        text = raw.decode() if isinstance(raw, bytes) else str(raw)
        path, _ = report.write(m, tier, raw)
        assert report.lint(path, ENGAGEMENT, pub=verified[2], scope=verified[3], notes=notes) == [], tier
        assert "judged on the seed call" in text and "judged on the swap call" not in text, tier
        assert "writes a random canary into one member of the object" in text and "it reads only" not in text, tier
        assert CANARY_SHA256 not in text, tier
        # A verdict on the seed call itself names no seeded read that planted nothing.
        assert "planted no canary" not in text, tier


# A target that refuses the canary's write leaves the marker
# to decide, so a swap after that seeded read verifies the finding. Section 4 says so: it names the seeded read before
# the verdict and that it planted no canary, in both tiers, and a report of a swap verdict with no seeded read before it
# says nothing of one. Failed before: no line named the seeded read.
def test_a_report_of_a_swap_verdict_after_a_seeded_read_that_planted_nothing_names_that_read(home, verified):
    from pathlib import Path

    from knight import report
    from knight.verify import access

    notes = Path(__file__).parent / "fixtures" / "report" / "notes-lab.yaml"
    unplanted = "planted no canary, so it decided nothing, and this verdict rests on the swap call's marker"

    def section4() -> list[str]:
        model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(notes))
        texts = []
        for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
            raw = report.render(m, tier)
            path, _ = report.write(m, tier, raw)
            assert report.lint(path, ENGAGEMENT, pub=verified[2], scope=verified[3], notes=notes) == [], tier
            # Knight's own words are written with Markdown's escapes, which the asserts below read past.
            texts.append((raw.decode() if isinstance(raw, bytes) else str(raw)).replace("\\", ""))
        return texts

    seed = seed_scan(line=seed_line(actor_status=403, written=403))
    swap = judged_scan(run_id="s2")
    (out,) = verify_now(verified).outcomes
    assert (out.result, out.reason) == ("reproduced", access.ACTOR_READS), out
    (f,) = findings.collect(ENGAGEMENT)
    assert f["status"] == "verified" and f["reproduce"]["swap"]["source_entry"] == swap["seq"]
    for text in section4():
        assert f"judged on the swap call's own record at audit chain entry {swap['seq']}" in text
        assert f"The seeded read at audit chain entry {seed['seq']} {unplanted}" in text
        assert text.count(unplanted) == 1


def test_a_report_of_a_swap_verdict_names_a_seeded_read_after_it_that_planted_nothing(home, verified):
    # The other order of the same staging. A swap is verified on the
    # marker, then a seeded read run to confirm it is refused its write: the finding stays verified, and section 4 names
    # that seeded read in words for its place, in both tiers. Failed before: no line named it. With no seeded read at
    # all, no such line.
    from pathlib import Path

    from knight import report

    swap = judged_scan()
    (out,) = verify_now(verified).outcomes
    assert out.result == "reproduced", out
    notes = Path(__file__).parent / "fixtures" / "report" / "notes-lab.yaml"

    def tiers() -> list[str]:
        model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(notes))
        texts = []
        for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
            raw = report.render(m, tier)
            path, _ = report.write(m, tier, raw)
            assert report.lint(path, ENGAGEMENT, pub=verified[2], scope=verified[3], notes=notes) == [], tier
            texts.append((raw.decode() if isinstance(raw, bytes) else str(raw)).replace("\\", ""))
        return texts

    assert all("judged on the swap call's own record" in text and "planted no canary" not in text for text in tiers())
    seed = seed_scan(run_id="d2", line=seed_line(actor_status=403, written=405))
    (f,) = findings.collect(ENGAGEMENT)
    assert f["status"] == "verified" and f["reproduce"]["swap"]["source_entry"] == swap["seq"]
    assert [s["chain_seq"] for s in f["sources"]] == [swap["seq"], seed["seq"]]
    for text in tiers():
        assert (f"A seeded read after this verdict, at audit chain entry {seed['seq']}, planted no canary, so the verdict still "
                "rests on the swap call's marker") in text
        assert text.count("planted no canary") == 1 and "so it decided nothing" not in text


# Commit 4's mutation (each test below failed on a mutant that no test fed): a seeded read whose record cannot be read
# is named as one, and no verdict is judged past it.
def test_a_seeded_read_whose_record_cannot_be_read_gives_no_access_verdict(home, monkeypatch):
    seed_scan()
    (f,) = findings.collect(ENGAGEMENT)
    listed = findings.collect_complete(ENGAGEMENT)
    monkeypatch.setattr(findings, "collect_complete", lambda engagement, upto=None, **kw: listed)

    def unreadable(self: Any, data: Any) -> Any:
        raise records.RecordError("a record the pin refuses")

    monkeypatch.setattr(records.Reader, "read_record", unreadable)
    (out,) = judge_now([f])
    assert (out.result, out.reason) == ("unrecorded", f"a record of a seeded read that reported finding {f['id']} cannot be read, so no "
                                                      "verdict is written: a record the pin refuses")
    assert verdicts() == []


class _Refusing:
    """A record reader that can read no record."""

    def read_record(self, data: Any) -> Any:
        raise records.RecordError("a record the pin refuses")


# Only a finding verified on a swap is reopened by a planted seed, so no seeded read's record is read for a candidate;
# and a seeded read whose record cannot be read stops the listing of the verified finding it would reopen.
def test_a_seeded_read_reopens_no_candidate_and_one_whose_record_cannot_be_read_stops_the_listing(home, verified):
    swap = judged_scan()
    (candidate,) = findings.collect(ENGAGEMENT)
    verify_now(verified)
    (done,) = findings.collect(ENGAGEMENT)
    seed = seed_scan()
    by_seq = {swap["seq"]: swap}
    assert (candidate["status"], done["status"], done["reproduce"]["swap"]["source_entry"]) == ("candidate", "verified", swap["seq"])
    assert findings._seed_reopens(_Refusing(), candidate, seed, by_seq) is False
    with pytest.raises(findings.FindingError) as stopped:
        findings._seed_reopens(_Refusing(), done, seed, by_seq)
    assert str(stopped.value) == (f"audit entry {seed['seq']}, a seeded read of finding {done['id']}, has a record that cannot be "
                                  "read: a record the pin refuses")


# The reader judging a verdict again names a source whose record it cannot read, and stops the listing.
def test_a_verdict_whose_sources_cannot_be_read_again_stops_the_listing(home, verified, monkeypatch):
    judged_scan()
    verify_now(verified)

    def unreadable(*args: Any, **kw: Any) -> Any:
        raise records.RecordError("a record the pin refuses")

    monkeypatch.setattr(findings, "access_source", unreadable)
    with pytest.raises(findings.FindingError, match="rests on sources one of whose records cannot be read: a record the pin refuses"):
        findings.collect(ENGAGEMENT)


# --- a refused actor nobody showed signed in ----------------------------------------------


def _older_scan() -> dict[str, Any]:
    """A finished swap call as an image from before the checks recorded it: the actor refused in every round."""
    (row,) = [{"target": "juice-shop.lab.test", **r} for r in parse.swap_v1(swap_line(actor_status=403))]
    return judged_scan(swaps=[{key: value for key, value in row.items() if key != "checks"}])


def test_knight_verify_never_drops_a_finding_on_an_actor_nobody_showed_signed_in(home, verified):
    # Failed before: the verdict was not_reproduced and the finding was dropped, whether or not the actor had signed in.
    from knight.verify import access

    _older_scan()
    (out,) = verify_now(verified).outcomes
    assert (out.result, out.reason) == ("inconclusive", access.UNCHECKED)
    (f,) = findings.collect(ENGAGEMENT)
    assert f["status"] == "candidate" and findings.problems(f) == []


@pytest.mark.parametrize("checks", [[{**SHOWN, "none": 200}] * 2, [SHOWN, {**SHOWN, "actor": 401}], [SHOWN, dict.fromkeys(SHOWN)]],
                         ids=["a page anyone gets", "a session that ended", "no reply"])
def test_a_hole_the_reads_showed_is_filed_and_verified_whatever_the_checks_say_and_a_refusal_is_not_dropped(home, verified, checks):
    # Each of these ended the call in an error word once, and it filed no finding.
    from knight.verify import access

    def line(status: int) -> bytes:
        return json.dumps({**json.loads(swap_line(actor_status=status)), "checks": checks}).encode() + b"\n"
    judged_scan(run_id="s1", line=line(403))
    (out,) = verify_now(verified).outcomes
    assert (out.result, out.reason) == ("inconclusive", access.UNCHECKED)
    (f,) = findings.collect(ENGAGEMENT)
    assert f["status"] == "candidate" and findings.problems(f) == []
    judged_scan(run_id="s2", line=line(200))
    (out,) = verify_now(verified, "v2").outcomes
    assert (out.result, out.reason) == ("reproduced", access.ACTOR_READS)
    (f,) = findings.collect(ENGAGEMENT)
    assert f["status"] == "verified" and findings.problems(f) == []


def test_a_planted_seed_whose_last_check_failed_and_whose_actor_was_refused_leaves_a_candidate_and_no_drop(home, verified):
    # A planted canary decides over any swap's marker (findings.access_source), so this seed takes the verdict from the
    # swap; its refused actor was not shown signed in, so the finding waits for another read and is never dropped.
    from knight.verify import access

    judged_scan()
    (out,) = verify_now(verified).outcomes
    assert out.result == "reproduced"
    raw = json.dumps({**json.loads(seed_line(actor_status=403)), "checks": [SHOWN, {**SHOWN, "actor": 401}]}).encode() + b"\n"
    seed_scan(line=raw)
    (out,) = verify_now(verified, "v2").outcomes
    assert (out.result, out.reason) == ("inconclusive", access.UNCHECKED)
    (f,) = findings.collect(ENGAGEMENT)
    assert f["status"] == "candidate" and f["verification"] is None and findings.problems(f) == []


def test_a_drop_written_by_the_rule_before_still_reads_as_it_was_written_and_no_other_does(home, verified, monkeypatch):
    # Every listing judges each verdict again and stops at one that does not hold, so without the older rule one such drop
    # would stop knight findings, plan and report for its engagement.
    from knight.verify import access

    real = findings.access_verdict
    _older_scan()
    with monkeypatch.context() as before:
        before.setattr(findings, "access_verdict", lambda body, older=False: real(body, older=True))
        (out,) = verify_now(verified).outcomes
    assert (out.result, out.reason) == ("not_reproduced", access.ACTOR_REFUSED)
    (f,) = findings.collect(ENGAGEMENT)
    assert f["status"] == "dropped" and f["verification"]["reason"] == access.ACTOR_REFUSED and findings.problems(f) == []


def test_a_verdict_neither_rule_gives_still_stops_the_listing(home, verified, monkeypatch):
    from knight.verify import access

    _older_scan()
    with monkeypatch.context() as forged:
        forged.setattr(findings, "access_verdict", lambda body, older=False: ("not_reproduced", access.PUBLIC))
        (out,) = verify_now(verified).outcomes
    assert out.result == "not_reproduced"
    with pytest.raises(findings.FindingError, match="does not hold when its swap call's record is judged again"):
        findings.collect(ENGAGEMENT)
