"""The business logic finding: a finished variant call files one candidate, knight verify judges
it on that call's own record and sends nothing, and the report prints it.

Each test failed before this commit: findings.RECORD_JUDGED held no row for the variant, so no record of one gave a
finding. The variant call's record is written as the run loop writes one, from hand-built browser output that goes through
the real parser; no browser ran. A real one is the live test's.
"""

from __future__ import annotations

import copy
import dataclasses
import json
import re
from pathlib import Path
from typing import Any

import pytest

import sealed
from knight import audit, findings, parse, run
from knight.verify import workflow
from test_findings_access import verdicts, verify_now
from test_run import home, verified  # noqa: F401  # fixtures

ENGAGEMENT = "lab-001"
HOST = "juice-shop.lab.test"
FILL, MARKER = "leave at the green door", "knight-lab-order-confirmed"
STEPS = [{"type": "sign_in"}, {"type": "open", "path": "/shop/weak/cart"}, {"type": "click", "role": "button", "name": "Add to cart"},
         {"type": "fill", "role": "textbox", "name": "Doorstep", "value": FILL},
         {"type": "click", "role": "button", "name": "Pay"}, {"type": "click", "role": "button", "name": "Confirm order"}]
CALL = {"engagement": ENGAGEMENT, "run_id": "w1", "lane": "web", "tool": "playwright", "profile": "variant", "target": HOST,
        "account": "customer", "resolved_address": "172.18.0.2",
        "inputs": {"scheme": "http", "port": 3000, "steps": STEPS, "marker": MARKER, "skip": 5}}
CHANGES = {3: "/shop/weak/add", 5: "/shop/weak/pay", 6: "/shop/weak/confirm"}


def one_run(types: list[str], posts: dict[int, str], status: int | None = 200, marker: bool = True, check: int | None = None) -> dict:
    """One run as containers/browser-signin/workflow.py writes it, every step run and each post answered 303, but for a last one the target
    refused: its own answer is then the page, as a form's is. `check` is what the check path answered after it."""
    steps: list[dict] = [{"step": n, "type": kind, "ran": True, "reached": True} for n, kind in enumerate(types, 1)]
    steps[-1]["marker_seen"] = marker
    body = {"hmac_sha256": "a" * 64, "bytes": 0}
    requests = [{"step": n, "method": "POST", "path": path,
                 "status": status if n == len(types) and status is not None and 400 <= status <= 499 else 303, "relay_answer": False, "blocked": False,
                 "request_headers": ["Cookie"], "response_headers": [], "request_body": body, "response_body": body} for n, path in posts.items()]
    if requests and requests[-1]["step"] == len(types) and requests[-1]["status"] == 303:  # the page a taken order leads to
        requests.append({**requests[-1], "method": "GET", "path": "/shop/weak/thanks", "status": status})
    return {"final_status": status, "final_page": True, "marker_before": False, "check_status": check, "workflow": 1, "steps": steps, "requests": requests}


def output(skip: int = 5, steps: list[dict] = STEPS, **second: Any) -> bytes:
    types = [s["type"] for s in steps]
    posts = {n - (n > skip): path for n, path in CHANGES.items() if n != skip}
    second.setdefault("check", None if second.get("marker", True) else 200)  # asked where the marker did not come
    return json.dumps({"workflow_variant": 1, "skip": skip, "full": one_run(types, CHANGES),
                       "skipped": one_run([*types[:skip - 1], *types[skip:]], posts, **second)}).encode()


def variant_scan(raw: bytes | None = None, rows: Any = "parsed", status: str = "done", relay: dict | None = None, **call: Any) -> dict:
    """A finished variant call written as the run loop writes one: its output sealed as evidence, its record with the
    parser's records, each naming the call's target, and its call entry."""
    whole = dict(copy.deepcopy(CALL), **call)
    raw = output(whole["inputs"]["skip"], whole["inputs"]["steps"]) if raw is None else raw
    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, raw)
    if rows == "parsed":
        rows = [{"target": whole["target"], **r} for r in parse.workflow_variant_v1(raw)]
    run.write_record(run.Result(status, whole, evidence_sha256=ev, workflow_variants=rows), {"account": whole["account"], **({} if relay is None else {"relay": relay})})
    return [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call"][-1]


def inputs(**change: Any) -> dict:
    return dict(copy.deepcopy(CALL["inputs"]), **change)


# --- the candidate ----------------------------------------------------------------------------------------------------


def test_a_finished_variant_call_files_one_business_logic_candidate(home):
    entry = variant_scan()
    (f,) = findings.collect(ENGAGEMENT)
    assert findings.problems(f) == []
    assert findings.judged_kind(f) is findings.WORKFLOW_KIND and not findings.is_access(f)
    assert (f["schema"], f["lane"], f["status"], f["reproduce"], f["verification"]) == ("knight.finding/2", "web", "candidate", {}, None)
    assert f["found_by"] == {"lane": "web", "tool": "playwright", "profile": "variant", "parser": "workflow_variant_v1"}
    assert f["location"] == {"url": f"http://{HOST}:3000/shop/weak/cart", "scheme": "http", "host": HOST, "port": 3000,
                             "path": "/shop/weak/cart", "path_truncated": False, "method": "GET", "param": None}
    assert f["standards"] == {"type": "web.business_logic", "cwe": 841, "owasp_top10_2021": ["A04:2021"], "account": "customer",
                              "flow_sha256": findings.flow_sha256(STEPS), "skip": 5}
    assert (f["severity"], f["basis"]) == ({"scale": "business_logic", "reached_by": "step_left_out"}, "observed")
    (source,) = f["sources"]
    assert source["chain_seq"] == entry["seq"] and source["run_id"] == "w1"
    # No step's text, fill value, marker or path but the flow's first is in the finding.
    text = json.dumps(f)
    for word in (FILL, MARKER, "Doorstep", "Confirm order", "/shop/weak/pay"):
        assert word not in text, word


def test_one_flow_one_account_and_one_step_are_one_finding_and_any_other_is_another(home):
    variant_scan()
    variant_scan(run_id="w2")
    variant_scan(run_id="w3", account="other")
    variant_scan(run_id="w4", inputs=inputs(skip=3))
    longer = [*STEPS[:3], dict(STEPS[3], value="another door"), *STEPS[4:]]
    variant_scan(run_id="w5", inputs=inputs(steps=longer))
    found = findings.collect(ENGAGEMENT)
    assert sorted(len(f["sources"]) for f in found) == [1, 1, 1, 2] and len({f["id"] for f in found}) == 4
    assert {(f["standards"]["account"], f["standards"]["skip"]) for f in found} == {("customer", 5), ("other", 5), ("customer", 3)}


def test_a_record_that_is_no_pair_of_runs_of_the_calls_own_flow_files_nothing():
    rows = [{"target": HOST, **r} for r in parse.workflow_variant_v1(output())]
    body = {"status": "done", "call": copy.deepcopy(CALL), "workflow_variants": rows}

    def why(call: dict | None = None, **change: Any) -> str | None:
        return findings.workflow_unread({**body, "call": {**body["call"], **(call or {})}, **change})

    assert why() is None
    assert why(status="failed") == why({"profile": "workflow"}) == why({"tool": "signin"}) == "call"
    assert [why({"account": a}) for a in (None, "Customer", "acct-1", "a" * 65)] == ["account"] * 4
    assert [why({"inputs": inputs(**c)}) for c in ({"scheme": "ftp"}, {"port": 0}, {"port": "3000"}, {"steps": []}, {"steps": STEPS[:1]},
                                                   {"steps": [STEPS[0], STEPS[2]]}, {"steps": None})] == ["place"] * 7
    assert [why({"inputs": inputs(skip=s)}) for s in (None, 2, 6, True, "5")] == ["steps"] * 5
    # The records of another target, of another step left out, of another list, of the full run alone and of none.
    assert why({"inputs": inputs(skip=4)}) == why({"inputs": inputs(steps=[*STEPS, STEPS[2]])}) == "runs"
    alone = [r for r in rows if r.get("run") != "skipped"]
    for wrong in (None, [], alone, [dict(rows[0], target="other.lab.test"), *rows[1:]], rows[1:], ["x"]):
        assert why(workflow_variants=wrong) == "runs", wrong


def test_a_flow_whose_full_run_never_saw_its_marker_files_no_candidate(home):
    whole = json.loads(output())
    whole["full"]["steps"][-1]["marker_seen"], whole["skipped"] = False, None
    variant_scan(json.dumps(whole).encode())
    assert findings.collect(ENGAGEMENT) == []


def test_a_finding_from_another_profile_or_with_another_url_breaks_its_rules(home):
    variant_scan()
    (f,) = findings.collect(ENGAGEMENT)
    for by in ({"profile": "workflow"}, {"parser": "workflow_v1"}, {"tool": "signin"}):
        assert findings.WORKFLOW_NOT_VARIANT in findings.problems({**f, "found_by": {**f["found_by"], **by}}), by
    assert findings.ACCESS_URL in findings.problems({**f, "location": {**f["location"], "url": f"http://{HOST}:3000/other"}})
    for change in ({"skip": 2}, {"skip": 32}, {"flow_sha256": "x"}, {"cwe": 840}, {"owasp_top10_2021": []}, {"marker": MARKER}):
        assert findings.problems({**f, "standards": {**f["standards"], **change}}), change


def test_a_candidate_of_a_call_out_of_form_is_refused_by_name():
    with pytest.raises(findings.FindingError, match="files no business logic finding"):
        findings.candidate_workflow(ENGAGEMENT, dict(CALL, inputs={}), {})


# --- the verdict --------------------------------------------------------------------------------------------------------


def test_knight_verify_judges_it_on_its_calls_own_record_sends_nothing_and_never_verifies_it(home, verified, monkeypatch):
    from knight import dispatch

    def no_call(*a: Any, **k: Any) -> Any:
        raise AssertionError("knight verify made a call for a business logic finding")

    monkeypatch.setattr(dispatch, "execute_many", no_call)
    entry = variant_scan()
    report = verify_now(verified)
    (out,) = report.outcomes
    assert (out.result, out.reason) == ("inconclusive", workflow.REACHED)
    assert (len(report.workflows), report.upgrades, report.swaps, report.skipped) == (1, [], [], [])
    (v,) = verdicts()
    assert v["data"]["variant"] == {"source_entry": entry["seq"]} and v["data"]["replay_entry"] is None
    (f,) = findings.collect(ENGAGEMENT)
    # The judge's word alone never verifies it. Failed before: the finding was verified here.
    assert v["kind"] == "finding_replay_inconclusive"
    assert (f["status"], f["reproduce"], f["verification"]) == ("candidate", {}, None) and findings.problems(f) == []


@pytest.mark.parametrize("shape", ["length", "reply", "call", "unsent"])
@pytest.mark.parametrize(("second", "was"), [({"marker": False}, "SAME_PAGE"), ({"marker": False, "check": 502}, "SIGNED_OUT"), ({}, "REACHED")])
def test_a_call_the_relay_cut_at_knights_own_cap_is_never_read_as_the_sites_answer(home, verified, capsys, shape, second, was):
    # The judge read the two runs alone, so a page Knight itself had cut was the target's page with no marker, and a check
    # Knight had not sent was a session the target ended. A person decides on that sentence, and a rejection is for good.
    from knight import cli

    variant_scan(output(**second), relay={"refused": {"upstream_failed": 2, "read_only_refused:cookie": 1}})
    verify_now(verified)
    assert verdicts()[-1]["data"]["reason"] == getattr(workflow, was)
    variant_scan(output(**second), relay={"refused": {f"reply_over_max:{shape}": 1}}, run_id="w2")
    verify_now(verified)
    last = verdicts()[-1]["data"]
    assert (last["result"], last["reason"]) == ("inconclusive", workflow.CUT) and workflow.CUT not in workflow.WAITS
    assert "Knight's own cap" in workflow.CUT and "nothing is said of the target" in workflow.CUT and workflow.CUT in workflow.REASONS["inconclusive"]
    # The person who opens the two runs is told so beneath them, and may not say yes to them.
    f = waiting()
    capsys.readouterr()
    cli.main(argv(verified, f))
    said = " ".join(capsys.readouterr().out.split())
    assert findings.RUNS_CUT in said and "the target did not take there all it took in the first" not in said
    with pytest.raises(findings.FindingError, match="does not wait for a person"):
        say_yes(verified, f)
    assert workflow.CUT in (findings.waiting(f, verdicts()) or "")


def test_a_verdict_that_calls_it_reproduced_stops_the_listing_whatever_the_runs_show(home):
    entry = variant_scan()
    (f,) = findings.collect(ENGAGEMENT)
    forge(f, entry["seq"])
    with pytest.raises(findings.FindingError, match="judged again: verify/workflow.judge gives inconclusive"):
        findings.collect(ENGAGEMENT)


# --- a person's yes ---------------------------------------------------------------------------------
# Each test failed before this commit: a business logic finding had no way to verified, no command showed the two runs and
# no entry kind said a person confirmed one.

SAW = "Two orders of the lab account show, and the second was never paid; a fresh account was refused nothing either."


def waiting() -> dict:
    (f,) = findings.collect(ENGAGEMENT)
    return f


def argv(verified: Any, f: dict, *more: str) -> list[str]:
    return ["findings", "confirm", ENGAGEMENT, f["id"], "--scope", str(verified[3]), "--pub", str(verified[2]), *more]


def say_yes(verified: Any, f: dict, seen: str | None = None, reason: str = SAW) -> dict:
    _f, _waits, body, _chain = findings.to_confirm(ENGAGEMENT, f["id"], verified[2], verified[0])
    return findings.confirm(ENGAGEMENT, f["id"], seen or findings.runs_sha256(body), reason, "operator-1", verified[1], verified[2], verified_scope=verified[0])


def test_the_two_runs_are_shown_side_by_side_and_nothing_is_signed_without_their_hash(home, verified, capsys):
    from knight import cli

    variant_scan()
    verify_now(verified)
    f, before = waiting(), len(audit.entries(ENGAGEMENT))
    capsys.readouterr()
    assert cli.main(argv(verified, f)) == 1
    said = capsys.readouterr().out
    assert "FIRST RUN: every step" in said and "SECOND RUN: step 5 left out" in said and findings.CONFIRM_ASKS in said
    rows = [line.split("|") for line in said.splitlines() if " |" in line]
    pairs = [(a.strip(), b.strip()) for a, b in rows]
    # The same step stands beside itself, under the signed list's own number, and the one left out beside its blank.
    assert ("step 5 click", "step 5 LEFT OUT") in pairs and ("step 6 click", "step 6 click") in pairs
    assert ("POST /shop/weak/confirm -> 303, may change data",) * 2 in pairs and ("POST /shop/weak/pay -> 303, may change data", "") in pairs
    assert ("GET /shop/weak/thanks -> 200",) * 2 in pairs and ("last page: 200",) * 2 in pairs and ("marker at the end: yes",) * 2 in pairs
    assert FILL not in said and MARKER not in said and "Doorstep" not in said
    assert "nothing is signed" in said and len(audit.entries(ENGAGEMENT)) == before and waiting()["status"] == "candidate"
    (seen,) = re.findall(r"--seen ([0-9a-f]{64});", said)
    assert cli.main([*argv(verified, f), "--seen", seen]) == 2 and cli.main([*argv(verified, f), "--seen", seen, "--reason", SAW]) == 2
    assert len(audit.entries(ENGAGEMENT)) == before
    assert cli.main([*argv(verified, f), "--seen", seen, "--reason", SAW, "--key", str(verified[1])]) == 0
    assert "and the finding is verified" in capsys.readouterr().out
    assert findings.collect(ENGAGEMENT, public_key=verified[2], verified_scope=verified[0])[0]["status"] == "verified"


def test_a_persons_yes_verifies_it_and_the_document_says_a_person_did(home, verified):
    entry = variant_scan()
    verify_now(verified)
    yes = say_yes(verified, waiting())
    (f,) = findings.collect(ENGAGEMENT, public_key=verified[2], verified_scope=verified[0])
    assert findings.problems(f) == [] and f["status"] == "verified"
    assert f["verification"] == {"result": "confirmed", "by": {"kind": "tester", "name": "operator-1"}, "time": yes["time"], "chain_seq": yes["seq"],
                                 "evidence_sha256": f["sources"][0]["evidence_sha256"], "reason": SAW}
    assert f["reproduce"] == {"variant": {"source_entry": entry["seq"]}, "run_id": "w1", "chain_seq": entry["seq"],
                              "evidence_sha256": f["sources"][0]["evidence_sha256"]}
    # Neither the schema nor the rules take one a verdict verified, or a yes to a finding of another kind.
    for change in ({"result": "reproduced"}, {"by": {"kind": "verifier", "name": "knight verify"}},
                   {"result": "reproduced", "by": {"kind": "verifier", "name": "knight verify"}}):
        assert findings.problems({**f, "verification": {**f["verification"], **change}}), change
    # Nor not_reproduced: no verdict drops one either. Failed before: the document alone let it through.
    for result in ("reproduced", "not_reproduced"):
        assert findings.WORKFLOW_BY_PERSON in findings._workflow_problems({**f, "verification": {**f["verification"], "result": result}})
    assert verify_now(verified, "v2").outcomes == []
    with pytest.raises(findings.FindingError, match="is already verified"):
        say_yes(verified, f)
    # The tester may still drop it.
    findings.reject(ENGAGEMENT, f["id"], "the shop owner showed the check", "operator-1", verified[1], verified[2], verified_scope=verified[0])
    (f,) = findings.collect(ENGAGEMENT, public_key=verified[2], verified_scope=verified[0])
    assert (f["status"], f["verification"]["result"]) == ("dropped", "rejected") and findings.problems(f) == []


def test_a_yes_moves_nothing_when_no_key_or_another_key_reads_it(home, verified, tmp_path):
    from knight import scope

    variant_scan()
    verify_now(verified)
    yes = say_yes(verified, waiting())
    stranger = (tmp_path / "s.key", tmp_path / "s.pub")
    scope.generate_key(*stranger)
    for key in (None, stranger[1]):
        unverified: list[int] = []
        (f,) = findings.collect(ENGAGEMENT, public_key=key, unverified=unverified, verified_scope=verified[0])
        # It stays the candidate it was, the safe side, so it stops no listing as an unverified rejection does.
        assert (f["status"], unverified) == ("candidate", [])
    # A rejection's signature is no yes: the statement is signed as another kind of document.
    from knight import signer

    forged = {**yes["data"], "signature": signer.sign("reject", yes["data"]["statement"].encode(), scope.private_pair(verified[1]))}
    assert not findings._operator_signed(audit.entries(ENGAGEMENT), verified[2], verified[0])({**yes, "data": forged})


def test_only_a_finding_whose_last_verdict_waits_for_a_person_is_confirmed(home, verified):
    variant_scan(output(status=409))
    f = waiting()
    for judge in (False, True):  # not judged yet, then judged a block
        if judge:
            verify_now(verified)
        with pytest.raises(findings.FindingError) as refused:
            findings.to_confirm(ENGAGEMENT, f["id"], verified[2], verified[0])
        assert str(refused.value) == findings.CONFIRM_WAITS.format(fid=f["id"])
    with pytest.raises(findings.FindingError, match="no finding F-000000000000000000000000 is recorded"):
        findings.to_confirm(ENGAGEMENT, "F-" + "0" * 24, verified[2], verified[0])


def test_a_yes_names_the_runs_that_were_shown_and_a_later_call_makes_them_old(home, verified):
    variant_scan()
    verify_now(verified)
    f = waiting()
    with pytest.raises(findings.FindingError, match="is not the SHA-256 of the two runs"):
        say_yes(verified, f, seen="0" * 64)
    with pytest.raises(findings.FindingError, match="a confirmation needs a reason"):
        say_yes(verified, f, reason=" ")
    newer = variant_scan(output(status=402, marker=False), run_id="w2")
    with pytest.raises(findings.FindingError) as refused:
        say_yes(verified, f)
    assert str(refused.value) == findings.CONFIRM_NEWER.format(fid=f["id"], seq=newer["seq"])


@pytest.mark.parametrize("meanwhile", ["a-call", "a-verdict", "a-rejection"])
def test_what_lands_while_a_yes_is_signed_refuses_it(home, verified, monkeypatch, meanwhile):
    entry = variant_scan()
    verify_now(verified)
    f, real = waiting(), audit.sign_statement

    def sign(kind: str, *a: Any, **k: Any) -> Any:
        signed = real(kind, *a, **k)
        if kind == "confirm":
            if meanwhile == "a-call":
                variant_scan(run_id="w2")
            elif meanwhile == "a-verdict":
                forge(f, entry["seq"], result="inconclusive")
            else:
                findings.reject(ENGAGEMENT, f["id"], "a false positive", "operator-1", verified[1], verified[2], verified_scope=verified[0])
        return signed

    monkeypatch.setattr(audit, "sign_statement", sign)
    with pytest.raises(findings.FindingError, match="while this confirmation was signed|was reported by a later variant call"):
        say_yes(verified, f)
    assert not [e for e in audit.entries(ENGAGEMENT) if e["kind"] == findings.CONFIRMED]


def signed_yes(verified: Any, said: dict, **data: Any) -> dict:
    """A `finding_confirmed` entry the operator really signed, over whatever `said` holds."""
    from knight import decision, passkey, scope, signer

    text = json.dumps({"scope_sha256": decision.scope_sha256(verified[0]), "signer_policy": passkey.signer_policy(verified[0]), **said}, sort_keys=True)
    signature = signer.sign("confirm", text.encode(), scope.private_pair(verified[1]))
    return audit.append(ENGAGEMENT, findings.CONFIRMED, {"statement": text, "signature": signature,
                                                         "signer": {"kind": "pair", "signature_sha256": passkey.digest_json({"pair": signature})}, **data})


@pytest.mark.parametrize("change, why", [
    ({"finding": "F-" + "1" * 24}, "names another engagement"), ({"reason": "another"}, "names another engagement"),
    ({"engagement": "lab-002"}, "names another engagement"), ({"verdict_entry": 0}, "names another engagement"),
    ({"went_otherwise": [3]}, "names another engagement"), ({"went_otherwise": None}, "names another engagement"),
    ({"runs_sha256": "0" * 64}, "names another engagement"), ({"confirm": "report"}, "names another engagement"), ({"operator": ""}, "states no reason or no operator"),
    # The head the statement was signed at: an entry of this chain, but one before the verdict it answers.
    ({"head": {"seq": 0, "hash": "HASH OF 0"}}, "names no head of this chain"),
    # One that is no entry of this chain is a yes signed for another place: it moves nothing and stops nobody. Failed
    # before: last year's yes in this year's chain stopped every listing for good.
    *(({"head": head}, None) for head in (None, {"seq": 0}, {"seq": -1, "hash": "x"}, {"seq": "LAST", "hash": "0" * 64}, {"seq": 999, "hash": "0" * 64},
                                          {"seq": "LAST", "hash": "HASH", "more": 1}, {"seq": True, "hash": "HASH OF 0"}, {"seq": 0, "hash": 7})),
])
def test_a_signed_yes_out_of_form_stops_the_listing(home, verified, change, why):
    variant_scan()
    verify_now(verified)
    f, waits, body, _chain = findings.to_confirm(ENGAGEMENT, waiting()["id"], verified[2], verified[0])
    held = {"finding": f["id"], "reason": SAW, "verdict_entry": waits["seq"], "runs_sha256": findings.runs_sha256(body), "went_otherwise": []}
    chain = audit.entries(ENGAGEMENT)
    last = {"seq": chain[-1]["seq"], "hash": chain[-1]["hash"]}
    if isinstance(change.get("head"), dict):  # the words above stand for this chain's own
        known = {"LAST": last["seq"], "HASH": last["hash"], "HASH OF 0": chain[0]["hash"]}
        change = {"head": {k: known.get(v, v) for k, v in change["head"].items()}}
    made = signed_yes(verified, {"confirm": "finding", "engagement": ENGAGEMENT, "operator": "operator-1", "head": last, **held, **change}, **held)
    if why is None:
        assert reads(verified, verified[0]) == ("candidate", [])
        assert linted(verified, verified[0]) == [f"the finding_confirmed entry at audit chain entry {made['seq']}: it does not count, since it was signed "
                                                 "for another place in the chain"]
        return
    with pytest.raises(findings.FindingError, match=why):
        findings.collect(ENGAGEMENT, public_key=verified[2], verified_scope=verified[0])


def test_a_signed_yes_to_other_runs_or_to_no_waiting_verdict_stops_the_listing_and_an_old_one_moves_nothing(home, verified):
    entry = variant_scan()
    verify_now(verified)
    f, waits, body, _chain = findings.to_confirm(ENGAGEMENT, waiting()["id"], verified[2], verified[0])
    held = {"finding": f["id"], "reason": SAW, "verdict_entry": waits["seq"], "runs_sha256": findings.runs_sha256(body), "went_otherwise": []}
    whole, reader = audit.entries(ENGAGEMENT), findings.records.open(ENGAGEMENT)
    by_seq = {e["seq"]: e for e in whole}
    # A later head than the verdict it answers, so what the entry says of the verdict is what is judged.
    by_seq[98] = {"seq": 98, "hash": "9" * 64}
    row = {"confirm": "finding", "engagement": ENGAGEMENT, "operator": "operator-1", "head": {"seq": 98, "hash": "9" * 64}}

    def reads(named: tuple = (waits,), found: dict = f, **change: Any) -> Any:
        data = {**held, **change}
        made = {"seq": 99, "kind": findings.CONFIRMED, "engagement": ENGAGEMENT, "time": "t",
                "data": {**data, "statement": json.dumps({**row, **data}), "signature": {}, "signer": {"kind": "pair"}}}
        return findings._confirmation(reader, found, made, by_seq, list(named))

    assert reads()[1]["result"] == "confirmed"
    for change, why in (({"runs_sha256": "0" * 64}, "names another pair of runs"), ({"went_otherwise": [3]}, "names other steps that went otherwise"),
                        ({"went_otherwise": None}, "names other steps that went otherwise"), ({"verdict_entry": entry["seq"]}, "leaves this finding for a person"),
                        ({"verdict_entry": True}, "names no head of this chain"),
                        # An entry after the verdict that is no verdict: the yes must name the one it answers.
                        ({"verdict_entry": waits["seq"] + 1}, "leaves this finding for a person")):
        with pytest.raises(findings.FindingError, match=why):
            reads(**change)
    with pytest.raises(findings.FindingError, match="leaves this finding for a person"):
        reads(named=())
    # Another verdict after the one it answers, a later variant call before it, or a finding already moved: nothing moves.
    assert reads(named=(waits, {**waits, "seq": 98})) is None
    assert reads(found={**f, "sources": [*f["sources"], {"chain_seq": 97}]}) is None
    assert reads(found={**f, "status": "dropped"}) is None


def test_a_report_prints_a_confirmed_one_in_section_4_as_a_persons_word_and_neither_tier_holds_a_steps_text(home, verified):
    from knight import report

    variant_scan(account="flowzzq")
    verify_now(verified)
    yes = say_yes(verified, waiting())
    said = tiers(verified)
    for tier, text in said.items():
        assert "with step 5 of its signed step list left out of the second run" in text and "CWE-841; OWASP Top 10 2021: A04:2021" in text, tier
        assert f"Confirmed by the tester of record, not by a verdict: a signed entry, audit chain entry {yes['seq']}" in text, tier
        assert "after they were shown both runs of the variant call at audit chain entry" in text and "Verified: result" not in text, tier
        assert " ".join(report.WORKFLOW_LIMIT.split()) in text, tier
        for word in (FILL, MARKER, "Doorstep", findings.flow_sha256(STEPS)):
            assert word not in text, (tier, word)
    assert SAW in said["full"] and "flowzzq" in said["full"] and "flowzzq" not in said["sanitized"]


NAMED = "Seen at Weidenkeller Freight: the second order went through and nobody paid for it."


def test_what_a_person_typed_with_their_yes_stands_in_the_full_tier_alone(home, verified):
    """A confirmation's reason is a person's own words in a chain nobody can reword, as a rejection's is. Failed before: section 4 of the
    sanitized tier printed it as typed, a client's name in it too, and lint said nothing."""
    from knight import report

    variant_scan()
    verify_now(verified)
    yes = say_yes(verified, waiting(), reason=NAMED)
    said = tiers(verified)
    assert f"Their reason: {NAMED}" in said["full"]
    assert "Weidenkeller" not in said["sanitized"] and f"Their reason: {report.REASON_WITHHELD}" in said["sanitized"]
    assert f"a signed entry, audit chain entry {yes['seq']}" in said["sanitized"]


def test_lint_names_a_yes_whose_reason_a_line_hands_over_as_text(home, verified, monkeypatch):
    """Both sides are written by the same code, so rendering again sees nothing: lint asks the line that rests on the entry. Failed before:
    it asked for rejections and halts alone."""
    from knight import report

    notes = Path(__file__).parent / "fixtures" / "report" / "notes-lab.yaml"
    variant_scan()
    verify_now(verified)
    yes = say_yes(verified, waiting(), reason=NAMED)
    monkeypatch.setattr(report, "_typed", lambda reason, renderer: report._v(reason, "text"))
    clean = report.sanitize(report.build(ENGAGEMENT, verified[0], None, report.load_notes(notes), public_key=verified[2]), ENGAGEMENT)
    path, _ = report.write(clean, "sanitized", report.render(clean, "sanitized"))
    assert report.TYPED_LEFT.format(seq=yes["seq"]) in report.lint(path, ENGAGEMENT, pub=verified[2], scope=verified[3], notes=notes)


def test_a_report_that_holds_a_confirmed_one_still_exports_and_counts_it_in_the_coverage_note(home, verified):
    # Failed before its fix: the export refused the whole report, since the entry that verified the finding is no verdict.
    from knight import report, sarif

    variant_scan()
    verify_now(verified)
    say_yes(verified, waiting())
    model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(Path(__file__).parent / "fixtures" / "report" / "notes-lab.yaml"), public_key=verified[2])
    assert waiting()["status"] == "candidate" and [f["status"] for f in findings.collect(ENGAGEMENT, public_key=verified[2], verified_scope=verified[0])] == ["verified"]
    (one,) = sarif.document(model, verified[0])["runs"]
    assert one["results"] and all(r["ruleId"].startswith("knight/coverage/") for r in one["results"]) and waiting()["id"] not in json.dumps(one)


def test_report_lint_names_a_yes_the_operator_did_not_sign(home, verified, tmp_path):
    from knight import report, scope, signer

    variant_scan()
    verify_now(verified)
    f, waits, body, _chain = findings.to_confirm(ENGAGEMENT, waiting()["id"], verified[2], verified[0])
    held = {"finding": f["id"], "reason": SAW, "verdict_entry": waits["seq"], "runs_sha256": findings.runs_sha256(body), "went_otherwise": []}
    text = json.dumps({"confirm": "finding", "engagement": ENGAGEMENT, "operator": "operator-1", **held}, sort_keys=True)
    stranger = (tmp_path / "s.key", tmp_path / "s.pub")
    scope.generate_key(*stranger)
    made = audit.append(ENGAGEMENT, findings.CONFIRMED, {**held, "statement": text, "signer": {"kind": "pair"},
                                                         "signature": signer.sign("confirm", text.encode(), scope.private_pair(stranger[0]))})
    assert report._rejections(audit.entries(ENGAGEMENT), verified[2], verified[0]) == [
        f"the finding_confirmed entry at audit chain entry {made['seq']}: its signature does not verify with the operator's public key"]


# --- a yes and a no that meet later entries -----


def rescoped(verified: Any, listed: list[Any], signer: Any = None, take: list[str] | None = None) -> dict:
    """The lab scope signed again to list the passkeys `listed` (softauth.SoftAuthenticator) and no other, by the operator's
    key and `signer`, as knight scope sign --change-approvers does, then verified, which pins them and writes the chain's records."""
    import yaml

    from knight import scope

    doc = yaml.safe_load(verified[3].read_text(encoding="utf-8"))
    inner = doc["scope"]
    for key in ("approvers", "approval_signers"):
        inner.pop(key, None)
    if listed:
        for each in listed:
            each.entry = getattr(each, "entry", None) or each.approver(f"passkey-{listed.index(each)}-{id(each)}")
        inner["approvers"] = [each.entry for each in listed]
    if take is not None:
        inner["approval_signers"] = take
    verified[3].write_text(yaml.safe_dump(doc), encoding="utf-8")
    scope.sign(verified[3], verified[1], signer.signer() if signer is not None else None, change_approvers=True)
    return scope.verify(verified[3], verified[2])


def says(kind: str, verified: Any, held_to: dict, signer: Any = None) -> dict:
    """The tester's yes or no to the one finding, signed through Knight under scope `held_to`."""
    f, _last, body, _chain, _why = findings.to_show(ENGAGEMENT, waiting()["id"], verified[2], held_to)
    keys, more = (verified[1], verified[2]), {"verified_scope": held_to, "passkey_signer": signer.signer() if signer is not None else None}
    if kind == "confirm":
        return findings.confirm(ENGAGEMENT, f["id"], findings.runs_sha256(body), SAW, "operator-1", *keys, **more)
    return findings.reject(ENGAGEMENT, f["id"], "a false positive", "operator-1", *keys, **more)


def reads(verified: Any, held_to: dict) -> tuple[str, list[int]]:
    """The one finding's state and the rejections not counted, as a reader handed scope `held_to` has them."""
    unverified: list[int] = []
    (f,) = findings.collect(ENGAGEMENT, public_key=verified[2], unverified=unverified, verified_scope=held_to)
    return f["status"], unverified


def agree(verified: Any, held_to: dict, entry: dict) -> bool:
    """Whether `entry` counts, asked of the listing's reader and of the campaign supervisor's own copy."""
    from knight import campaign

    chain = audit.entries(ENGAGEMENT)
    one, two = campaign._rejection_signed(chain, verified[2], held_to)(entry), findings._operator_signed(chain, verified[2], held_to, newer())(entry)
    assert one is two
    return one


MOVED = {"confirm": "verified", "reject": "dropped"}


def newer() -> frozenset[str]:
    """The ids no rejection of the older form can name (findings.newer_kind)."""
    return findings.newer_kind(findings.collect(ENGAGEMENT))


def stands(verified: Any, held_to: dict) -> list[str]:
    """How each rejection that today's scope does not bear out stands, in the chain's order."""
    return list(findings.not_by_scope(audit.entries(ENGAGEMENT), verified[2], held_to, newer()).values())


def linted(verified: Any, held_to: dict) -> list[str]:
    """What report lint's rule 5 says of who signed, having found no problem in it."""
    from knight import report

    unborne: dict[int, str] = {}
    assert report._rejections(audit.entries(ENGAGEMENT), verified[2], held_to, unborne=unborne, newer=newer()) == []
    return list(unborne.values())


@pytest.mark.parametrize("by", ["the key file", "a passkey"])
def test_a_yes_lapses_with_its_signer_and_is_given_again(home, verified, by):
    """Failed before: a yes outlived its signer on the word of chain entries nobody signs."""
    from softauth import SoftAuthenticator

    first, second = SoftAuthenticator(), SoftAuthenticator()
    variant_scan()
    verify_now(verified)
    held_to = verified[0] if by == "the key file" else rescoped(verified, [first, second], first)
    made = says("confirm", verified, held_to, None if by == "the key file" else first)
    assert reads(verified, held_to) == ("verified", []) and agree(verified, held_to, made) and linted(verified, held_to) == []
    left = rescoped(verified, [second], second)
    assert reads(verified, left) == ("candidate", []) and not agree(verified, left, made)
    # It stops nobody, and lint says that it does not count.
    findings.collect_complete(ENGAGEMENT, public_key=verified[2], verified_scope=left)
    (line,) = linted(verified, left)
    assert f"entry {made['seq']}: it does not count" in line
    says("confirm", verified, left, second)
    assert reads(verified, left) == ("verified", [])


@pytest.mark.parametrize("by", ["the key file", "a passkey"])
def test_a_no_lapses_with_its_signer_is_named_everywhere_and_is_said_again(home, verified, capsys, by):
    """Failed before: a no by a signer today's scope does not list went on hiding its finding."""
    from knight import cli, passkey
    from softauth import SoftAuthenticator

    first, second = SoftAuthenticator(), SoftAuthenticator()
    variant_scan()
    verify_now(verified)
    held_to = verified[0] if by == "the key file" else rescoped(verified, [first, second], first)
    made = says("reject", verified, held_to, None if by == "the key file" else first)
    assert reads(verified, held_to) == ("dropped", []) and stands(verified, held_to) == [] == linted(verified, held_to)
    said = json.loads(made["data"]["statement"])
    assert said["signer_policy"] == passkey.signer_policy(held_to) and re.fullmatch("[0-9a-f]{64}", said["scope_sha256"])
    if by == "a passkey":
        assert passkey.verify_assertion(made["data"]["passkey"], made["data"]["statement"].encode(), held_to["approvers"]).name == made["data"]["signer"]["name"]
        # A new name is the same passkey.
        first.entry = {**first.entry, "name": "renamed"}
        renamed = rescoped(verified, [first, second], first)
        assert reads(verified, renamed) == ("dropped", []) and stands(verified, renamed) == []
    left = rescoped(verified, [second], second)
    # It hides nothing and stops nobody, the signed readers among them.
    assert reads(verified, left) == ("candidate", []) and stands(verified, left) == ["unlisted"] and not agree(verified, left, made)
    findings.collect_complete(ENGAGEMENT, public_key=verified[2], verified_scope=left)
    words = "a no by a signer today's scope does not list: say it again"
    assert findings.STANDS_WORDS["unlisted"] == words
    assert linted(verified, left) == [f"the finding_rejected entry at audit chain entry {made['seq']}: {words}"]
    for tier, text in tiers((left, *verified[1:])).items():
        assert re.search(rf"The rejection of finding \S+ at audit chain entry {made['seq']} hides nothing: {words}\.", text), tier
        assert "rejected by the tester" not in text and "Not verified:" in text, tier
    asked = ["findings", ENGAGEMENT, "--pub", str(verified[2]), "--scope", str(verified[3])]
    line = f"not counted: the rejection of finding {waiting()['id']} at audit chain entry {made['seq']}: {words}"
    capsys.readouterr()
    assert cli.main(asked) == 0
    got = capsys.readouterr()
    assert line in got.out.splitlines() and got.err == "" and "  candidate " in got.out
    # Beside --json it goes to stderr, a filter that leaves the finding out keeps it, and a listing before the entry has none.
    assert cli.main([*asked, "--json"]) == 0
    got = capsys.readouterr()
    assert [f["status"] for f in json.loads(got.out)] == ["candidate"] and line in got.err.splitlines()
    assert cli.main([*asked, "--status", "verified"]) == 1 and line in capsys.readouterr().out.splitlines()
    assert cli.main([*asked, "--at", str(made["seq"] - 1)]) == 0 and "not counted" not in capsys.readouterr().out
    # Said again by one today's scope lists, it counts, and the first is still named.
    again = says("reject", verified, left, second)
    assert reads(verified, left) == ("dropped", []) and stands(verified, left) == ["unlisted"] and agree(verified, left, again)


def test_a_listing_with_a_key_and_no_scope_says_it_did_not_ask_who_signed_a_rejection(home, verified, capsys):
    from knight import cli

    variant_scan()
    verify_now(verified)
    made = says("reject", verified, verified[0])
    said = f"audit chain entry {made['seq']} is a finding rejection held to the operator's key alone: give --scope to check who signed it"
    for more, want in (([], [said]), (["--scope", str(verified[3])], [])):
        capsys.readouterr()
        assert cli.main(["findings", ENGAGEMENT, "--pub", str(verified[2]), *more]) == 0
        assert capsys.readouterr().err.splitlines() == want


def test_a_no_by_the_key_file_alone_leaves_a_verified_finding_in_every_reader(home, verified):
    """Failed before: the report asked only whether a rejection names the finding, so one that hides nothing took it out of section 4
    and out of the set the tester signs."""
    from knight import report
    from softauth import SoftAuthenticator

    owner = SoftAuthenticator()
    variant_scan()
    verify_now(verified)
    pinned = rescoped(verified, [owner], owner)
    says("confirm", verified, pinned, owner)
    no = forged("reject", verified, {"approval_signers": ["pair"], "approvers": []})
    assert reads(verified, pinned) == ("verified", [])
    whole = audit.entries(ENGAGEMENT)
    aside = findings.set_aside(whole, verified[2], pinned, newer())
    assert aside == {no["seq"]: "unlisted"}
    rows = findings.collect_complete(ENGAGEMENT, public_key=verified[2], verified_scope=pinned)
    assert report._signed_lists(rows, whole, aside) == (rows, [], [], []) and findings.standing_no(rows[0], whole, aside) is None
    # Each tier lints clean, section 4 holds the finding and section 6 names the rejection and calls nothing dropped.
    for tier, text in tiers((pinned, *verified[1:])).items():
        four, six = text.index("## 4."), text.index("## 6.")
        assert "Confirmed by the tester of record" in text[four:six] and "Dropped:" not in text, tier
        assert re.search(rf"The rejection of finding \S+ at audit chain entry {no['seq']} hides nothing: a no by a signer", text[six:]), tier
    # One whose finding no scan reported is named by its entry alone, and stops nobody.
    stray = forged("reject", verified, {"approval_signers": ["pair"], "approvers": []}, finding="F-" + "0" * 24)
    assert reads(verified, pinned) == ("verified", [])
    for tier, text in tiers((pinned, *verified[1:])).items():
        assert f"The rejection at audit chain entry {stray['seq']} hides nothing: a no by a signer" in text, tier


def test_every_lane_says_how_a_rejection_in_section_6_stands():
    """The web lane prints one through its verdict's line, which was once left out."""
    import inspect

    from knight import report

    for lane in (report.web_section6, report.mcp_section6, report.ai_section6, report.scout_section6):
        text = inspect.getsource(lane)
        assert text.count("rejected by the tester at audit chain entry") == text.count('*chain.stands(rejected["seq"])') == 1, lane.__name__
    assert '*chain.stands(ver["chain_seq"])' in inspect.getsource(report.web_section6)
    chain = report._Chain([{"seq": 4, "hash": "0" * 64}])
    assert chain.stands(4) == []
    chain.stood = {4: audit.BY_CHAIN, 6: audit.BY_NOTE}
    assert chain.aside == {}
    assert chain.stands(4) == [f" The rejection in entry 4: {findings.STANDS_WORDS['chain']}."] and chain.stands(5) == []
    assert chain.stands(6) == [f" The rejection in entry 6: {findings.STANDS_WORDS['note']}."]


def test_version_12_is_the_first_report_to_say_a_rejection_stands_by_knights_own_note():
    """Failed before its fix: lint told of such a rejection, and no version of the report did."""
    from knight import report

    # From version 12 on, a report tells both ways a rejection can stand.
    told = {int(r.rpartition("/")[2]): report._told_stands(r) for r in report.RENDERERS}
    assert {11, 12, 13} < set(told) and report._told_stands(report.RENDERER) == (audit.BY_CHAIN, audit.BY_NOTE)
    assert told == {n: (audit.BY_CHAIN,) if n < 12 else (audit.BY_CHAIN, audit.BY_NOTE) for n in told}


def test_the_chain_records_each_pin_as_it_is_set_and_whom_one_took_off(home, verified):
    """A first pin, and one set again after a drop, left no entry, and one taken off was a name and 12 characters."""
    from knight import passkey
    from softauth import SoftAuthenticator

    first, second = SoftAuthenticator(), SoftAuthenticator()
    variant_scan()
    rescoped(verified, [first, second], first)
    rescoped(verified, [second], second)
    passkey.write_pin(ENGAGEMENT, [])
    rescoped(verified, [first], first)
    pins = [(e["kind"], e["data"].get("first"), e["data"]["removed_keys"]) for e in audit.entries(ENGAGEMENT) if e["kind"].startswith("passkey_pin")]
    assert pins == [("passkey_pin_moved", True, []), ("passkey_pin_moved", None, [passkey.key_record(first.entry)]),
                    ("passkey_pin_dropped", None, [passkey.key_record(second.entry)]), ("passkey_pin_moved", True, [])]


def forged(kind: str, verified: Any, policy: dict | None, sha: str = "0" * 64, by: Any = None, head: dict | None = None, of: str | None = None, **data: Any) -> dict:
    """An entry whoever holds the operator's key could append by hand: a true pair signature over a statement whose signer
    policy is `policy`, and `by`'s true assertion."""
    from knight import passkey, scope, signer

    chain = audit.entries(ENGAGEMENT)
    held: dict[str, Any] = {"finding": of or waiting()["id"], "reason": SAW}
    if kind == "confirm" and of is None:
        _f, last, body, _chain, _why = findings.to_show(ENGAGEMENT, held["finding"], verified[2], verified[0])
        held |= {"verdict_entry": last["seq"], "runs_sha256": findings.runs_sha256(body), "went_otherwise": []}
    said = {kind: "finding", "engagement": ENGAGEMENT, "operator": "operator-1",
            "head": head or {"seq": chain[-1]["seq"], "hash": chain[-1]["hash"]}, **held}
    if policy is not None:
        said |= {"scope_sha256": sha, "signer_policy": policy}
    text = json.dumps(said, sort_keys=True)
    signature = signer.sign(kind, text.encode(), scope.private_pair(verified[1]))
    mine = {"signer": {"kind": "pair", "signature_sha256": passkey.digest_json({"pair": signature})}}
    if by is not None:
        proof = by.assertion(text.encode())
        mine = {"passkey": proof, "signer": {"kind": "webauthn", "credential_id": proof["credential_id"],
                                             "signature_sha256": passkey.digest_json({"pair": signature, "passkey": proof})}}
    return audit.append(ENGAGEMENT, {"confirm": findings.CONFIRMED, "reject": findings.REJECTED}[kind], {**held, "statement": text, "signature": signature, **mine, **data})


def forgeries(kind: str, verified: Any, pinned: dict, owner: Any, own: Any) -> list[dict]:
    """What the operator's key file alone can write where the scope takes `owner`'s passkey and nothing else, `own` being a passkey
    of the writer's: each statement carries the policy that suits it, and the chain gets every line that might bear it out."""
    from knight import decision, passkey

    loose, true, today = {"approval_signers": ["pair"], "approvers": []}, passkey.signer_policy(pinned), decision.scope_sha256(pinned)
    mine = {"approval_signers": ["webauthn"], "approvers": passkey.pinned_form([own.approver("laptop")])}
    audit.append(ENGAGEMENT, "passkey_pin_dropped", {"removed": [], "removed_keys": []})
    note = {"kind": "webauthn", "credential_id": true["approvers"][0]["credential_id"], "signature_sha256": "0" * 64}
    made = [forged(kind, verified, loose), forged(kind, verified, loose, today), forged(kind, verified, mine, by=own), forged(kind, verified, mine, today, by=own),
            forged(kind, verified, true, today), forged(kind, verified, true, today, by=own), forged(kind, verified, None), forged(kind, verified, None, by=own),
            # The record alone, with no assertion or another statement's.
            forged(kind, verified, true, today, signer=note), forged(kind, verified, true, today, by=owner, passkey=owner.assertion(b"another statement")),
            *([forged(kind, verified, true, today, signer=None), forged(kind, verified, true, today, signer={"kind": ["pair"]})] if kind == "confirm" else [])]
    audit.append(ENGAGEMENT, "passkey_pin_moved", {"added": [], "removed": [passkey.pin_word(mine["approvers"][0])], "scope_sha256": "0" * 64,
                                                   "removed_keys": [passkey.key_record(mine["approvers"][0])]})
    return made


def test_no_yes_the_key_file_alone_can_write_counts_whatever_line_it_adds(home, verified):
    """Failed before: a planted end of the pin, a planted change of it, or a policy
    of the writer's own bore a yes out."""
    from softauth import SoftAuthenticator

    owner, own = SoftAuthenticator(), SoftAuthenticator()
    variant_scan()
    verify_now(verified)
    pinned = rescoped(verified, [owner], owner)
    for n, entry in enumerate(forgeries("confirm", verified, pinned, owner, own)):
        assert not agree(verified, pinned, entry), n
    noted = forged("confirm", verified, None, signer={"kind": "webauthn", "credential_id": owner.entry["credential_id"], "signature_sha256": "0" * 64})
    assert not agree(verified, pinned, noted) and reads(verified, pinned) == ("candidate", [])
    # The control: the listed passkey's own assertion over its own statement counts, whatever policy the statement says.
    assert agree(verified, pinned, forged("confirm", verified, None, by=owner)) and reads(verified, pinned) == ("verified", [])


@pytest.mark.parametrize("kind", ["reject", "confirm"])
def test_a_yes_or_a_no_that_lapsed_stops_no_verdict_and_never_comes_back_over_one(home, verified, kind):
    """Failed before: knight verify refused, "already moved", for good, so a no that hid nothing kept
    a finding from ever being judged; and a signer listed again brought the old entry back over the newer verdict."""
    from softauth import SoftAuthenticator

    first, second = SoftAuthenticator(), SoftAuthenticator()
    variant_scan()
    verify_now(verified)
    held_to = rescoped(verified, [first, second], first)
    says(kind, verified, held_to, first)
    assert reads(verified, held_to) == (MOVED[kind], [])
    left = rescoped(verified, [second], second)
    # A newer call, whose order the target refused: judged and written, and it moves nothing, so the
    # old entry counts again once its signer is listed again.
    variant_scan(output(status=402, marker=False), run_id="w2")
    (out,) = verify_now((left, *verified[1:]), "v2").outcomes
    assert (out.result, out.reason) == ("inconclusive", workflow.REFUSED) and out.entry is not None
    again = rescoped(verified, [first, second], second)
    assert reads(verified, left) == ("candidate", []) and reads(verified, again) == (MOVED[kind], [])


def test_a_drop_the_verifier_wrote_after_a_no_lapsed_stands_over_it(home, verified):
    """The two-account read. A business logic finding's cannot, since
    no verdict drops one."""
    from softauth import SoftAuthenticator
    from test_findings_access import judged_scan, swap_line

    first, second = SoftAuthenticator(), SoftAuthenticator()
    judged_scan(line=swap_line(actor_status=403))
    held_to = rescoped(verified, [first, second], first)
    findings.reject(ENGAGEMENT, waiting()["id"], "a false positive", "operator-1", verified[1], verified[2], verified_scope=held_to, passkey_signer=first.signer())
    left = rescoped(verified, [second], second)
    (out,) = verify_now((left, *verified[1:]), "v2").outcomes
    assert out.result == "not_reproduced" and out.entry is not None
    again = rescoped(verified, [first, second], second)
    for scope_now in (left, again):
        (f,) = findings.collect_complete(ENGAGEMENT, public_key=verified[2], verified_scope=scope_now)
        assert (f["status"], f["verification"]["result"], f["verification"]["chain_seq"]) == ("dropped", "not_reproduced", out.entry["seq"])
    assert stands(verified, again) == []


def test_a_finding_verified_after_a_no_lapsed_stays_verified_when_its_signer_is_listed_again(home, verified):
    from knight import report
    from softauth import SoftAuthenticator
    from test_findings_access import judged_scan

    first, second = SoftAuthenticator(), SoftAuthenticator()
    judged_scan()
    held_to = rescoped(verified, [first, second], first)
    fid = waiting()["id"]
    no = findings.reject(ENGAGEMENT, fid, "a false positive", "operator-1", verified[1], verified[2], verified_scope=held_to, passkey_signer=first.signer())
    # While it counts it stops the verdict, as before: the finding is dropped, so nothing is judged.
    assert reads(verified, held_to) == ("dropped", []) and verify_now((held_to, *verified[1:]), "v1").outcomes == []
    left = rescoped(verified, [second], second)
    (out,) = verify_now((left, *verified[1:]), "v2").outcomes
    assert out.result == "reproduced" and out.entry is not None
    again = rescoped(verified, [first, second], second)
    assert reads(verified, again) == ("verified", [])
    # The readers that ask more than its status: none finds the old no standing over it.
    whole = audit.entries(ENGAGEMENT)
    rows = findings.collect_complete(ENGAGEMENT, public_key=verified[2], verified_scope=again)
    assert findings.set_aside(whole, verified[2], again, newer()) == {} and findings.standing_no(rows[0], whole, {}) is None
    assert report._signed_lists(rows, whole, {}) == (rows, [], [], [])
    for tier, text in tiers((again, *verified[1:])).items():
        assert "Dropped:" not in text and f"audit chain entry {out.entry['seq']}" in text[text.index("## 4."):text.index("## 6.")], tier
    # A newer no, by one who is listed, stands: it was written over that verdict and not under it.
    later = findings.reject(ENGAGEMENT, fid, "a false positive after all", "operator-1", verified[1], verified[2], verified_scope=again, passkey_signer=first.signer())
    (f,) = findings.collect(ENGAGEMENT, public_key=verified[2], verified_scope=again)
    standing = findings.standing_no(f, audit.entries(ENGAGEMENT), {})
    assert f["status"] == "dropped" and standing is not None and standing["seq"] == later["seq"] > no["seq"]


def lists(verified: Any, held_to: dict) -> list[int]:
    """How many findings the report signs as verified, dropped, candidate and fixed under scope `held_to`."""
    from knight import report

    whole = audit.entries(ENGAGEMENT)
    rows = findings.collect_complete(ENGAGEMENT, public_key=verified[2], verified_scope=held_to)
    return [len(each) for each in report._signed_lists(rows, whole, findings.set_aside(whole, verified[2], held_to, newer()))]


def test_a_newer_yes_ends_a_no_that_lapsed_and_a_copied_old_one_undoes_no_true_no(home, verified):
    """Failed before: the first signer listed again dropped a finding that a listed person had confirmed since."""
    from softauth import SoftAuthenticator

    first, second = SoftAuthenticator(), SoftAuthenticator()
    variant_scan()
    verify_now(verified)
    says("reject", verified, rescoped(verified, [first, second], first), first)
    left = rescoped(verified, [second], second)
    yes = says("confirm", verified, left, second)
    again = rescoped(verified, [first, second], second)
    for held_to in (left, again):
        assert reads(verified, held_to) == ("verified", []) and lists(verified, held_to) == [1, 0, 0, 0]
    # A true no over that yes, and then the yes once more, with no key: it was signed before the no, so the no stands.
    says("reject", verified, again, first)
    assert reads(verified, again) == ("dropped", [])
    copy = audit.append(ENGAGEMENT, findings.CONFIRMED, dict(yes["data"]))
    assert not agree(verified, again, copy) and reads(verified, again) == ("dropped", []) and lists(verified, again) == [0, 1, 0, 0]


def test_a_newer_verdict_after_a_seeded_read_ends_a_no_that_lapsed(home, verified):
    """Failed before: the state kept from before the no stayed verified, and the newer verdict moved nothing there."""
    from softauth import SoftAuthenticator
    from test_findings_access import judged_scan, seed_scan

    first, second = SoftAuthenticator(), SoftAuthenticator()
    judged_scan()
    verify_now(verified)
    held_to = rescoped(verified, [first, second], first)
    findings.reject(ENGAGEMENT, waiting()["id"], "a false positive", "operator-1", verified[1], verified[2], verified_scope=held_to, passkey_signer=first.signer())
    left = rescoped(verified, [second], second)
    seed_scan()
    assert reads(verified, left) == ("candidate", [])
    # While the no counts the seeded read reopens nothing: the finding is dropped.
    assert reads(verified, rescoped(verified, [first, second], second)) == ("dropped", [])
    left = rescoped(verified, [second], second)
    (out,) = verify_now((left, *verified[1:]), "v2").outcomes
    assert out.result == "reproduced" and out.entry is not None
    again = rescoped(verified, [first, second], second)
    (f,) = findings.collect(ENGAGEMENT, public_key=verified[2], verified_scope=again)
    assert (f["status"], f["verification"]["chain_seq"]) == ("verified", out.entry["seq"]) and lists(verified, again) == [1, 0, 0, 0]


def test_a_copy_of_a_true_no_counts_nowhere_and_every_reader_names_it(home, verified):
    """Failed before: anybody who can append to the chain hid a finding with a no signed for another place, with no key."""
    from softauth import SoftAuthenticator
    from test_findings_access import judged_scan

    first, second = SoftAuthenticator(), SoftAuthenticator()
    judged_scan()
    held_to = rescoped(verified, [first, second], first)
    fid = waiting()["id"]
    no = findings.reject(ENGAGEMENT, fid, "a false positive", "operator-1", verified[1], verified[2], verified_scope=held_to, passkey_signer=first.signer())
    (out,) = verify_now((rescoped(verified, [second], second), *verified[1:]), "v2").outcomes
    again = rescoped(verified, [first, second], second)
    assert out.result == "reproduced" and reads(verified, again) == ("verified", [])
    copy = audit.append(ENGAGEMENT, findings.REJECTED, dict(no["data"]))
    words = "a no signed for another place in the chain: say it again"
    assert findings.STANDS_WORDS["copied"] == words
    assert not agree(verified, again, copy) and reads(verified, again) == ("verified", []) and lists(verified, again) == [1, 0, 0, 0]
    assert findings.not_by_scope(audit.entries(ENGAGEMENT), verified[2], again, newer()) == {copy["seq"]: "copied"}
    assert linted(verified, again) == [f"the finding_rejected entry at audit chain entry {copy['seq']}: {words}"]
    for tier, text in tiers((again, *verified[1:])).items():
        assert f"at audit chain entry {copy['seq']} hides nothing: {words}." in text, tier


def test_a_true_no_from_another_chain_of_the_same_engagement_counts_for_nothing(home, verified):
    """Last year's no by a passkey that is listed today, in this year's chain. Failed before: it dropped the finding."""
    from knight import passkey
    from softauth import SoftAuthenticator

    owner = SoftAuthenticator()
    variant_scan()
    verify_now(verified)
    pinned = rescoped(verified, [owner], owner)
    policy, chain = passkey.signer_policy(pinned), audit.entries(ENGAGEMENT)
    for head in ({"seq": chain[-1]["seq"], "hash": "0" * 64}, {"seq": chain[-1]["seq"] + 9, "hash": chain[-1]["hash"]}):
        foreign = forged("reject", verified, policy, by=owner, head=head)
        assert not agree(verified, pinned, foreign) and stands(verified, pinned)[-1] == "copied"
    assert reads(verified, pinned) == ("candidate", [])
    # The control: the same one, signed here.
    assert agree(verified, pinned, forged("reject", verified, policy, by=owner)) and reads(verified, pinned) == ("dropped", [])


@pytest.mark.parametrize("form", ["key file", "a note of a listed passkey", "a listed passkey's assertion"])
def test_an_old_no_never_counts_on_a_business_logic_finding(home, verified, form):
    """Failed before: until somebody's first answer, the key file alone hid one, though no Knight that wrote
    the older form knew the kind, so such a no can only be forged."""
    from softauth import SoftAuthenticator

    owner = SoftAuthenticator()
    variant_scan()
    verify_now(verified)
    pinned = rescoped(verified, [owner], owner)
    note = {"kind": "webauthn", "credential_id": owner.entry["credential_id"], "signature_sha256": "0" * 64}
    more: dict = {"key file": {}, "a note of a listed passkey": {"signer": note}, "a listed passkey's assertion": {"by": owner}}[form]
    no = forged("reject", verified, None, **more)
    words = "a no whose statement carries no signer policy, on a kind of finding only later ones could name: say it again"
    assert not agree(verified, pinned, no) and reads(verified, pinned) == ("candidate", []) and stands(verified, pinned) == ["newer"]
    assert linted(verified, pinned) == [f"the finding_rejected entry at audit chain entry {no['seq']}: {words}"]
    # A reader with the key and no scope hides nothing by it either, and it stops no verdict.
    assert findings.collect(ENGAGEMENT, public_key=verified[2])[0]["status"] == "candidate" and lists(verified, pinned) == [0, 0, 1, 0]
    variant_scan(output(status=402, marker=False), run_id="w2")
    (out,) = verify_now((pinned, *verified[1:]), "v2").outcomes
    assert (out.result, out.reason) == ("inconclusive", workflow.REFUSED) and reads(verified, pinned) == ("candidate", [])


def test_the_supervisor_knows_the_newer_kind_by_its_verdicts_alone():
    from knight import campaign

    assert set(campaign.VERDICTS) == set(findings.VERDICTS) and campaign.VARIANT == findings.WORKFLOW_KIND.block


def test_the_kinds_that_move_a_finding_are_one_list():
    assert set(audit.FINDING_MOVES) == {row[1] for row in findings.TRANSITIONS} == set(findings.MOVES_TO)


def test_no_person_moves_a_dropped_finding_so_a_held_state_is_never_a_drop():
    """The premise of _Before.reopened's held branch. A row that breaks it makes that branch reachable, and
    then it needs a chain of its own."""
    assert [row for row in findings.TRANSITIONS if row[0] == "dropped"] == []
    assert not set(findings.VERDICTS) & {*findings.RETESTS, findings.CONFIRMED}


def test_the_writer_counts_a_persons_entry_as_the_reader_does_and_every_one_when_it_holds_no_scope(home, verified):
    """Failed before: each writer counted every rejection that names the finding."""
    from knight import verifier
    from softauth import SoftAuthenticator

    owner = SoftAuthenticator()
    variant_scan()
    verify_now(verified)
    pinned, f = rescoped(verified, [owner], owner), waiting()
    planted = forged("reject", verified, {"approval_signers": ["pair"], "approvers": []})
    chain = audit.entries(ENGAGEMENT)
    assert verifier._moved_by(chain, f, verified[2], pinned) == [] and verifier._moved_by(chain, {**f, "id": "F-" + "0" * 24}, None, None) == []
    for key, held_to in ((None, None), (verified[2], None), (None, pinned)):
        assert verifier._moved_by(chain, f, key, held_to) == [planted]
    mine = says("reject", verified, pinned, owner)
    assert verifier._moved_by(audit.entries(ENGAGEMENT), f, verified[2], pinned) == [mine]


def test_no_no_the_key_file_alone_can_write_hides_a_finding_whatever_policy_it_carries(home, verified):
    """Failed before: each of them hid the finding, and was only named."""
    from softauth import SoftAuthenticator

    owner, own = SoftAuthenticator(), SoftAuthenticator()
    variant_scan()
    verify_now(verified)
    pinned = rescoped(verified, [owner], owner)
    made = forgeries("reject", verified, pinned, owner, own)
    chain = audit.entries(ENGAGEMENT)
    named = findings.not_by_scope(chain, verified[2], pinned, newer())
    assert not any(agree(verified, pinned, e) for e in made) and reads(verified, pinned) == ("candidate", [])
    # Two of them carry no policy: no Knight that wrote that form knew this kind of finding.
    assert named == {e["seq"]: "unlisted" if audit.carries_policy(e) else "newer" for e in made} == findings.set_aside(chain, verified[2], pinned, newer())
    assert list(named.values()).count("newer") == 2
    # The control: the listed passkey's own no hides it.
    assert agree(verified, pinned, says("reject", verified, pinned, owner)) and reads(verified, pinned) == ("dropped", [])
    # With no scope or no key nothing says how one stands.
    assert findings.not_by_scope(chain, verified[2], None, ()) == {} == findings.not_by_scope(chain, None, pinned, ())


@pytest.mark.parametrize("before", ["reject", "confirm"])
def test_an_old_no_with_no_policy_counts_only_while_none_of_the_new_form_stands_before_it(home, verified, monkeypatch, before):
    """Failed before: one written today with the policy left out hid its finding. The engagement is one an older Knight
    began: today's own first note already ends the older form."""
    from softauth import SoftAuthenticator
    from test_findings_access import judged_scan

    owner = SoftAuthenticator()
    judged_scan()
    older_notes(monkeypatch)
    pinned, seen = rescoped(verified, [owner], owner), waiting()["id"]
    forms = old_forms(owner)
    old = [forged("reject", verified, None, of=seen, **form) for form in forms]
    assert [agree(verified, pinned, e) for e in old] == [True] * 3 and reads(verified, pinned) == ("dropped", [])
    assert stands(verified, pinned) == ["chain", "note"]
    # One of the new form, though nothing bears it out, and then the same three again.
    forged(before, verified, {"approval_signers": ["pair"], "approvers": []}, of=seen)
    late = [forged("reject", verified, None, of=seen, **form) for form in forms]
    assert [agree(verified, pinned, e) for e in [*old, *late]] == [True] * 3 + [False] * 3
    named = findings.not_by_scope(audit.entries(ENGAGEMENT), verified[2], pinned, newer())
    assert [named.get(e["seq"]) for e in [*old, *late]] == ["chain", "note", None, "late", "late", "late"]
    assert findings.STANDS_WORDS["late"] in linted(verified, pinned)[-1]


def older_notes(monkeypatch: pytest.MonkeyPatch) -> None:
    """Knight's notes of the passkey settings as the Knight before that row wrote them: with no word on what answers carry."""
    from knight import passkey

    whole = passkey.policy_record

    def plain(*args: Any, **more: Any) -> Any:
        made = whole(*args, **more)
        return made and (made[0], {k: v for k, v in made[1].items() if k != "answers_carry_policy"})

    monkeypatch.setattr(passkey, "policy_record", plain)


def old_forms(owner: Any) -> tuple[dict, ...]:
    """The three shapes of a no from before statements carried a policy: the key file's, a note of a listed passkey, and its assertion."""
    return {}, {"signer": {"kind": "webauthn", "credential_id": owner.entry["credential_id"], "signature_sha256": "0" * 64}}, {"by": owner}


def test_an_old_no_after_the_note_that_answers_carry_a_policy_hides_nothing_and_every_reader_names_it(home, verified, capsys):
    """Failed before: until somebody's first answer the key file alone hid a true finding, for weeks in most engagements."""
    from knight import cli, passkey
    from softauth import SoftAuthenticator
    from test_findings_access import judged_scan

    owner = SoftAuthenticator()
    judged_scan()
    pinned, seen, was = rescoped(verified, [owner], owner), waiting()["id"], waiting()["status"]
    (note,) = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "passkey_policy"]
    made = [forged("reject", verified, None, of=seen, **form) for form in old_forms(owner)]
    words = "a no whose statement carries no signer policy, in an engagement whose answers carry one: say it again"
    assert [agree(verified, pinned, e) for e in made] == [False] * 3 and reads(verified, pinned) == (was, []) and was != "dropped"
    assert stands(verified, pinned) == ["marked"] * 3 == list(findings.set_aside(audit.entries(ENGAGEMENT), verified[2], pinned, newer()).values())
    assert linted(verified, pinned) == [f"the finding_rejected entry at audit chain entry {e['seq']}: {words}" for e in made]
    capsys.readouterr()
    assert cli.main(["findings", ENGAGEMENT, "--pub", str(verified[2]), "--scope", str(verified[3])]) == 0
    out = capsys.readouterr().out.splitlines()
    assert all(f"not counted: the rejection of finding {seen} at audit chain entry {e['seq']}: {words}" in out for e in made), out
    # The control: said again by the passkey the scope lists, it counts, and the settings' own hash did not move with the mark.
    assert agree(verified, pinned, forged("reject", verified, passkey.signer_policy(pinned), by=owner, of=seen)) and reads(verified, pinned) == ("dropped", [])
    assert note["data"]["sha256"] == passkey.digest_json(note["data"]["settings"]) and "answers_carry_policy" not in note["data"]["settings"]


@pytest.mark.parametrize("listed", [False, True], ids=["no approver", "an approver, noted by an older Knight"])
def test_an_old_no_before_any_scan_hides_nothing(home, verified, tmp_path, monkeypatch, listed):
    """The third rule. Failed before: a finding's id is known from last year's run on the same target, so a no written
    before the first scan dropped the finding from its first day. The note that answers carry a policy comes with the first command."""
    from softauth import SoftAuthenticator
    from test_findings_access import judged_scan, swap_scan

    with monkeypatch.context() as last_year:
        last_year.setenv("KNIGHT_HOME", str(tmp_path / "last-year"))
        judged_scan()
        seen = waiting()["id"]
    owner = SoftAuthenticator()
    older_notes(monkeypatch)
    held_to = rescoped(verified, [owner], owner) if listed else verified[0]
    # A call that did not finish reports no finding, so it is no scan.
    swap_scan(run_id="s0", status="killed", swaps=None)
    early = forged("reject", verified, None, of=seen)
    judged_scan()
    assert waiting()["id"] == seen
    assert not agree(verified, held_to, early) and reads(verified, held_to)[0] != "dropped" and stands(verified, held_to) == ["early"]
    assert linted(verified, held_to) == [f"the finding_rejected entry at audit chain entry {early['seq']}: a no signed before any scan ran: say it again"]
    # The control: the same words after the scan count as they did, since no note here says that answers carry a policy.
    assert agree(verified, held_to, forged("reject", verified, None, of=seen)) and reads(verified, held_to)[0] == "dropped"


def test_an_older_engagement_keeps_its_old_noes_and_no_command_writes_a_note_into_it(home, verified, monkeypatch):
    """An engagement an older Knight began, and one that gets its first approver now, lose no answer. Both hold before too,
    but for the mark in the second one's note."""
    from knight import scope
    from softauth import SoftAuthenticator
    from test_findings_access import judged_scan

    owner = SoftAuthenticator()
    judged_scan()
    seen = waiting()["id"]
    before = forged("reject", verified, None, of=seen)
    with monkeypatch.context() as older:
        older_notes(older)
        pinned = rescoped(verified, [owner], owner)
    after = forged("reject", verified, None, of=seen)
    assert [agree(verified, pinned, e) for e in (before, after)] == [True, True] and stands(verified, pinned) == ["chain", "chain"]
    # The next command, today's Knight, finds the same settings noted: it writes nothing, and one that may only read passes.
    count = len(audit.entries(ENGAGEMENT))
    assert scope.verify(verified[3], verified[2]) == scope.verify(verified[3], verified[2], read_only=True) == pinned
    assert len(audit.entries(ENGAGEMENT)) == count


def test_a_first_approver_enrolled_now_leaves_the_noes_before_the_note_as_they_were(home, verified):
    """Failed before: the no after the note counted too."""
    from softauth import SoftAuthenticator
    from test_findings_access import judged_scan

    owner = SoftAuthenticator()
    judged_scan()
    seen = waiting()["id"]
    before = forged("reject", verified, None, of=seen)
    pinned = rescoped(verified, [owner], owner)
    after = forged("reject", verified, None, of=seen)
    assert [agree(verified, pinned, e) for e in (before, after)] == [True, False] and stands(verified, pinned) == ["chain", "marked"]
    assert reads(verified, pinned) == ("dropped", [])


def test_a_changed_setting_brings_the_mark_to_an_older_engagement(home, verified, monkeypatch):
    """Failed before: the note of the change said nothing of answers, so the key file's no counted after it too."""
    from knight import passkey
    from softauth import SoftAuthenticator
    from test_findings_access import judged_scan

    owner = SoftAuthenticator()
    judged_scan()
    seen = waiting()["id"]
    with monkeypatch.context() as older:
        older_notes(older)
        pinned = rescoped(verified, [owner], owner)
    passkey.record_policy(ENGAGEMENT, passkey.Settings("enterprise", True, True), force=True)
    assert [e["data"].get("answers_carry_policy") for e in audit.entries(ENGAGEMENT) if e["kind"].startswith("passkey_policy")] == [None, True]
    assert not agree(verified, pinned, forged("reject", verified, None, of=seen)) and stands(verified, pinned) == ["marked"]


@pytest.mark.parametrize("said", [None, False, 1, "true"])
def test_only_a_note_that_says_so_in_its_own_word_is_the_mark(said):
    call, no = {"seq": 1, "kind": "call", "data": {"status": "done"}}, {"seq": 3, "kind": findings.REJECTED, "data": {"statement": "{}"}}
    note = {"seq": 2, "kind": "passkey_policy", "data": {"answers_carry_policy": said}}
    assert audit.old_no(no, [call, note, no]) is None
    assert audit.old_no(no, [call, {**note, "data": {"answers_carry_policy": True}}, no]) == "marked"
    # Another kind of entry that holds the word is no note, and a note after the no came too late to be about it.
    assert audit.old_no(no, [call, {**note, "kind": "scope_pin", "data": {"answers_carry_policy": True}}, no]) is None
    assert audit.old_no(no, [call, no, {**note, "seq": 4, "data": {"answers_carry_policy": True}}]) is None


def test_every_way_a_rejection_can_stand_has_words_of_its_own_and_the_ones_reports_printed_stay():
    """A signed report is rendered again when it is checked, so the words it may hold never change; a new reason gets new ones."""
    assert (audit.LATE, audit.MARKED, audit.EARLY) == (findings.LATE, findings.MARKED, findings.EARLY)
    assert set(findings.STANDS_WORDS) == {audit.BY_NOTE, audit.BY_CHAIN, findings.UNLISTED, findings.COPIED, findings.NEWER, findings.LATE, findings.MARKED, findings.EARLY}
    assert len(set(findings.STANDS_WORDS.values())) == len(findings.STANDS_WORDS)
    assert findings.STANDS_WORDS["late"] == "a no whose statement carries no signer policy, after one that does: say it again"


@pytest.mark.parametrize("statement, carries", [
    ('{"signer_policy": {}}', True), ('{"signer_policy": null}', True), ('{"signer\\u005fpolicy": {}}', True), ('{"reason": "signer_policy"}', False), ("{}", False),
    # What the strict reader refuses is held to more, never to less.
    ('{"a": 1, "a": 2}', True), ("[]", True), ("not JSON", True), ("[" * 200000, True), (None, True), (7, True)])
def test_a_statement_carries_a_policy_by_its_own_key_and_an_unreadable_one_counts_as_carrying_one(statement, carries):
    assert audit.carries_policy({"data": {"statement": statement}}) is carries
    assert audit.carries_policy({"data": None}) is True


def test_a_key_file_beside_passkeys_signs_by_the_scope(home, verified):
    from softauth import SoftAuthenticator

    owner = SoftAuthenticator()
    variant_scan()
    verify_now(verified)
    both = rescoped(verified, [owner], owner, take=["pair", "webauthn"])
    for kind in ("confirm", "reject"):
        assert agree(verified, both, says(kind, verified, both))
    assert stands(verified, both) == [] == linted(verified, both)


def edited(run: str, edit: Any, **second: Any) -> bytes:
    """output() with `edit` made to the requests of one run."""
    whole = json.loads(output(**second))
    edit(whole[run]["requests"])
    return json.dumps(whole).encode()


@pytest.mark.parametrize("why, path, status", [("ELSEWHERE", "/orders", 200), ("BROKE", "/shop/weak/thanks", 500)])
def test_an_order_taken_that_ended_elsewhere_or_on_a_page_that_failed_is_a_persons_to_confirm(home, verified, capsys, why, path, status):
    """Failed before: neither could ever be confirmed."""
    from knight import cli

    variant_scan(edited("skipped", lambda rs: rs[-1].update(path=path), status=status))
    (out,) = verify_now(verified).outcomes
    assert (out.result, out.reason) == ("inconclusive", getattr(workflow, why))
    capsys.readouterr()
    assert cli.main(argv(verified, waiting())) == 1
    rows = [tuple(part.strip() for part in line.split("|")) for line in capsys.readouterr().out.splitlines() if " |" in line]
    # Both ends stand side by side, last.
    at = rows.index(("the last step's changing requests led to:",) * 2)
    assert rows[at + 1:] == [("/shop/weak/thanks -> 200", f"{path} -> {status}")]
    say_yes(verified, waiting())
    (f,) = findings.collect(ENGAGEMENT, public_key=verified[2], verified_scope=verified[0])
    assert (f["status"], f["verification"]["result"]) == ("verified", "confirmed") and findings.problems(f) == []


@pytest.mark.parametrize("status, why", [("candidate", "does not wait for a person"), ("dropped", "is already dropped")])
def test_the_two_runs_of_any_judged_call_are_shown_and_say_why_no_person_may_confirm_it(home, verified, capsys, status, why):
    """Failed before: the command showed nothing unless the verdict said the flow reached its end. An order the target
    refused stays open, and a person alone drops it."""
    from knight import cli

    variant_scan(output(status=402, marker=False))
    verify_now(verified)
    if status == "dropped":
        says("reject", verified, verified[0])
    (f,) = findings.collect(ENGAGEMENT, public_key=verified[2], verified_scope=verified[0])
    assert f["status"] == status
    capsys.readouterr()
    for more in ([], ["--seen", "0" * 64, "--reason", SAW, "--key", str(verified[1])]):
        assert cli.main(argv(verified, f, *more)) == 2
        said = capsys.readouterr()
        assert "SECOND RUN: step 5 left out" in said.out and why in said.err and "nothing is signed" in said.err
        assert "--seen" not in said.out and findings.CONFIRM_ASKS not in said.out
    assert not [e for e in audit.entries(ENGAGEMENT) if e["kind"] == findings.CONFIRMED]


def shown(edit: Any, run: str = "skipped") -> list[tuple[str, str]]:
    lines = findings.runs_shown({"workflow_variants": parse.workflow_variant_v1(edited(run, edit))})
    return [tuple(part.rstrip() for part in f"{line} ".split(" | ")) for line in lines if " | " in line or line.endswith(" |")]  # type: ignore[misc]


def test_a_long_path_goes_on_behind_a_mark_so_none_writes_a_line_of_its_own():
    """Its own line. Failed before: a path cut at the column's edge began the next line where the page chose."""
    forged = "marker_at_the_end:_yes"
    path = "/" + "a" * (64 - len("  POST /")) + forged
    rows = shown(lambda rs: rs.insert(1, {**rs[0], "path": path}))
    went_on = [b.strip() for _a, *rest in rows for b in rest if forged in b]
    assert went_on and all(b.startswith("> ") for b in went_on)
    assert all(len(a) <= 64 and len(b) <= 64 for a, *rest in rows for b in rest or [""])


def test_requests_that_only_read_are_counted_and_one_sent_again_is_one_line():
    """Failed before: 480 long requests in one run printed 2,424 lines above the question."""
    many = [{"method": "GET", "path": f"/{n:03d}" + "x" * 200, "status": 200} for n in range(400)] + [{"method": "POST", "path": "/beat", "status": 204}] * 80

    def add(rs: list) -> None:
        rs[1:1] = [{**rs[0], **m} for m in many]

    lines = findings.runs_shown({"workflow_variants": parse.workflow_variant_v1(edited("skipped", add))})
    assert len(lines) < 60
    text = "\n".join(lines)
    # The first is where step 3's own redirect led, so it is named.
    assert "and 399 that only read" in text and "POST /beat -> 204, may change data, 80 times" in text
    # The page the order led to is still there by name, and so is every change.
    assert "GET /shop/weak/thanks -> 200" in text and "POST /shop/weak/confirm -> 303, may change data" in text


def test_an_answer_that_is_not_the_targets_says_whose_it_is():
    """Failed before: a relay's 502 read as the target's, and a request the browser stopped as no answer."""
    def add(rs: list) -> None:
        rs[1:1] = [{**rs[0], "path": "/relayed", "status": 502, "relay_answer": True}, {**rs[0], "path": "/stopped", "status": None, "blocked": True},
                   {**rs[0], "path": "/silent", "status": None}]

    right = [b.strip() for _a, *rest in shown(add) for b in rest]
    joined = " ".join(b.removeprefix("> ") for b in right)
    assert "POST /relayed -> 502 from Knight's relay, not the target" in joined and "POST /stopped -> stopped by the browser, never sent" in joined
    assert "POST /silent -> no answer, may change data" in joined


def test_a_report_names_the_step_that_went_otherwise_and_the_screen_the_verdicts_own_sentence(home, verified, capsys):
    """Failed before: section 4 said nothing of it, and the screen never printed the verdict."""
    from knight import cli

    variant_scan(edited("skipped", lambda rs: rs[0].update(status=500)))
    verify_now(verified)
    capsys.readouterr()
    assert cli.main(argv(verified, waiting())) == 1
    said = capsys.readouterr().out
    assert said.index(workflow.REACHED) < said.index(findings.CONFIRM_ASKS) and said.index("SECOND RUN") < said.index(workflow.REACHED)
    assert "did not end alike" not in said and "could not both name" not in said
    yes = say_yes(verified, waiting())
    assert yes["data"]["went_otherwise"] == [3]
    for tier, text in tiers(verified).items():
        assert findings.otherwise_words(5, [3]) in text, tier
    assert findings.otherwise_words(5, []) is None and "steps 3, 4 went" in str(findings.otherwise_words(5, [3, 4]))


@pytest.mark.parametrize("path, words", [("/orders", "did not end alike"), ("/", "could not both name")])
def test_the_screen_says_how_the_two_ends_differ(path, words):
    text = "\n".join(findings.runs_shown({"workflow_variants": parse.workflow_variant_v1(edited("skipped", lambda rs: rs[-1].update(path=path)))}))
    assert words in text


def test_hundreds_of_changing_requests_are_twenty_lines_and_a_count():
    """Failed before: each with a path of its own was a line, up to 4096 in a run."""
    def add(rs: list) -> None:
        rs[1:1] = [{**rs[0], "path": f"/beat-{chr(97 + n // 26)}{chr(97 + n % 26)}"} for n in range(300)]
        rs += [{**rs[-2], "path": f"/end-{chr(97 + n // 26)}{chr(97 + n % 26)}"} for n in range(300)]

    lines = findings.runs_shown({"workflow_variants": parse.workflow_variant_v1(edited("skipped", add))})
    text = "\n".join(lines)
    assert len(lines) < 110 and "more that may change data, not shown" in text and "more, not shown" in text
    assert text.count("/beat-") == findings.SHOWN_CHANGES - 1 and "POST /shop/weak/add -> 303, may change data" in text


def test_the_person_is_told_which_other_step_went_otherwise():
    """Such a step holds back a drop alone, so the screen names it. Failed before: the question was never asked."""
    raw = edited("skipped", lambda rs: rs[0].update(status=500))
    rows = parse.workflow_variant_v1(raw)
    assert workflow.judge(rows, 5) == ("inconclusive", workflow.REACHED)
    assert workflow.went_otherwise(rows, 5) == [3] and "Beside step 5, step 3 went otherwise in the second run" in findings.runs_shown({"workflow_variants": rows})[-1]
    assert "went otherwise" not in "\n".join(findings.runs_shown({"workflow_variants": parse.workflow_variant_v1(output())}))


def test_knight_findings_says_why_a_candidate_waits_and_names_the_command(home, verified, capsys):
    """Failed before: the listing said neither."""
    from knight import cli

    def listed(*more: str) -> str:
        capsys.readouterr()
        assert cli.main(["findings", ENGAGEMENT, *more]) == 0
        return capsys.readouterr().out

    key, held_to = ["--pub", str(verified[2])], ["--scope", str(verified[3])]
    variant_scan()
    assert "not judged yet: run knight verify" in listed()
    verify_now(verified)
    assert f"waits for a person: knight findings confirm shows its two runs. Its last verdict: {workflow.REACHED}" in listed()
    yes = say_yes(verified, waiting())
    for more in ([], key):  # nothing says who may give a yes until the scope does
        assert f"a confirmation at audit chain entry {yes['seq']} is not counted" in listed(*more)
    said = listed(*key, *held_to)
    assert "verified" in said and "is not counted" not in said and "waits for a person" not in said
    assert cli.main(["findings", ENGAGEMENT, *held_to]) == 2


def test_a_verdict_no_person_answers_says_so_in_the_listing(home, verified, capsys):
    from knight import cli

    variant_scan(output(status=409, marker=False))
    verify_now(verified)
    capsys.readouterr()
    assert cli.main(["findings", ENGAGEMENT]) == 0
    assert f"no person can confirm it yet; knight findings confirm shows its two runs. Its last verdict: {workflow.BLOCKED}" in capsys.readouterr().out


def test_a_refused_flow_and_an_unclear_one_both_stay_candidates(home, verified):
    variant_scan(output(status=402, marker=False))
    variant_scan(output(3, status=500), run_id="w2", inputs=inputs(skip=3))
    assert {o.reason for o in verify_now(verified).outcomes} == {workflow.REFUSED, workflow.BROKE}
    assert {f["standards"]["skip"]: f["status"] for f in findings.collect(ENGAGEMENT)} == {5: "candidate", 3: "candidate"}


def forge(f: dict, source: int, block: str = "variant", result: str = "reproduced", reason: str = workflow.REACHED) -> None:
    kind = {v: k for k, v in findings.VERDICTS.items()}[result]
    audit.append(ENGAGEMENT, kind, {"finding": f["id"], "replay_entry": None, "run_id": "v9", "record": None, "record_sha256": None,
                                    "evidence_sha256": f["sources"][0]["evidence_sha256"], block: {"source_entry": source},
                                    "result": result, "reason": reason, "by": dict(findings.VERIFIER)})


@pytest.mark.parametrize("result, reason", [("reproduced", workflow.REACHED), ("not_reproduced", workflow.REFUSED)])
def test_a_forged_result_stops_the_listing(home, result, reason):
    entry = variant_scan(output(status=402, marker=False))
    (f,) = findings.collect(ENGAGEMENT)
    forge(f, entry["seq"], result=result, reason=reason)
    with pytest.raises(findings.FindingError, match="judged again: verify/workflow.judge gives inconclusive"):
        findings.collect(ENGAGEMENT)


def test_a_verdict_naming_another_accounts_call_or_another_kinds_block_stops_the_listing(home):
    entry = variant_scan()
    (f,) = findings.collect(ENGAGEMENT)
    other = variant_scan(run_id="w2", account="other")
    body = findings.records.open(ENGAGEMENT).read_record(entry["data"])
    # One account's finding is not another's, though the flow and the step are the same.
    cited = {**f, "sources": [*f["sources"], {"chain_seq": other["seq"]}]}
    theirs = findings.records.open(ENGAGEMENT).read_record(other["data"])
    assert findings.source_problem(findings.WORKFLOW_KIND, cited, other, theirs) == \
        "its record ran another flow, left out another step or signed in as another account"
    mapped = {**entry, "data": {**entry["data"], "profile": "workflow"}}
    assert findings.source_problem(findings.WORKFLOW_KIND, f, mapped, body) == "it is not a call of playwright's variant profile"
    forge(f, entry["seq"], block="upgrade")
    with pytest.raises(findings.FindingError, match="holds an upgrade block, and the finding is no WebSocket Origin finding"):
        findings.collect(ENGAGEMENT)


def test_a_retest_is_refused_by_name_and_writes_nothing(home, verified):
    from knight import verifier

    variant_scan()
    verify_now(verified)
    say_yes(verified, waiting())
    (f,) = findings.collect(ENGAGEMENT, public_key=verified[2], verified_scope=verified[0])
    before = len(audit.entries(ENGAGEMENT))
    with pytest.raises(verifier.VerifierError) as refused:
        verifier.verify(ENGAGEMENT, "r1", verified[0], verified[2], retest=[f["id"]])
    assert str(refused.value) == verifier.RETEST_WORKFLOW.format(fid=f["id"]) and len(audit.entries(ENGAGEMENT)) == before


def test_reported_after_counts_a_variant_call_for_this_finding_alone():
    f = {"target": HOST, "standards": {"type": findings.WORKFLOW_TYPE}}
    call = {"status": "done", "lane": "web", "tool": "playwright", "profile": "variant", "target": HOST}

    def later(data: dict) -> Any:
        return findings.reported_after(f, 2, [{"kind": "call", "seq": 5, "data": data}])

    assert (later(call), later(dict(call, profile="workflow")), later(dict(call, tool="signin", profile="upgrade"))) == (5, None, None)


def test_knight_findings_lists_it_in_fixed_words(home, verified):
    variant_scan()
    verify_now(verified)
    (f,) = findings.collect(ENGAGEMENT)
    lines = findings.LANES["web"].listing(f)
    assert findings.WORKFLOW_TITLE in lines[0] and "step 5 left out of the second run" in lines[1] and "CWE-841" in lines[1] and "A04:2021" in lines[1]
    assert findings.WORKFLOW_TITLE.endswith("left out of its second run")
    assert FILL not in "".join(lines) and MARKER not in "".join(lines)


# --- the report --------------------------------------------------------------------------------------------------------


def tiers(verified: Any, notes: Path = Path(__file__).parent / "fixtures" / "report" / "notes-lab.yaml") -> dict[str, str]:
    """Both tiers as a reader sees them, each linted clean first."""
    from knight import report

    model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(notes), public_key=verified[2])
    said = {}
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        raw = report.render(m, tier)
        path, _ = report.write(m, tier, raw)
        assert report.lint(path, ENGAGEMENT, pub=verified[2], scope=verified[3], notes=notes) == [], tier
        text = raw.decode() if isinstance(raw, bytes) else str(raw)
        said[tier] = " ".join(re.sub(r"\\(.)", r"\1", text).replace("`", "").split())
    return said


def test_a_report_calls_one_the_judge_says_reached_its_end_a_candidate_and_neither_tier_holds_a_steps_text(home, verified):
    variant_scan(account="flowzzq")
    verify_now(verified)
    said = tiers(verified)
    for tier, text in said.items():
        assert "the verifier could not decide at audit chain entry" in text and workflow.REACHED in text, tier
        assert "Verified: result" not in text and "with step 5 of its signed step list" not in text, tier
        for word in (FILL, MARKER, "Doorstep", findings.flow_sha256(STEPS)):
            assert word not in text, (tier, word)
    assert "flowzzq" in said["full"] and "flowzzq" not in said["sanitized"]
    assert "/shop/weak/cart" in said["full"] and "/shop/weak/cart" not in said["sanitized"]
    assert "step 5 left out of the second run, account" in said["full"]


def test_what_a_report_says_of_the_proof_names_the_run_that_left_the_step_out():
    from knight import report

    for words in ("the two sessions of the account they left open, since neither run signs out",
                  "with one step left out of the second run", "The first run had done it as the same account", "keeps the step on the account"):
        assert words in report.WORKFLOW_LIMIT, words
    assert "with that step not done" not in report.WORKFLOW_LIMIT


def test_a_report_names_a_candidate_not_yet_judged_in_both_tiers(home, verified):
    variant_scan(account="flowzzq")
    said = tiers(verified)
    for tier, text in said.items():
        assert "not yet judged by knight verify on its variant call's own record" in text, tier
        assert ("flowzzq" in text) == (tier == "full"), tier


@pytest.mark.parametrize("why", ["NO_MARKER", "REFUSED"])
def test_one_whose_order_met_a_no_stays_open_with_the_judges_reason_whole_in_both_tiers(home, verified, why):
    # Sent back to the cart, or refused 402. Neither drops it.
    variant_scan(output(status=402, marker=False) if why == "REFUSED" else
                 edited("skipped", lambda rs: rs[-1].update(path="/shop/weak/cart"), marker=False))
    verify_now(verified)
    for tier, text in tiers(verified).items():
        assert getattr(workflow, why) in text and "Dropped:" not in text, tier


def quoting(tmp_path: Path, words: str) -> Path:
    """The lab notes with `words` as the tester's summary."""
    import yaml

    doc = yaml.safe_load((Path(__file__).parent / "fixtures" / "report" / "notes-lab.yaml").read_text(encoding="utf-8"))
    path = tmp_path / "quoting.yaml"
    path.write_text(yaml.safe_dump({**doc, "summary": words}), encoding="utf-8")
    return path


def ended(status: str, profile: str, **change: Any) -> None:
    """A workflow or a variant call that ended as `status`, with the records only a finished one has."""
    call = dict(copy.deepcopy(CALL), profile=profile, inputs=inputs(**change))
    if profile == "workflow":
        del call["inputs"]["skip"]
    if status == "done" and profile == "variant":
        variant_scan(inputs=call["inputs"])
        return
    sealed.key(ENGAGEMENT)
    done = {}
    if status == "done":
        raw = json.dumps({k: v for k, v in one_run([s["type"] for s in STEPS], CHANGES).items() if k in parse.WORKFLOW_KEYS}).encode()
        done = {"evidence_sha256": run.store_evidence(ENGAGEMENT, raw), "workflows": [{"target": HOST, **r} for r in parse.workflow_v1(raw)]}
    run.write_record(run.Result(status, call, **done, **({} if status == "done" else {"reasons": ["ended by the test"]})), {"account": call["account"]})


@pytest.mark.parametrize("profile", ["workflow", "variant"])
@pytest.mark.parametrize("status", ["done", "failed", "halted", "refused"])
def test_the_shareable_copy_holds_no_typed_value_or_marker_a_tester_quotes(home, verified, tmp_path, status, profile):
    """The sanitized tier learned neither, so the tester's own sentence
    carried both out, and lint had nothing to look for."""
    from knight import report

    ended(status, profile)
    notes = quoting(tmp_path, f"We typed {FILL} at the door, then {FILL.upper()}, and waited for {MARKER}.")
    said = tiers(verified, notes)
    assert FILL in said["full"] and MARKER in said["full"]
    assert FILL not in said["sanitized"].lower() and MARKER not in said["sanitized"]
    assert "We typed P-" in said["sanitized"] and "and waited for P-" in said["sanitized"]
    # And lint searches for them: a value written back into the shareable copy by hand is a problem.
    model = report.sanitize(report.build(ENGAGEMENT, verified[0], None, report.load_notes(notes), public_key=verified[2]), ENGAGEMENT)
    raw = report.render(model, "sanitized")
    path, _ = report.write(model, "sanitized", raw)
    for value in (FILL, MARKER):
        path.write_bytes(raw.replace(b"We typed ", b"We typed " + value.encode() + b" and ", 1))
        found = report.lint(path, ENGAGEMENT, pub=verified[2], scope=verified[3], notes=notes)
        assert any("a host, address, path or parameter name the full tier holds" in p for p in found), (value, found)


@pytest.mark.parametrize("value", ["пароль-дверь", "Поварская улица", "東京都港区", "مرحبا بكم"])
def test_a_typed_value_with_no_latin_letter_or_digit_is_hidden_and_searched_for_too(home, verified, tmp_path, value):
    """Failed before: the token table kept only a form with a Latin letter or a digit, so a
    typed value in another script stood raw in the shareable copy, and lint was silent."""
    from knight import report

    ended("done", "variant", steps=[*STEPS[:3], dict(STEPS[3], value=value), *STEPS[4:]])
    notes = quoting(tmp_path, f"We typed {value} at the door.")
    said = tiers(verified, notes)
    assert value in said["full"] and value not in said["sanitized"] and "We typed P-" in said["sanitized"]
    model = report.sanitize(report.build(ENGAGEMENT, verified[0], None, report.load_notes(notes), public_key=verified[2]), ENGAGEMENT)
    raw = report.render(model, "sanitized")
    path, _ = report.write(model, "sanitized", raw)
    path.write_bytes(raw.replace(b"We typed ", b"We typed " + value.encode() + b" and ", 1))
    assert any("the full tier holds" in p for p in report.lint(path, ENGAGEMENT, pub=verified[2], scope=verified[3], notes=notes))


def test_only_a_typed_value_is_read_so_and_no_report_without_a_workflow_changes(home, verified):
    # Another value with no Latin letter or digit is left as the reports up to version 9 left it. From version 10 on it is hidden too, typed or not.
    from knight import report

    variant_scan()
    model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(Path(__file__).parent / "fixtures" / "report" / "notes-lab.yaml"), public_key=verified[2])
    assert model.typed == {FILL, MARKER} and report.sanitize(model, ENGAGEMENT).typed == frozenset()
    # A model built without them fails, so a join that drops the line cannot print one raw. Failed before.
    (typed,) = [f for f in dataclasses.fields(report.Model) if f.name == "typed"]
    assert typed.default is typed.default_factory is dataclasses.MISSING
    odd = report.Value("пароль-дверь", "param")
    for renderer, typed, held in (("knight.report/9", frozenset(), False), ("knight.report/9", frozenset({odd.text}), True),
                                  (report.RENDERER, frozenset(), True), (report.RENDERER, frozenset({odd.text}), True)):
        table, _ = report._token_table(dataclasses.replace(model, renderer=renderer, hidden=(odd,), typed=typed), report._Handles(ENGAGEMENT))
        assert (report._fold(odd.text) in table) is held
    # Signs alone name nothing, typed or not.
    signs = report.Value("!!!!", "param")
    assert report._fold(signs.text) not in report._token_table(dataclasses.replace(model, hidden=(signs,), typed=frozenset({signs.text})), report._Handles(ENGAGEMENT))[0]


def test_a_typed_number_and_a_value_with_spaces_at_its_ends_are_learned_and_a_short_one_is_not(home, verified, tmp_path):
    steps = [*STEPS[:3], dict(STEPS[3], value=" 75201 "), dict(STEPS[3], value="abc"), *STEPS[4:]]
    ended("failed", "variant", steps=steps)
    said = tiers(verified, quoting(tmp_path, "The gate code was abc. The postcode was 75201."))["sanitized"]
    assert "75201" not in said and "The gate code was abc." in said  # docs/engineering/known-gaps.md: under four characters is left alone


def test_a_typed_value_that_is_knights_own_word_leaves_the_sentences_that_use_it_alone(home, verified, tmp_path):
    ended("failed", "variant", steps=[*STEPS[:3], dict(STEPS[3], value="verified"), *STEPS[4:]])
    assert "Nothing was verified by hand." in tiers(verified, quoting(tmp_path, "Nothing was verified by hand."))["sanitized"]


PLAIN = "The target refused the request, the full order went out on one click, and a fill, a capture and sign_in of the variant stand."


@pytest.mark.parametrize("profile", ["workflow", "variant"])
def test_a_workflows_own_words_stay_words_in_the_shareable_copy(home, verified, tmp_path, profile):
    """The record's closed words were learned as the target's, so "refused the request" read
    "refused the P-1f58b9145b24"."""
    ended("done", profile)
    assert PLAIN in tiers(verified, quoting(tmp_path, PLAIN))["sanitized"]


def test_a_workflows_word_that_another_record_holds_is_the_targets_and_is_learned():
    from knight import report

    def learned(*bodies: dict[str, Any]) -> set[str]:
        return {v.text for v in report._record_values([({}, {}, body) for body in bodies], [], [], set())}

    raw = json.loads(output())
    flow = {"workflow_variants": parse.workflow_variant_v1(json.dumps(raw).encode())}
    assert not {"request", "variant", "click", "capture", "sign_in", "sent", "full", "step"} & learned(flow)
    assert "/shop/weak/pay" in learned(flow)
    assert "request" in learned(flow, {"assets": [{"name": "request"}]})
    # A report with no workflow reads as it always did: the words are in no list every report shares.
    assert not {"request", "click", "sign_in", "capture"} & report._record_words([], [])
    assert {"request", "click"} <= learned({"assets": [{"name": "request"}, {"name": "click"}]})


def test_every_closed_word_a_workflows_record_can_hold_is_one_the_report_knows():
    from knight import report

    folder = Path(__file__).parent / "fixtures"
    rows = [r for f in sorted((folder / "workflow").glob("*.json")) for r in parse.workflow_v1(f.read_bytes())]
    rows += [r for f in sorted((folder / "workflow_variant").glob("*.json")) for r in parse.workflow_variant_v1(f.read_bytes())]
    held = {v for r in rows for k, v in r.items() if isinstance(v, str) and k not in ("path", "path_template", "method", "target")}
    assert held and held <= report.WORKFLOW_CLOSED and {r["kind"] for r in rows} == {"variant", "run", "step", "request"}


def test_an_older_note_put_in_before_the_first_command_keeps_the_mark_out_of_no_new_engagement(home, verified, monkeypatch):
    """Failed before: one line in the shape an older Knight wrote, before the first scan, and Knight never wrote the mark, so the key
    file alone hid a true finding for as long as nobody had answered one."""
    from knight import passkey
    from softauth import SoftAuthenticator
    from test_findings_access import judged_scan

    owner, settings = SoftAuthenticator(), passkey.settings().summary()
    audit.append(ENGAGEMENT, "passkey_policy", {"settings": settings, "sha256": passkey.digest_json(settings), "previous": None})
    pinned = rescoped(verified, [owner], owner)
    judged_scan()
    seen, was = waiting()["id"], waiting()["status"]
    assert not agree(verified, pinned, forged("reject", verified, None, of=seen))
    assert reads(verified, pinned) == (was, []) and was != "dropped" and stands(verified, pinned) == ["marked"]


@pytest.mark.parametrize("by", ["a passkey", "the key file"])
def test_the_signing_summary_never_says_that_an_older_no_lapses_with_its_signer(home, verified, monkeypatch, by):
    """Failed before: the signer read "1 no ... count no more under this scope", and the finding stayed hidden under that very scope."""
    from knight import scope
    from softauth import SoftAuthenticator
    from test_findings_access import judged_scan

    owner, desk = SoftAuthenticator(), SoftAuthenticator()
    judged_scan()
    older_notes(monkeypatch)
    seen = waiting()["id"]
    if by == "a passkey":
        rescoped(verified, [owner, desk], owner)
        made = forged("reject", verified, None, of=seen, by=owner)
    else:
        made = forged("reject", verified, None, of=seen)
    shown: list[str] = []
    whole = scope.summary
    monkeypatch.setattr(scope, "summary", lambda *a, **k: (shown.append(whole(*a, **k)), shown[-1])[1])
    pinned = rescoped(verified, [desk], desk)
    assert agree(verified, pinned, made) and reads(verified, pinned) == ("dropped", [])
    parts = [p for p in shown[-1].split(scope.SEPARATOR) if p.startswith(("LAPSES", "STAYS"))]
    assert len(parts) == 1 and parts[0].startswith("STAYS: 1 older no on findings by "), parts
