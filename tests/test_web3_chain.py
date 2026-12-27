"""web-3 end to end on paper: a mapped flow, a web-3 plan, knight approve --plan, the run loop's
gate, a variant's record, knight verify's verdict, and the next plan.

The map's and the variant's records are written as the run loop writes them, from hand-built browser output that goes
through the real parsers; no browser, relay or container ran. The scope, the plan, the batch, the gate and the verdict are
the real ones. It is the first test where a step list goes through plan, decision, batch and plan.calls as a planned
job. A real browser on the lab's checkout is commit 11's live test.

All but the first test's plan are pins of code earlier commits wrote; the first failed before web-3 was registered.
"""

from __future__ import annotations

import copy
import json

import pytest

import sealed
from knight import accounts, audit, batch, decision, findings, graph, parse, plan, run, scope, verifier
from knight.verify import workflow
from opabin import needs_opa
from test_findings_workflow import CALL, CHANGES, FILL, HOST, MARKER, STEPS, one_run, variant_scan
from test_plan import home, keys, signed  # noqa: F401 - fixtures
from test_run_signin import REAL_ASK

STEP = {"kind": "json", "path": "/shop/login", "username_field": "name", "password_field": "password",
        "session": {"kind": "cookie", "name": "shop_checkout"}, "check_path": "/shop/session", "port": 3000, "scheme": "http"}
SHOPPER = {"id": "customer", "target": HOST, "role": "customer", "credential_ref": "lab-customer", "signin": STEP}


def mapped(run_id: str = "m1", marker: bool = True) -> None:
    """A finished map of STEPS as `knight run` records one."""
    whole = {k: v for k, v in one_run([s["type"] for s in STEPS], CHANGES, marker=marker).items()
             if k not in ("final_status", "final_page", "marker_before", "check_status")}
    raw = json.dumps(whole).encode()
    call = {**copy.deepcopy(CALL), "run_id": run_id, "profile": "workflow",
            "inputs": {k: copy.deepcopy(v) for k, v in CALL["inputs"].items() if k != "skip"}}
    sealed.key("lab-001")
    rows = [{"target": HOST, **r} for r in parse.workflow_v1(raw)]
    run.write_record(run.Result("done", call, evidence_sha256=run.store_evidence("lab-001", raw), workflows=rows), {"account": "customer"})


def lab(tmp_path, keys) -> tuple:
    path = signed(tmp_path, keys, knowledge={"level": "gray_box"}, accounts=[copy.deepcopy(SHOPPER)], web_daemon="knight-net")
    return path, scope.verify(path, keys[1])


def made(path, keys) -> dict:
    """knight plan --rules web-3 as the command line makes it: the plan made, sealed and recorded in the chain."""
    doc = plan.make("lab-001", path, keys[1], rules="web-3")
    written, _ = plan.write(doc)
    decision.record_plan(doc, written.name)
    return doc


def skip_of(doc: dict, skip: int) -> dict:
    (found,) = [c for c in doc["candidates"] if c["inputs"]["skip"] == skip]
    return found


@needs_opa
def test_a_mapped_flow_gives_a_plan_whose_step_skips_wait_for_a_signature_and_the_plan_reproduces(home, tmp_path, keys):
    path, _ = lab(tmp_path, keys)
    mapped()
    doc = made(path, keys)
    assert doc["rules"] == "web-3" and sorted(c["inputs"]["skip"] for c in doc["candidates"]) == [3, 5]
    assert {(c["tool"], c["profile"], c["account"]) for c in doc["candidates"]} == {("playwright", "variant", "customer")}
    # The steps are the operator's own, whole, from the finished map's job.
    assert all(c["inputs"]["steps"] == STEPS and c["inputs"]["marker"] == MARKER for c in doc["candidates"])
    (record,) = [e["data"] for e in audit.read("lab-001") if e["kind"] == decision.PLAN]
    assert sorted(record["needs_signature"]) == sorted(c["rank"] for c in doc["candidates"])
    assert plan.check(doc, keys[1]) == [] and plan.against_chain(doc)["problems"] == []


@needs_opa
def test_a_changed_step_list_or_account_does_not_reproduce(home, tmp_path, keys):
    path, _ = lab(tmp_path, keys)
    mapped()
    doc = made(path, keys)
    for change in ({"account": "other"}, {"inputs": {**doc["candidates"][0]["inputs"], "steps": STEPS[:-1]}},
                   {"inputs": {**doc["candidates"][0]["inputs"], "marker": "another-marker-1"}}):
        forged = copy.deepcopy(doc)
        forged["candidates"][0].update(copy.deepcopy(change))
        assert plan.check(forged, keys[1]), change


@needs_opa
def test_a_map_that_never_saw_its_marker_plans_nothing(home, tmp_path, keys):
    path, _ = lab(tmp_path, keys)
    mapped(marker=False)
    doc = made(path, keys)
    assert doc["candidates"] == [] and any("did not hold the marker" in s["why"] for s in doc["skipped"])


def test_no_advisor_round_runs_under_web_3():
    from pathlib import Path

    with pytest.raises(plan.PlanError) as refused:
        plan.make("lab-001", Path("unread.yaml"), Path("unread.pub"), advise=lambda recorded: ({}, []), rules="web-3")
    assert str(refused.value) == plan.advisor_refused("web-3")


@needs_opa
def test_the_signed_variant_passes_the_real_gate_and_another_steps_does_not_ride_its_rank(home, tmp_path, keys, monkeypatch):
    path, verified = lab(tmp_path, keys)
    mapped()
    doc = made(path, keys)
    one = skip_of(doc, 5)
    # The relay's image and the host are this machine's, and signing makes a dry run that asks for both: what they decide is tests/test_run_workflow.py's.
    monkeypatch.setattr(run, "relay_installed", lambda: True)
    monkeypatch.setattr(run, "on_macos", lambda: False)
    signed_batch = batch.sign(doc, verified, keys[1], keys[0], "r9", ranks=[one["rank"]])
    (item,) = signed_batch["items"]
    assert (item["rank"], item["account"]) == (one["rank"], "customer") and "owner_account" not in item
    (call,) = [c for c in plan.calls(doc, "r9") if c["rank"] == one["rank"]]
    assert call["account"] == "customer" and call["inputs"] == one["inputs"]
    monkeypatch.setattr(accounts, "resolve", lambda *a, **k: pytest.fail("a password was opened"))
    answers = []

    def ask(*args, **kwargs):
        answers.append(REAL_ASK(*args, **kwargs))
        return run.gate.Decision(False, ["stopped by the test after the gate's first answer"])

    monkeypatch.setattr(run.gate, "ask", ask)
    stopped = run.execute(dict(call), verified, keys[1], batch_doc=signed_batch)
    assert stopped.status == "refused" and len(answers) == 1, (stopped.status, stopped.reasons)
    assert answers[0].allow and answers[0].reasons == [], answers[0].reasons
    # The same rank with another step left out is another call: the signature does not cover it.
    other = {**call, "inputs": {**call["inputs"], "skip": 3}}
    refused = run.execute(other, verified, keys[1], batch_doc=signed_batch)
    # Refused by the batch, for the arguments its item signed, before the gate is asked again (R85: any refusal passed here).
    (why,) = refused.reasons
    assert refused.status == "refused" and len(answers) == 1, (refused.status, refused.reasons)
    assert why.startswith(f"batch rank {one['rank']} args_sha256 ") and "does not match the call's" in why


@needs_opa
def test_the_variants_verdict_closes_the_loop_and_the_next_plan_leaves_that_step_alone(home, tmp_path, keys):
    path, verified = lab(tmp_path, keys)
    mapped()
    one = skip_of(made(path, keys), 5)
    entry = variant_scan(run_id="r9", inputs=copy.deepcopy(one["inputs"]), account=one["account"])
    report = verifier.verify("lab-001", "v1", verified, keys[1])
    assert [(o.result, o.reason) for o in report.outcomes] == [("inconclusive", workflow.REACHED)]
    (f,) = findings.collect("lab-001")
    # A person confirms it or drops it; the judge's word leaves it a candidate.
    assert (f["status"], f["reproduce"], [s["chain_seq"] for s in f["sources"]], f["standards"]["skip"]) == ("candidate", {}, [entry["seq"]], 5)
    # The map and the variant are two jobs, each with its account; only the map's records are the graph's to read.
    g = graph.build("lab-001")
    assert sorted((j["profile"], j["account"]) for j in g["done"]) == [("variant", "customer"), ("workflow", "customer")]
    assert len([n for n in g["nodes"] if n["kind"] == "workflow_map"]) == 1
    again = plan.make("lab-001", path, keys[1], rules="web-3")
    assert [c["inputs"]["skip"] for c in again["candidates"]] == [3]
    assert any("run without step 5, has finished" in s["why"] for s in again["skipped"])
    # No fill value or marker is in a node of the graph.
    assert FILL not in json.dumps(g["nodes"]) and MARKER not in json.dumps(g["nodes"])
