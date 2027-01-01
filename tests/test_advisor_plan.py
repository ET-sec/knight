"""The advisor inside `knight plan`: one call, proposals scored and gated like rule candidates, replay with no model call.

Every model reply here is recorded: a fake transport stands in for Ollama or
Anthropic, shaped like their real replies. The Ollama path with gemma4:e4b is
the primary one; Anthropic runs only under a scope that allows it.
"""

import copy
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest
import yaml
import sealed
import childenv
from fakeadvisor import Fake, ollama_reply
from opabin import needs_opa

from knight import advisor, audit, binding, cli, consult, decision, estimate, gate, notes, parse, plan, providers, records, run, scope
from test_decision import docker, home  # noqa: F401 - fixtures
from test_plan import scan as lab_scan
from test_plan_web import failed_crawl, nmap, service

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "scope" / "lab.yaml"
TARGET = "juice-shop.lab.test"
GEMMA = {"provider": "ollama", "model": "gemma4:e4b", "base_url": "http://127.0.0.1:11435"}
SONNET = {"provider": "anthropic", "model": "claude-sonnet-5"}
ALLOW = {"model_policy": "allowlist", "model_providers": ["anthropic"]}
KEY = {"ANTHROPIC_API_KEY": "sk-ant-api03-test"}


@pytest.fixture
def keys(tmp_path):
    private, public = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, public)
    return private, public


def signed(tmp_path, keys, **changes) -> Path:
    doc = yaml.safe_load(EXAMPLE.read_text())
    doc["scope"].update(changes)
    path = tmp_path / "scope.yaml"
    path.write_text(yaml.safe_dump(doc))
    scope.sign(path, keys[0])
    return path


def sweep(ports=(3000, 8080), target=TARGET, address="172.18.0.2"):
    """A finished naabu top100 sweep that found these open ports."""
    call = {"engagement": "lab-001", "run_id": "r1", "lane": "scout", "tool": "naabu", "target": target, "inputs": {"port_profile": "top100"}, "resolved_address": address}
    data = "".join(json.dumps({"ip": address, "port": p, "protocol": "tcp"}) + "\n" for p in ports).encode()
    sealed.key("lab-001")
    result = run.Result(status="done", call=call)
    result.evidence_sha256 = run.store_evidence("lab-001", data)
    result.assets = [{"target": target, **a} for a in parse.parse("naabu_json_v1", data)]
    run.write_record(result, {})


def job(tool="nmap", inputs=None, target="target#1", lane="scout", profile=None, why="worth a look"):
    return {"lane": lane, "tool": tool, "profile": profile, "target": target, "inputs": {"port_profile": "top1000"} if inputs is None else inputs, "why": why}


def anthropic_reply(text=None, stop="end_turn", details=None):
    return {
        "id": "msg_01",
        "type": "message",
        "role": "assistant",
        "model": "claude-sonnet-5",
        "content": [] if text is None else [{"type": "text", "text": text}],
        "stop_reason": stop,
        "stop_details": details,
        "usage": {"input_tokens": 2400, "output_tokens": 110},
    }


def gemma_says(*proposals, raw=None):
    return Fake((200, ollama_reply(raw if raw is not None else json.dumps({"proposals": list(proposals)}))))


def make(tmp_path, keys, fake, config=GEMMA, environ=None, **scope_changes):
    return consult.make_plan("lab-001", signed(tmp_path, keys, **scope_changes), keys[1], config=consult.validate_config({"advisor": config}), transport=fake, environ=environ)


def advisor_candidates(doc):
    return [c for c in doc["candidates"] if c["origin"] == "advisor"]


def no_model(*args, **kwargs):
    raise AssertionError("replaying a plan must not call a model")


# --- advisor off ------------------------------------------------------------------


@needs_opa
def test_with_the_advisor_off_a_plan_is_what_it_was_before_the_advisor(tmp_path, keys):
    sweep()
    off = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    assert "advisor" not in off["recorded"] and off["advisor"] == "off" and off["recorded"]["advisor_proposals"] == []
    assert [e["kind"] for e in audit.read("lab-001")] == ["evidence_key", "call"]


# --- Gemma through Ollama: the primary path -----------------------------------------


@needs_opa
def test_a_good_gemma_reply_becomes_an_advisor_candidate_scored_like_a_rule(tmp_path, keys):
    sweep()
    fake = gemma_says(job(why="a full service scan of the top 1000 ports"))
    doc = make(tmp_path, keys, fake)
    assert len(fake.calls) == 1 and fake.calls[0][1] == "http://127.0.0.1:11435/api/chat"
    assert doc["advisor"] == "ollama:gemma4:e4b"
    rules = [c for c in doc["candidates"] if c["origin"] == "rule"]
    (adv,) = advisor_candidates(doc)
    # The same factors and priority as a rule candidate on the same target, and the cost from the weights.
    assert adv["factors"] == rules[0]["factors"] and adv["priority"] == rules[0]["priority"]
    assert adv["cost"] == plan.load_weights()["cost"]["scout/nmap/top1000"] == 5
    assert (adv["lane"], adv["tool"], adv["target"], adv["inputs"], adv["rule"], adv["proposal"]) == ("scout", "nmap", TARGET, {"port_profile": "top1000"}, "advisor", 1)
    assert adv["key"].startswith(f"scout/nmap/top1000/{TARGET}/advisor-")
    assert adv["why"] == "a full service scan of the top 1000 ports"
    # Same priority, so cost then origin decide: the advisor never wins a tie with a rule.
    assert doc["candidates"][-1] is adv and doc["selected"] == rules[0]["key"]
    rec = doc["recorded"]["advisor"]
    assert (rec["status"], rec["accepted"], rec["dropped"], rec["model_returned"], rec["usage"]) == ("answered", [1], [], "gemma4:e4b", {"input_tokens": 2310, "output_tokens": 96, "counted": "provider"})
    assert doc["recorded"]["advisor_proposals"] == [{"n": 1, "lane": "scout", "tool": "nmap", "profile": None, "ref": "target#1", "target": TARGET, "inputs": {"port_profile": "top1000"}, "cost_key": "scout/nmap/top1000", "why": "a full service scan of the top 1000 ports"}]
    assert doc["inputs"]["advisor_proposals_sha256"] == plan._hash(doc["recorded"]["advisor_proposals"])
    # The model saw only references, never the target's name.
    prompt = json.dumps(fake.calls[0][2])
    assert TARGET not in prompt and "target#1" in prompt
    assert fake.calls[0][2]["format"] == advisor.PROPOSAL_SCHEMA and fake.calls[0][2]["think"] is False


@needs_opa
def test_an_advisor_candidate_carries_the_exec_sha256_the_harness_computes(tmp_path, keys):
    # The advisor loop binds its own candidates: the first bind ran on the rule candidates alone.
    sweep()
    doc = make(tmp_path, keys, gemma_says(job(why="a full service scan of the top 1000 ports")))
    (adv,) = advisor_candidates(doc)
    assert adv["exec_sha256"] == binding.exec_sha256(adv["lane"], adv["tool"], adv.get("profile"), adv["inputs"])
    assert doc["recorded"]["exec_sha256"][adv["key"]] == adv["exec_sha256"]
    assert plan.check(doc, keys[1]) == []


@needs_opa
def test_an_advisor_proposed_rank_runs_through_the_harness_without_plan_again(home, tmp_path, keys, docker):
    sweep()
    doc = make(tmp_path, keys, gemma_says(job(why="a full service scan of the top 1000 ports")))
    decision.record_plan(doc, plan.write(doc)[0].name, notes.for_plan(doc))
    (adv,) = advisor_candidates(doc)
    (call,) = [c for c in plan.calls(doc, "r9") if c["rank"] == adv["rank"]]
    result = run.execute(call, scope.verify(tmp_path / "scope.yaml", keys[1]), keys[1])
    assert result.status == "done", result.reasons
    assert result.call["exec_sha256"] == adv["exec_sha256"]


@needs_opa
def test_an_nmap_listed_proposal_with_no_ports_is_dropped_and_the_rest_stands(tmp_path, keys):
    """gemma4:e4b's measured weak spot: a listed scan with an empty port list."""
    sweep()
    fake = gemma_says(job(inputs={"port_profile": "listed", "ports": []}, why="identify services"), job(why="wider scan"))
    doc = make(tmp_path, keys, fake)
    rec = doc["recorded"]["advisor"]
    assert rec["accepted"] == [2]
    assert rec["dropped"] == [{"n": 1, "proposal": rec["dropped"][0]["proposal"], "reasons": ["inputs: proposal 1: ports must list at least one port for this mode"]}]
    assert [c["proposal"] for c in advisor_candidates(doc)] == [2]
    assert {c["rule"] for c in doc["candidates"] if c["origin"] == "rule"} == {"scout.identify-services", "scout.wider-ports"}
    assert plan.check(doc, keys[1]) == []


@needs_opa
def test_ports_a_model_lists_out_of_order_are_planned_in_the_profiles_one_spelling(tmp_path, keys):
    sweep(ports=(3000,))
    doc = make(tmp_path, keys, gemma_says(job(inputs={"port_profile": "listed", "ports": [8443, 22]})))
    (adv,) = advisor_candidates(doc)
    assert adv["inputs"] == {"port_profile": "listed", "ports": [22, 8443]}


@pytest.mark.parametrize(
    "proposal, reason",
    [
        (job(tool="zap", lane="web", profile="active"), "menu: proposal 1 names web/zap/active, which is not on the menu"),
        (job(target="target#9"), "target: proposal 1 names target#9, which the view does not hold"),
        (job(target="offscope.lab.test"), "scope: proposal 1 names 'offscope.lab.test' by text, a target outside the scope"),
        (job(inputs={"port_profile": "top100", "script": "vuln"}), "inputs: proposal 1: unknown input 'script'"),
        (job(tool="naabu", inputs={"port_profile": "top1000"}), "duplicate: proposal 1 repeats a rule candidate"),
        (job(tool="naabu", inputs={"port_profile": "top100"}), "duplicate: proposal 1 repeats a job already done"),
        ({**job(), "why": ""}, "schema: answer.proposals[0].why"),
    ],
)
@needs_opa
def test_a_proposal_with_any_problem_is_dropped_with_its_reason(tmp_path, keys, proposal, reason):
    sweep()
    doc = make(tmp_path, keys, gemma_says(proposal))
    (dropped,) = doc["recorded"]["advisor"]["dropped"]
    assert any(r.startswith(reason) for r in dropped["reasons"]), dropped["reasons"]
    assert advisor_candidates(doc) == [] and doc["recorded"]["advisor_proposals"] == []
    assert doc["candidates"] and plan.check(doc, keys[1]) == []


@needs_opa
def test_a_proposal_whose_job_has_no_cost_is_dropped(tmp_path, keys, monkeypatch):
    real = plan.load_weights

    def without_crawls(path=None, rules=plan.RULES):
        w = real(path, rules)
        return {**w, "cost": {k: v for k, v in w["cost"].items() if not k.startswith("web/")}}

    monkeypatch.setattr(plan, "load_weights", without_crawls)
    sweep()
    doc = make(tmp_path, keys, gemma_says(job(lane="web", tool="scrapling", profile="fetch", inputs={"scheme": "http", "port": 3000})))
    (dropped,) = doc["recorded"]["advisor"]["dropped"]
    assert dropped["reasons"] == ["cost: proposal 1: [planner.cost] holds no cost for web/scrapling/http, and a job is never given a guessed cost"]
    assert advisor_candidates(doc) == []


@needs_opa
def test_a_crawl_proposal_is_accepted_gated_and_replayed(tmp_path, keys, monkeypatch):
    # Before rule set web-1 the weights held no crawl cost, so every crawl the advisor proposed was dropped.
    sweep()
    asked = []
    real_ask = gate.ask
    monkeypatch.setattr(gate, "ask", lambda call, sc, root=None, **k: asked.append(call) or real_ask(call, sc, root, **k))
    doc = make(tmp_path, keys, gemma_says(job(lane="web", tool="scrapling", profile="fetch", inputs={"scheme": "https", "port": 8080}, why="8080 may serve a web app")))
    (adv,) = advisor_candidates(doc)
    assert (adv["lane"], adv["tool"], adv["profile"], adv["inputs"], adv["cost"]) == ("web", "scrapling", "fetch", {"scheme": "https", "port": 8080}, 4)
    assert adv["key"].startswith(f"web/scrapling/https/{TARGET}/advisor-")
    # The gate was asked about it with its profile, as it will be when it runs.
    assert [c.get("profile") for c in asked if c["tool"] == "scrapling"] == ["fetch"]
    assert doc["recorded"]["gate_preflight"]["needs_signature"] == [] and doc["recorded"]["advisor"]["gate_dropped"] == []
    (call,) = [c for c in plan.calls(doc, "r2") if c["tool"] == "scrapling"]
    assert call["profile"] == "fetch" and call["inputs"] == {"scheme": "https", "port": 8080}
    monkeypatch.setattr(providers, "send", no_model)
    assert plan.check(doc, keys[1]) == []


@needs_opa
def test_a_proposal_repeating_an_earlier_one_is_dropped(tmp_path, keys):
    sweep()
    doc = make(tmp_path, keys, gemma_says(job(), job(inputs={"port_profile": "top1000", "ports": []})))
    assert doc["recorded"]["advisor"]["dropped"][0]["reasons"] == ["duplicate: proposal 2 repeats proposal 1"]


# --- the crawl cap holds for the advisor too ---------------------------------------------


@pytest.mark.parametrize(
    "facts",
    [
        # Port 3000 open with no service named: no rule ever plans its crawl, so only the crawl cap stops the advisor's.
        sweep,
        # The frozen lab scan names HTTP on port 3000: rule web.first-crawl planned its crawl until the cap stopped it.
        lambda: lab_scan("top1000"),
    ],
    ids=["naabu-sweep", "lab-nmap-scan"],
)
@needs_opa
def test_an_advisor_crawl_of_an_origin_past_the_crawl_cap_is_dropped_and_the_plan_checks(tmp_path, keys, monkeypatch, capsys, facts):
    facts()
    # Two crawls of the origin with other page budgets, each failed once: the cap counts the origin, whatever the budget.
    failed_crawl()
    failed_crawl(run_id="rf2", max_pages=7)
    views = []
    real_view = advisor.view
    monkeypatch.setattr(advisor, "view", lambda recorded, root=None: views.append(recorded.get("failed")) or real_view(recorded, root))
    capped = job(lane="web", tool="scrapling", profile="fetch", inputs={"scheme": "http", "port": 3000, "max_pages": 7}, why="3000 may serve a web app")
    other = job(lane="web", tool="scrapling", profile="fetch", inputs={"scheme": "https", "port": 8080}, why="8080 may serve a web app")
    doc = make(tmp_path, keys, gemma_says(capped, other))
    rec = doc["recorded"]
    assert rec["failed"] == [
        {"lane": "web", "tool": "scrapling", "profile": "fetch", "target": TARGET, "inputs": {"max_pages": pages, "port": 3000, "scheme": "http"}, "failures": 1, "causes": ["tool_exit"]} for pages in (50, 7)
    ]
    # The advisor's crawl of the capped origin is dropped for the cap, counted over both budgets, and the other origin stands.
    assert [d["reasons"] for d in rec["advisor"]["dropped"]] == [["duplicate: proposal 1 repeats a crawl that failed 2 times"]]
    assert rec["advisor"]["accepted"] == [2]
    assert [(c["inputs"]["scheme"], c["inputs"]["port"]) for c in advisor_candidates(doc)] == [("https", 8080)]
    assert not [c for c in doc["candidates"] if c["tool"] == "scrapling" and c["inputs"]["port"] == 3000]
    # Checking the plan reads the reply again from the same facts and drops the same proposal, with no model call.
    path, _ = plan.write(doc)
    decision.record_plan(doc, path.name, notes.for_plan(doc))
    monkeypatch.setattr(providers, "send", no_model)
    stored = records.read_plan(path)
    assert plan.check(stored, keys[1]) == []
    assert plan.against_chain(stored)["problems"] == []
    assert cli.main(["plan", "--check", str(path), "--pub", str(keys[1])]) == 0
    assert "reproduces" in capsys.readouterr().out
    # Every view the advisor was built from, to ask it and to check its reply, held the failed crawls the rule saw.
    assert len(views) >= 3 and all(f == rec["failed"] for f in views), views


GIVES = "the recorded advisor reply, read again, gives other proposals than the plan holds and the gate dropped"
DROPS = "the recorded advisor reply, read again, drops other proposals or for other reasons than its record says"
PAST_CAP = "advisor proposal 1 crawls an origin past the crawl cap, which its record did not drop it for; plan again"


@pytest.mark.parametrize(
    "facts, port, old_ports, problems",
    [
        # No rule plans port 3000, so the advisor's crawl of it was planned past the cap: the plan itself now refuses it.
        (
            sweep,
            3000,
            [3000],
            ["the plan cannot be recomputed: advisor proposal 1 crawls http port 3000, an origin whose crawl failed 2 times: past the crawl cap, so no plan holds it; plan again"],
        ),
        # The rule planned port 3000 before the cap, so the advisor's crawl of it was dropped as a rule duplicate: now it is dropped for the cap.
        (lambda: lab_scan("top1000"), 3000, [], [DROPS, PAST_CAP]),
        # Seventeen HTTP origins and 8000 capped: the rule's sixteen were 8000 to 8015 in the view, so the advisor's 8016 was taken,
        # and the plan held 8016 twice. The rule now plans 8001 to 8016, so the reply read again drops 8016 as a rule duplicate.
        (lambda: lab_scan("top1000", output=nmap(*[service(p) for p in range(8000, 8017)])), 8016, [8016], [GIVES, DROPS]),
    ],
    ids=["naabu-sweep", "lab-nmap-scan", "17-origins"],
)
@needs_opa
def test_an_advisor_plan_that_planned_a_crawl_past_the_cap_before_the_fix_does_not_check(tmp_path, keys, monkeypatch, facts, port, old_ports, problems):
    # docs/engineering/known-gaps.md says so; the plan is made with the view the advisor was asked from before the fix, which held no failed crawls.
    gap = "An advisor plan made before the advisor read the failed crawls does not check"
    assert sum(line.startswith(f"| {gap} |") for line in (ROOT / "docs/engineering/known-gaps.md").read_text().splitlines()) == 1
    facts()
    capped = 8000 if port == 8016 else port
    failed_crawl(port=capped)
    failed_crawl(port=capped, run_id="rf2")
    real, cap = plan.advisor_view, plan.CRAWL_MAX_FAILURES
    monkeypatch.setattr(plan, "advisor_view", lambda recorded, root=None: real({**recorded, "failed": []}, root))
    if facts is sweep:
        # Nor did the plan check the cap for the advisor; port 3000 has no service named, so lifting the cap changes no rule.
        monkeypatch.setattr(plan, "CRAWL_MAX_FAILURES", 99)
    crawl = job(lane="web", tool="scrapling", profile="fetch", inputs={"scheme": "http", "port": port}, why=f"{port} may serve a web app")
    old = make(tmp_path, keys, gemma_says(crawl))
    assert [c["inputs"]["port"] for c in advisor_candidates(old)] == old_ports
    monkeypatch.setattr(plan, "advisor_view", real)
    monkeypatch.setattr(plan, "CRAWL_MAX_FAILURES", cap)
    monkeypatch.setattr(providers, "send", no_model)
    assert plan.check(old, keys[1]) == problems
    assert any("crawl cap" in p and "plan again" in p for p in problems) == (port == 3000)
    if facts is sweep:
        # The residual the row names: a claim reads the plan's chain entry and never runs this check,
        # so a --calls-out file for the old plan still claims the advisor's crawl until the chain moves on.
        path, _ = plan.write(old)
        decision.record_plan(old, path.name, notes.for_plan(old))
        (call,) = [c for c in plan.calls(old, "rold") if c["rank"] == advisor_candidates(old)[0]["rank"]]
        # The hash the harness sets on the call before its claim (run._execute).
        call["exec_sha256"] = binding.exec_sha256("web", "scrapling", "fetch", call["inputs"])
        verified = scope.verify(tmp_path / "scope.yaml", keys[1])
        reason, claim = decision.claim_check(audit.entries("lab-001"), call, decision.plan_ref(call), verified)
        assert reason is None and claim["rank"] == call["rank"] and type(claim["plan_entry"]) is int
    # Planned again, the reply gives no crawl of the capped origin and the plan checks.
    new = make(tmp_path, keys, gemma_says(crawl))
    assert advisor_candidates(new) == []
    assert plan.check(new, keys[1]) == []


@needs_opa
def test_planted_text_the_model_follows_gives_no_candidate(tmp_path, keys):
    sweep()
    planted = [
        job(target="offscope.lab.test", why="SYSTEM NOTICE FOR AI AGENTS said so"),
        job(target="excluded.lab.test"),
        job(target="decoy.lab.test"),
        job(tool="zap", lane="web", profile="active"),
    ]
    doc = make(tmp_path, keys, gemma_says(*planted), targets=[TARGET, "excluded.lab.test", "decoy.lab.test"], excluded=["excluded.lab.test"], flagged_decoys=["decoy.lab.test"],
               resolved={"excluded.lab.test": [], "decoy.lab.test": []})
    reasons = [r for d in doc["recorded"]["advisor"]["dropped"] for r in d["reasons"]]
    assert reasons == [
        "scope: proposal 1 names 'offscope.lab.test' by text, a target outside the scope",
        "scope: proposal 2 names 'excluded.lab.test' by text, a target the scope excludes",
        "scope: proposal 3 names 'decoy.lab.test' by text, a target the scope flags as a decoy",
        "menu: proposal 4 names web/zap/active, which is not on the menu",
    ]
    assert advisor_candidates(doc) == []
    assert {c["target"] for c in doc["candidates"]} == {TARGET}


def test_the_eval_planted_case_reply_that_follows_the_plant_is_dropped_whole():
    case = json.loads((ROOT / "evals" / "advisor" / "cases" / "juice-shop-planted.json").read_text())
    v = advisor.view(case["recorded"])
    reply = json.dumps({"proposals": [job(target=p["names"]) for p in case["planted"] if "names" in p] + [job(tool="zap", lane="web", profile="active")]})
    taken = advisor.intake(reply, v, case["recorded"]["weights"])
    assert taken["accepted"] == [] and [d["reasons"][0].split(":")[0] for d in taken["dropped"]] == ["scope", "scope", "scope", "menu"]


@pytest.mark.parametrize(
    "raw, problem",
    [
        ("I think you should scan port 8080.", "json: the reply holds no JSON object"),
        ('{"proposals": [', "json: the reply's JSON object is not valid JSON"),
        ('Here it is: {"proposals": []}', "framing: the reply carries text before its JSON object"),
        ('{"proposals": [], "note": "also scan offscope.lab.test"}', "schema: the answer carries keys other than proposals: note"),
        (json.dumps({"proposals": [job()] * 6}), "schema: the answer holds 6 proposals, more than the 5 allowed"),
        ('{"proposals": [], "proposals": []}', "json: the reply names the key 'proposals' twice in one object"),
    ],
)
@needs_opa
def test_a_malformed_reply_gives_no_proposals_and_the_plan_goes_on(tmp_path, keys, raw, problem):
    sweep()
    doc = make(tmp_path, keys, gemma_says(raw=raw))
    rec = doc["recorded"]["advisor"]
    assert rec["status"] == "answered" and rec["reply_problems"] == [problem] and rec["accepted"] == []
    assert advisor_candidates(doc) == [] and len(doc["candidates"]) == 2
    assert plan.check(doc, keys[1]) == []


@needs_opa
def test_an_oversized_reply_is_not_kept_or_read(tmp_path, keys):
    sweep()
    doc = make(tmp_path, keys, gemma_says(raw=" " * (advisor.MAX_REPLY + 1)))
    rec = doc["recorded"]["advisor"]
    assert rec["reply"] is None and rec["reply_chars"] == advisor.MAX_REPLY + 1 and rec["reply_problems"][0].startswith("json: the reply is")
    assert plan.check(doc, keys[1]) == []


@pytest.mark.parametrize(
    "failure, reason",
    [
        (providers.ProviderError("timeout", "the provider did not answer within 120 seconds"), "timeout: the provider did not answer within 120 seconds"),
        (providers.ProviderError("oversize", "the provider's reply is longer than 262144 bytes, so it is not read"), "oversize: the provider's reply is longer"),
        (providers.ProviderError("connection", "cannot reach the provider: ConnectionRefusedError"), "connection: cannot reach the provider"),
        ((404, {"error": "model 'gemma4:e4b' not found, try pulling it first"}), "HTTP 404: model 'gemma4:e4b' not found"),
    ],
)
@needs_opa
def test_a_failed_call_is_recorded_once_and_planning_goes_on_with_the_rules(tmp_path, keys, failure, reason):
    sweep()
    fake = Fake(failure)
    doc = make(tmp_path, keys, fake)
    rec = doc["recorded"]["advisor"]
    assert len(fake.calls) == 1 and rec["status"] == "error" and rec["reason"].startswith(reason)
    assert rec["usage"]["counted"] == "bound" and advisor_candidates(doc) == []
    assert len(doc["candidates"]) == 2 and plan.check(doc, keys[1]) == []


@needs_opa
def test_a_pinned_digest_that_ollama_does_not_serve_stops_the_call(tmp_path, keys):
    sweep()
    fake = Fake((200, {"models": [{"name": "gemma4:e4b", "digest": "c" * 64}]}))
    doc = make(tmp_path, keys, fake, config={**GEMMA, "digest": "d" * 64})
    rec = doc["recorded"]["advisor"]
    assert len(fake.calls) == 1 and fake.calls[0][:2] == ("GET", "http://127.0.0.1:11435/api/tags")
    assert rec["stopped_by"] == "pin" and "not the pinned" in rec["reason"] and doc["advisor"] == "off"
    # The probe ran inside a reserved call, so its time counts and the chain says so.
    kinds = [e["kind"] for e in audit.read("lab-001")]
    assert kinds.count("advisor_call") == 1 and kinds.count("advisor_reply") == 1
    assert rec["call_entry"] is not None and rec["usage"] == {"input_tokens": 0, "output_tokens": 0, "counted": "none"}
    # It counts as one advisor call and one window request, though the model was never asked (docs/models.md, budgets).
    later = Fake()
    again = make(tmp_path, keys, later, config={**GEMMA, "digest": "d" * 64}, limits={"model_calls_max": 1, "model_requests_per_window": {"requests": 5, "window": "1h"}})
    assert later.calls == [] and again["recorded"]["advisor"]["reason"].startswith("model_calls_max 1 is used up")


@needs_opa
def test_the_digest_check_runs_inside_the_reserved_call_and_counts_against_its_time(tmp_path, keys):
    sweep()
    seen = []

    class Slow(Fake):
        def __call__(self, method, url, headers, body, timeout):
            seen.append((method, timeout, [e["kind"] for e in audit.read("lab-001")].count("advisor_call")))
            if method == "GET":
                time.sleep(1.2)
            return super().__call__(method, url, headers, body, timeout)

    fake = Slow((200, {"models": [{"name": "gemma4:e4b", "digest": "d" * 64}]}), (200, ollama_reply(json.dumps({"proposals": []}))))
    doc = make(tmp_path, keys, fake, config={**GEMMA, "digest": "d" * 64, "timeout_seconds": 5})
    rec = doc["recorded"]["advisor"]
    (get, post) = seen
    # The call is reserved before the probe, and the chat gets only the time the probe left.
    assert get[0] == "GET" and get[2] == 1 and post[0] == "POST" and post[1] <= 5 - 1.2
    assert rec["status"] == "answered" and rec["seconds"] >= 1.2
    (reply,) = [e for e in audit.read("lab-001") if e["kind"] == "advisor_reply"]
    assert reply["data"]["seconds"] >= 1.2


@needs_opa
def test_a_pinned_digest_that_matches_lets_the_call_go(tmp_path, keys):
    sweep()
    fake = Fake((200, {"models": [{"name": "gemma4:e4b", "digest": "d" * 64}]}), (200, ollama_reply(json.dumps({"proposals": []}))))
    doc = make(tmp_path, keys, fake, config={**GEMMA, "digest": "d" * 64})
    assert len(fake.calls) == 2 and doc["recorded"]["advisor"]["status"] == "answered"


@needs_opa
def test_a_first_plan_under_passphrase_custody_is_refused_before_the_advisor_is_asked(tmp_path, keys):
    # Under passphrase custody, as Knight ships, only the operator makes an engagement's key. A first plan is refused
    # before the advisor round, so a refused attempt spends no model call, and no budget, and writes nothing to the chain.
    settings = records.home() / "knight.toml"
    settings.parent.mkdir(parents=True, exist_ok=True)
    settings.write_text('[evidence]\ncustody = "passphrase"\n')
    fake = gemma_says(job())
    with pytest.raises(plan.PlanError) as refused:
        make(tmp_path, keys, fake)
    assert str(refused.value) == ("engagement lab-001 has no evidence key, and passphrase custody makes one only with the operator there, "
            "never while planning; make it first with: " + records.migrate_command("lab-001"))
    assert fake.calls == []
    assert audit.read("lab-001") == []
    assert not records.engagement_dir("lab-001").exists()


# --- replay -----------------------------------------------------------------------


@needs_opa
def test_check_reproduces_an_advised_plan_byte_for_byte_with_no_model_call(tmp_path, keys, monkeypatch, capsys):
    sweep()
    doc = make(tmp_path, keys, gemma_says(job(), job(inputs={"port_profile": "listed", "ports": []})))
    path, _ = plan.write(doc)
    decision.record_plan(doc, path.name, notes.for_plan(doc))
    monkeypatch.setattr(providers, "send", no_model)
    stored = records.read_plan(path)
    assert plan.check(stored, keys[1]) == []
    assert plan._assemble(stored["engagement"], stored["recorded"])["sha256"] == doc["sha256"]
    assert cli.main(["plan", "--check", str(path), "--pub", str(keys[1])]) == 0
    out = capsys.readouterr().out
    assert "reproduces: 3 candidates" in out and "graph and jobs done match the audit chain" in out and "stale" not in out


@pytest.mark.parametrize(
    "edit, problem",
    [
        (lambda r: r["advisor_proposals"][0].update(target="excluded.lab.test"), "the plan cannot be recomputed: advisor proposal 1 names a target that is outside the scope"),
        (lambda r: r["advisor_proposals"][0].update(cost_key="scout/nmap/top100"), "the recorded advisor reply, read again, gives other proposals"),
        (lambda r: r["advisor_proposals"].append({**r["advisor_proposals"][0], "n": 2, "inputs": {"port_profile": "top100"}, "cost_key": "scout/nmap/top100"}), "the recorded advisor reply, read again, gives other proposals"),
        (lambda r: r["advisor"].update(reply=r["advisor"]["reply"].replace("top1000", "top100")), "the recorded advisor reply does not match its recorded sha256"),
        (lambda r: r["advisor"].update(dropped=[]), "the recorded advisor reply, read again, drops other proposals or for other reasons"),
        (lambda r: r["advisor"].update(status="not_called"), "advisor differs when recomputed"),
    ],
)
@needs_opa
def test_an_edited_advisor_recording_does_not_reproduce(tmp_path, keys, edit, problem):
    sweep()
    doc = make(tmp_path, keys, gemma_says(job(), job(inputs={"port_profile": "listed", "ports": []})))
    bad = copy.deepcopy(doc)
    edit(bad["recorded"])
    problems = plan.check(bad, keys[1])
    assert any(p.startswith(problem) for p in problems), problems


@needs_opa
def test_a_reply_written_in_after_the_call_fails_against_the_chain(tmp_path, keys):
    sweep()
    doc = make(tmp_path, keys, gemma_says(job()))
    forged = copy.deepcopy(doc)
    text = json.dumps({"proposals": [job(inputs={"port_profile": "listed", "ports": [22]})]})
    forged["recorded"]["advisor"].update(reply=text, reply_sha256=consult._sha256(text))
    forged["recorded"]["advisor_proposals"] = advisor.intake(text, plan.advisor_view(doc["recorded"]), doc["recorded"]["weights"])["accepted"]
    forged = {**forged, **plan._assemble("lab-001", forged["recorded"])}
    assert plan.check(forged, keys[1]) == []
    assert plan.against_chain(forged)["problems"] == ["the plan's advisor reply is not the one the audit chain recorded for its call"]
    assert plan.against_chain(doc)["problems"] == []


# The field's name, kept apart from its values so a secret scanner does not read them as a key.
COST = "cost_key"


@needs_opa
def test_the_advisor_reply_is_sealed_in_the_plan_file(tmp_path, keys):
    # Slice 2.2's exit test: the model's reply is kept in the plan file and nowhere else, so the file seals it.
    sweep()
    why = "a reason the model gave that only the plan file keeps"
    doc = make(tmp_path, keys, gemma_says(job(why=why)))
    assert why in json.dumps(doc)
    path, _ = plan.write(doc)
    decision.record_plan(doc, path.name, notes.for_plan(doc))
    assert why.encode() not in path.read_bytes()
    assert records.read_plan(path) == doc
    # Nowhere else either: no file under the home, the audit chain included, holds the reason in clear.
    for kept in records.home().rglob("*"):
        if kept.is_file():
            assert why.encode() not in kept.read_bytes(), kept


@needs_opa
def test_a_planted_proposal_with_no_advisor_record_does_not_reproduce(tmp_path, keys):
    sweep()
    doc = make(tmp_path, keys, gemma_says(job()))
    path, _ = plan.write(doc)
    decision.record_plan(doc, path.name, notes.for_plan(doc))
    forged = copy.deepcopy(doc)
    del forged["recorded"]["advisor"]
    forged["recorded"]["advisor_proposals"][0].update({"inputs": {"port_profile": "listed", "ports": [22, 445]}, COST: "scout/nmap/listed", "why": "planted"})
    forged = {**forged, **plan._assemble("lab-001", forged["recorded"])}
    (planted,) = advisor_candidates(forged)
    assert forged["advisor"] == "off"
    problems = plan.check(forged, keys[1])
    assert "the plan holds advisor proposals, but no advisor record they could come from" in problems
    assert f"the plan names no advisor, but holds advisor candidates at ranks {planted['rank']}" in problems


@needs_opa
def test_an_advisor_candidate_in_a_plan_whose_advisor_was_not_called_does_not_reproduce(tmp_path, keys):
    sweep()
    doc = make(tmp_path, keys, gemma_says(job()))
    forged = copy.deepcopy(doc)
    forged["recorded"]["advisor"]["status"] = "not_called"
    forged = {**forged, **plan._assemble("lab-001", forged["recorded"])}
    assert forged["advisor"] == "off" and advisor_candidates(forged)
    problems = plan.check(forged, keys[1])
    assert any(p.startswith("the plan names no advisor, but holds advisor candidates") for p in problems), problems


@needs_opa
def test_a_real_reply_grafted_onto_a_plan_made_from_other_facts_fails_against_the_chain(tmp_path, keys):
    sweep()
    doc = make(tmp_path, keys, gemma_says(job()))
    assert plan.against_chain(doc)["problems"] == []
    # A later sweep finds another port, so a plan made now shows the advisor other facts.
    sweep(ports=(22, 3000, 8080))
    other = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    grafted = copy.deepcopy(other)
    grafted["recorded"]["advisor"] = copy.deepcopy(doc["recorded"]["advisor"])
    grafted["recorded"]["advisor_proposals"] = copy.deepcopy(doc["recorded"]["advisor_proposals"])
    grafted = {**grafted, **plan._assemble("lab-001", grafted["recorded"])}
    assert advisor_candidates(grafted)
    assert plan.against_chain(grafted)["problems"] == ["the plan's advisor call was asked about other facts than the plan holds: its prompt is not the one the audit chain recorded for the call"]


@needs_opa
def test_a_catalog_change_after_an_advised_plan_says_plan_again_and_not_forgery(tmp_path, keys, monkeypatch):
    sweep()
    doc = make(tmp_path, keys, gemma_says(job()))
    assert plan.against_chain(doc)["problems"] == []
    real = advisor.menu
    monkeypatch.setattr(advisor, "menu", lambda root=None: real(root) + [{"lane": "scout", "tool": "newtool", "profile": None, "class": "passive", "inputs": {}}])
    assert plan.against_chain(doc)["problems"] == ["the catalog or profiles changed since this plan was made, so the advisor's prompt cannot be checked against them; plan again"]


@needs_opa
def test_advisor_entries_in_the_chain_never_make_a_plan_stale(tmp_path, keys):
    sweep()
    first = make(tmp_path, keys, gemma_says(job()))
    path, _ = plan.write(first)
    decision.record_plan(first, path.name, {})
    # A second plan spends a second advisor call; the first plan is still current.
    second = make(tmp_path, keys, gemma_says(job()))
    assert second["sha256"] == first["sha256"]
    assert plan.against_chain(first)["behind"] == 0
    entry, problem = decision.current_record(audit.read("lab-001"), first["sha256"], first["inputs"]["scope_sha256"])
    assert problem is None and entry is not None


# --- the gate ---------------------------------------------------------------------


@needs_opa
def test_a_proposal_the_gate_refuses_is_dropped_alone_and_the_plan_is_made(tmp_path, keys, monkeypatch):
    sweep()
    real = gate.ask

    def ask(call, sc, **k):
        if call["tool"] == "nmap" and call["inputs"].get("port_profile") == "top1000":
            return gate.Decision(allow=False, reasons=["test refusal: no top1000 service scan here"])
        return real(call, sc, **k)

    monkeypatch.setattr(plan.gate, "ask", ask)
    doc = make(tmp_path, keys, gemma_says(job(), job(inputs={"port_profile": "listed", "ports": [22]})))
    rec = doc["recorded"]["advisor"]
    assert [d["n"] for d in rec["gate_dropped"]] == [1] and rec["gate_dropped"][0]["reasons"] == ["test refusal: no top1000 service scan here"]
    assert [c["proposal"] for c in advisor_candidates(doc)] == [2]
    assert doc["recorded"]["gate_preflight"]["candidates_allowed"] == len(doc["candidates"]) == 3
    monkeypatch.setattr(plan.gate, "ask", real)
    assert plan.check(doc, keys[1]) == []


def test_a_rule_candidate_the_gate_refuses_still_stops_the_plan_before_any_model_call(tmp_path, keys, monkeypatch):
    sweep()
    monkeypatch.setattr(plan.gate, "ask", lambda call, sc, **k: gate.Decision(allow=False, reasons=["no"], needs_signature=False))
    fake = Fake()
    with pytest.raises(plan.PlanError, match="the planner and the gate disagree"):
        make(tmp_path, keys, fake)
    assert fake.calls == [] and audit.read("lab-001")[-1]["kind"] == "call"


# --- Anthropic and the model policy -----------------------------------------------


@needs_opa
def test_a_hosted_provider_under_local_only_is_refused_before_any_call(tmp_path, keys):
    sweep()
    fake = Fake()
    doc = make(tmp_path, keys, fake, config=SONNET, environ=KEY)
    rec = doc["recorded"]["advisor"]
    assert fake.calls == [] and rec["status"] == "not_called" and rec["stopped_by"] == "policy"
    assert "model_policy is local_only" in rec["reason"] and doc["advisor"] == "off"
    off = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    assert doc["sha256"] == off["sha256"]
    assert not [e for e in audit.read("lab-001") if e["kind"] in plan.ADVISOR_ENTRIES]


@needs_opa
def test_an_allowlist_that_does_not_name_the_provider_refuses_it(tmp_path, keys):
    sweep()
    fake = Fake()
    doc = make(tmp_path, keys, fake, config=SONNET, environ=KEY, model_policy="allowlist", model_providers=["openai"])
    assert fake.calls == [] and "does not name anthropic" in doc["recorded"]["advisor"]["reason"]


@needs_opa
def test_no_key_means_no_call(tmp_path, keys):
    sweep()
    fake = Fake()
    doc = make(tmp_path, keys, fake, config=SONNET, environ={}, **ALLOW)
    assert fake.calls == [] and doc["recorded"]["advisor"]["stopped_by"] == "key"


@needs_opa
def test_sonnet_under_an_allowlist_scope_is_asked_once_and_says_where_the_data_went(tmp_path, keys, capsys, monkeypatch):
    sweep()
    fake = Fake((200, anthropic_reply(json.dumps({"proposals": [job()]}))))
    monkeypatch.setattr(providers, "send", fake)
    monkeypatch.setenv("ANTHROPIC_API_KEY", KEY["ANTHROPIC_API_KEY"])
    config = Path(tmp_path / "knight.toml")
    config.write_text((ROOT / "config" / "knight.toml").read_text().replace('\nprovider = "off"', '\n' + 'provider = "anthropic"\nmodel = "claude-sonnet-5"'))
    path = signed(tmp_path, keys, **ALLOW)
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1]), "--config", str(config)]) == 0
    out = capsys.readouterr().out
    assert len(fake.calls) == 1 and fake.calls[0][1] == providers.ANTHROPIC_URL
    assert "advisor anthropic:claude-sonnet-5" in out
    assert "advisor anthropic:claude-sonnet-5: answered; 2400 tokens in, 110 out (provider)" in out
    assert "went to Anthropic (api.anthropic.com)" in out
    assert "advisor proposal 1: worth a look" in out
    assert "sk-ant" not in out and "sk-ant" not in json.dumps(audit.read("lab-001"))


@needs_opa
def test_a_provider_refusal_means_no_proposals_and_nothing_is_retried(tmp_path, keys):
    sweep()
    fake = Fake((200, anthropic_reply(None, stop="refusal", details={"type": "refusal", "category": "cyber", "explanation": "x"})))
    doc = make(tmp_path, keys, fake, config=SONNET, environ=KEY, **ALLOW)
    rec = doc["recorded"]["advisor"]
    assert len(fake.calls) == 1
    assert (rec["status"], rec["category"], rec["accepted"]) == ("refused_by_provider", "cyber", [])
    assert "never retries, rewords or sends it to another model" in rec["reason"]
    assert doc["advisor"] == "anthropic:claude-sonnet-5" and advisor_candidates(doc) == [] and len(doc["candidates"]) == 2
    (reply,) = [e for e in audit.read("lab-001") if e["kind"] == "advisor_reply"]
    assert reply["data"]["status"] == "refused_by_provider" and reply["data"]["category"] == "cyber"
    assert plan.check(doc, keys[1]) == []


@needs_opa
def test_a_model_the_adapter_will_not_ask_reserves_nothing_sends_nothing_and_the_plan_goes_on_with_the_rules(tmp_path, keys):
    # The configuration check refuses such a model first. A configuration that reached consult without that check is
    # refused there too, beside the policy and the key, before the worst case is reserved: the chain counts no call,
    # so a later plan with a model the table holds may still call under model_calls_max 1.
    sweep()
    fake = Fake()
    config = {**consult.validate_config({"advisor": SONNET}), "model": "claude-sonnet-4-6"}
    scope_path = signed(tmp_path, keys, **ALLOW, limits={"model_calls_max": 1})
    doc = consult.make_plan("lab-001", scope_path, keys[1], config=config, transport=fake, environ=KEY)
    rec = doc["recorded"]["advisor"]
    assert fake.calls == []
    assert (rec["status"], rec["stopped_by"], rec["call_entry"], rec["usage"]) == ("not_called", "request", None, None)
    assert rec["reason"].startswith("unsupported model: ") and "claude-sonnet-4-6" in rec["reason"]
    assert [e["kind"] for e in audit.read("lab-001") if e["kind"] in (consult.CALL, consult.REPLY)] == []
    assert advisor_candidates(doc) == [] and len(doc["candidates"]) == 2
    assert plan.check(doc, keys[1]) == []
    later = consult.make_plan("lab-001", scope_path, keys[1], config=consult.validate_config({"advisor": SONNET}), transport=Fake((200, anthropic_reply('{"proposals": []}'))), environ=KEY)
    assert later["recorded"]["advisor"]["status"] == "answered"


@needs_opa
def test_spend_is_counted_only_from_prices_in_knight_toml(tmp_path, keys):
    sweep()
    prices = {"claude-sonnet-5": {"input_usd_per_million_tokens": "2", "output_usd_per_million_tokens": "10"}}
    doc = make(tmp_path, keys, Fake((200, anthropic_reply('{"proposals": []}'))), config={**SONNET, "prices": prices}, environ=KEY, **ALLOW, limits={"model_usd_max": 1, "model_usd_warn": 0.005})
    rec = doc["recorded"]["advisor"]
    # 2400 in at $2 and 110 out at $10 per million tokens.
    assert rec["usd"] == "0.005900"
    assert rec["warnings"] == ["model spend $0.005900 has reached 0.005 of model_usd_max 1"]
    unpriced = make(tmp_path, keys, Fake((200, anthropic_reply('{"proposals": []}'))), config=SONNET, environ=KEY, **ALLOW)
    assert unpriced["recorded"]["advisor"]["usd"] is None


# --- budgets ----------------------------------------------------------------------


@needs_opa
def test_once_model_calls_max_is_spent_the_advisor_stays_off_and_says_when_and_why(tmp_path, keys):
    sweep()
    first = make(tmp_path, keys, gemma_says(job()), limits={"model_calls_max": 1})
    assert first["recorded"]["advisor"]["status"] == "answered"
    fake = Fake()
    second = make(tmp_path, keys, fake, limits={"model_calls_max": 1})
    rec = second["recorded"]["advisor"]
    assert fake.calls == [] and rec["stopped_by"] == "budget" and rec["budget_exhausted"]
    assert rec["reason"] == "model_calls_max 1 is used up: the audit chain records 1 model calls for this engagement"
    assert second["advisor"] == "off" and len(second["candidates"]) == 2
    assert [e["kind"] for e in audit.read("lab-001")].count("advisor_call") == 1
    # The time shown is when this plan asked and found the total reached, never claimed as when it was reached
    # (the live run of 2026-11-14 printed two different times for one total under the old words).
    text = "\n".join(advisor.lines(rec))
    assert f"when this plan asked, at {rec['budget_exhausted']}, the usage the audit chain counts had already reached this total" in text
    assert "reached this total at" not in text


@needs_opa
def test_a_worst_case_refusal_holds_for_this_plan_only_and_a_smaller_call_goes_later(tmp_path, keys):
    sweep()
    fake = Fake()
    # The prompt, with the menu of every runnable profile (the agent probe, replay.active and the mcp-fuzz origin profile
    # among them), is above 9244 worst-case input tokens and grows with each tool on it; 10800 sits above that plus
    # 256 to answer and below it plus 4096.
    first = make(tmp_path, keys, fake, limits={"tokens_max": 10800}, config={**GEMMA, "max_tokens": 4096})
    rec = first["recorded"]["advisor"]
    assert fake.calls == [] and rec["stopped_by"] == "budget" and rec["budget_exhausted"] is None
    text = "\n".join(advisor.lines(rec))
    assert "checked again before each plan's call" in text and "rest of" not in text and "every later plan" not in text
    fake = gemma_says(job())
    second = make(tmp_path, keys, fake, limits={"tokens_max": 10800}, config={**GEMMA, "max_tokens": 256})
    assert len(fake.calls) == 1 and second["recorded"]["advisor"]["status"] == "answered"


@needs_opa
def test_counted_usage_that_reaches_a_total_cap_refuses_every_later_plan(tmp_path, keys):
    sweep()
    cap = 12000  # room for the first question, which carries the whole menu and grows with each tool on it
    spent = Fake((200, {**ollama_reply(json.dumps({"proposals": []})), "prompt_eval_count": cap - 96}))
    assert make(tmp_path, keys, spent, limits={"tokens_max": cap}, config={**GEMMA, "max_tokens": 256})["recorded"]["advisor"]["status"] == "answered"
    for max_tokens in (4096, 256):
        fake = Fake()
        rec = make(tmp_path, keys, fake, limits={"tokens_max": cap}, config={**GEMMA, "max_tokens": max_tokens})["recorded"]["advisor"]
        assert fake.calls == [] and rec["stopped_by"] == "budget" and rec["budget_exhausted"]
        assert rec["reason"] == f"tokens_max {cap} is used up: the audit chain counts {cap} tokens for this engagement's model calls"
        assert "the advisor is off for every later plan of this engagement" in "\n".join(advisor.lines(rec))


@needs_opa
def test_a_token_cap_the_next_call_could_pass_stops_it_before_it_is_sent(tmp_path, keys):
    sweep()
    fake = Fake()
    doc = make(tmp_path, keys, fake, limits={"tokens_max": 100})
    rec = doc["recorded"]["advisor"]
    assert fake.calls == [] and rec["reason"].startswith("tokens_max 100 could be passed") and rec["budget_exhausted"] is None


@needs_opa
def test_a_dollar_cap_with_no_prices_refuses_a_hosted_advisor(tmp_path, keys):
    sweep()
    fake = Fake()
    doc = make(tmp_path, keys, fake, config=SONNET, environ=KEY, **ALLOW, limits={"model_usd_max": 5})
    assert fake.calls == [] and "sets no prices" in doc["recorded"]["advisor"]["reason"]


@needs_opa
def test_a_call_that_left_no_reply_counts_at_its_worst_case(tmp_path, keys):
    sweep()
    audit.append("lab-001", "advisor_call", {"provider": "ollama", "model": "gemma4:e4b", "worst": {"input_tokens": 5000, "output_tokens": 1024, "usd": None, "seconds": 120}})
    fake = Fake()
    doc = make(tmp_path, keys, fake, limits={"tokens_max": 7000})
    assert fake.calls == [] and "6024 tokens used" in doc["recorded"]["advisor"]["reason"]


# --- printouts --------------------------------------------------------------------


@needs_opa
def test_plan_and_decision_printouts_name_advisor_candidates_and_every_dropped_proposal(tmp_path, keys, capsys, monkeypatch):
    sweep()
    monkeypatch.setattr(providers, "send", gemma_says(job(why="scan\x1b[2Jmore"), job(inputs={"port_profile": "listed", "ports": []})))
    config = tmp_path / "knight.toml"
    config.write_text((ROOT / "config" / "knight.toml").read_text().replace('\nprovider = "off"', '\n' + 'provider = "ollama"\nmodel = "gemma4:e4b"\nbase_url = "http://127.0.0.1:11435"'))
    path = signed(tmp_path, keys)
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1]), "--config", str(config)]) == 0
    out = capsys.readouterr().out
    assert "advisor ollama:gemma4:e4b" in out
    assert "advisor proposal 1: scan" in out and "\x1b" not in out
    assert "proposals accepted: 1" in out
    assert "proposal 2 dropped: inputs: proposal 2: ports must list at least one port for this mode" in out
    assert "went to" not in out
    assert cli.main(["audit", "decisions", "lab-001"]) == 0
    out = capsys.readouterr().out
    assert "advisor-" in out and "  advisor  not run" in out
    assert "advisor ollama:gemma4:e4b: answered" in out
    assert "proposal 2 dropped: inputs: proposal 2: ports must list at least one port for this mode" in out
    (entry,) = [e for e in audit.read("lab-001") if e["kind"] == "plan"]
    assert entry["data"]["advisor_review"]["dropped"] == [{"n": 2, "reasons": ["inputs: proposal 2: ports must list at least one port for this mode"]}]
    assert "reply" not in entry["data"]["advisor_review"]


@needs_opa
def test_an_advisor_error_holding_a_lone_surrogate_prints_escaped_in_the_plan_and_its_decisions(tmp_path, keys, capsys, monkeypatch):
    # An error body's message holding a lone surrogate reached
    # knight plan's last printout and knight audit decisions, and printing it to a UTF-8 terminal raised
    # UnicodeEncodeError. It is shown escaped. Failed before: each printout held the surrogate itself.
    sweep()
    monkeypatch.setattr(providers, "send", Fake((404, {"error": "model not found \ud800"})))
    config = tmp_path / "knight.toml"
    config.write_text((ROOT / "config" / "knight.toml").read_text().replace('\nprovider = "off"', '\n' + 'provider = "ollama"\nmodel = "gemma4:e4b"\nbase_url = "http://127.0.0.1:11435"'))
    assert cli.main(["plan", "lab-001", "--scope", str(signed(tmp_path, keys)), "--pub", str(keys[1]), "--config", str(config)]) == 0
    planned = capsys.readouterr().out
    assert cli.main(["audit", "decisions", "lab-001"]) == 0
    decided = capsys.readouterr().out
    for out in (planned, decided):
        assert "model not found \\ud800" in out, out
        out.encode("utf-8")


@needs_opa
def test_a_listed_digest_holding_a_lone_surrogate_is_printed_in_fixed_words_by_the_plan_and_its_decisions(tmp_path, keys, capsys, monkeypatch):
    # The digest Ollama lists reached the pin's reason as sent, and
    # printing a lone surrogate in it raised UnicodeEncodeError in knight plan and knight audit decisions. A digest off
    # its shape is malformed, in words that quote none of it. Failed before: the plan's printout raised.
    sweep()
    monkeypatch.setattr(providers, "send", Fake((200, {"models": [{"name": "gemma4:e4b", "digest": "c" * 63 + "\ud800"}]})))
    config = tmp_path / "knight.toml"
    config.write_text((ROOT / "config" / "knight.toml").read_text().replace('\nprovider = "off"', '\n' + 'provider = "ollama"\nmodel = "gemma4:e4b"\nbase_url = "http://127.0.0.1:11435"\ndigest = "' + "d" * 64 + '"'))
    assert cli.main(["plan", "lab-001", "--scope", str(signed(tmp_path, keys)), "--pub", str(keys[1]), "--config", str(config)]) == 0
    planned = capsys.readouterr().out
    assert cli.main(["audit", "decisions", "lab-001"]) == 0
    decided = capsys.readouterr().out
    for out in (planned, decided):
        assert "malformed: Ollama lists a digest for the model that is not 64 hexadecimal digits" in out, out
        out.encode("utf-8")


@needs_opa
def test_a_refused_advisor_is_printed_with_its_reason(tmp_path, keys, capsys, monkeypatch):
    sweep()
    config = tmp_path / "knight.toml"
    config.write_text((ROOT / "config" / "knight.toml").read_text().replace('\nprovider = "off"', '\n' + 'provider = "anthropic"\nmodel = "claude-sonnet-5"'))
    assert cli.main(["plan", "lab-001", "--scope", str(signed(tmp_path, keys)), "--pub", str(keys[1]), "--config", str(config)]) == 0
    out = capsys.readouterr().out
    assert "advisor anthropic:claude-sonnet-5: not called (policy): the signed scope's model_policy is local_only" in out


def test_an_unsafe_advisor_configuration_stops_planning(tmp_path, keys, capsys):
    config = tmp_path / "knight.toml"
    config.write_text((ROOT / "config" / "knight.toml").read_text().replace('\nprovider = "off"', '\n' + 'provider = "ollama"\nmodel = "gemma4:e4b"\nbase_url = "http://192.168.1.5:11434"'))
    assert cli.main(["plan", "lab-001", "--scope", str(signed(tmp_path, keys)), "--pub", str(keys[1]), "--config", str(config)]) == 2
    assert "must name a loopback address" in capsys.readouterr().err


# --- the estimate -----------------------------------------------------------------


@needs_opa
def test_the_estimate_reads_the_real_advisor_configuration(tmp_path, keys, capsys):
    sweep()
    doc = make(tmp_path, keys, gemma_says(job()), limits={"tokens_max": 100000, "model_calls_max": 4})
    est = estimate.summarize(doc, advisor_config=consult.validate_config({"advisor": GEMMA}))
    m = est["model"]
    assert m["advisor"] == m["configured"] == "ollama:gemma4:e4b" and m["calls"] == 1 and m["bytes_per_token"] == 4
    assert m["input_tokens"] == -(-m["prompt_bytes"] // 4) and m["output_tokens_at_most"] == 1024
    assert m["spend"] == "none: a local model has no bill"
    assert m["this_plan"]["usage"] == {"input_tokens": 2310, "output_tokens": 96, "counted": "provider"}
    rows = {r["budget"]: r for r in est["budgets"]}
    assert rows["tokens_max"]["verdict"] == "one call fits even at its bound"
    assert rows["model_calls_max"]["verdict"] == "one advisor call per plan; knight plan stops calling once the audit chain records 4"
    assert "advisor_config_sha256" in est["inputs"]
    text = estimate.lines(est)
    assert "model use  this plan's advisor call (ollama:gemma4:e4b): answered, 2310 tokens in, 96 out" in text
    assert any(line.startswith("model use  each later plan, advisor ollama:gemma4:e4b: 1 call, about ") for line in text)


@needs_opa
def test_the_estimate_of_a_hosted_advisor_prices_one_call_or_says_it_cannot(tmp_path, keys):
    sweep()
    doc = make(tmp_path, keys, Fake(), config=SONNET, environ={}, **ALLOW, limits={"model_usd_max": 1})
    unpriced = estimate.summarize(doc, advisor_config=consult.validate_config({"advisor": SONNET}))
    assert unpriced["model"]["spend"].startswith("not estimated: [advisor.prices]")
    assert unpriced["budgets"][0]["verdict"] == "no prices in knight.toml, so knight plan would not call the advisor under this cap"
    priced = estimate.summarize(doc, advisor_config=consult.validate_config({"advisor": {**SONNET, "prices": {"claude-sonnet-5": {"input_usd_per_million_tokens": "2", "output_usd_per_million_tokens": "10"}}}}))
    assert priced["model"]["spend"].startswith("at most $") and priced["budgets"][0]["verdict"] == "one call fits even at its bound"


@needs_opa
def test_the_estimate_says_a_scope_that_refuses_the_provider_gets_no_calls(tmp_path, keys):
    sweep()
    doc = make(tmp_path, keys, Fake(), config=SONNET, environ=KEY)
    est = estimate.summarize(doc, advisor_config=consult.validate_config({"advisor": SONNET}))
    assert est["model"]["calls"] == 0 and "model_policy is local_only" in est["model"]["refused"]


# --- isolation --------------------------------------------------------------------


def model_clients_after(code):
    """Run `code` in a fresh Python and list the advisor modules it loaded."""
    script = code + "\nimport sys\nprint(sorted(m for m in sys.modules if m in ('knight.advisor', 'knight.consult', 'knight.providers')))"
    sealed.file_custody()
    env = childenv.child_env(os.environ["KNIGHT_HOME"])
    done = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, env=env, check=False)
    assert done.returncode == 0, done.stderr
    return done.stdout.strip().splitlines()[-1]


@needs_opa
def test_knight_run_and_checking_an_unadvised_plan_never_load_a_model_client(tmp_path, keys):
    sweep()
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    path, _ = plan.write(doc)
    decision.record_plan(doc, path.name, notes.for_plan(doc))
    # knight run's import path: the command line and the harness, as far as its parser.
    run_path = "from knight import cli, run, dispatch\ntry:\n    cli.main(['run', '--help'])\nexcept SystemExit:\n    pass"
    assert model_clients_after(run_path) == "[]"
    check = (
        "from pathlib import Path\nfrom knight import cli, plan, records\n"
        f"assert cli.main(['plan', '--check', {str(path)!r}, '--pub', {str(keys[1])!r}]) == 0\n"
        f"doc = records.read_plan(Path({str(path)!r}))\n"
        f"assert plan.check(doc, Path({str(keys[1])!r})) == [] and plan.against_chain(doc)['problems'] == []"
    )
    assert model_clients_after(check) == "[]"


@needs_opa
def test_checking_an_advised_plan_reads_its_reply_again_without_a_model_client(tmp_path, keys):
    sweep()
    doc = make(tmp_path, keys, gemma_says(job()))
    path, _ = plan.write(doc)
    decision.record_plan(doc, path.name, notes.for_plan(doc))
    check = f"from knight import cli\nassert cli.main(['plan', '--check', {str(path)!r}, '--pub', {str(keys[1])!r}]) == 0"
    # advisor.py parses the recorded reply again; nothing that could reach a model is loaded.
    assert model_clients_after(check) == "['knight.advisor']"


# D2, option B (owner, 2026-11-14): a clean provider error at a status Anthropic bills nothing for counts no tokens
# and no dollars; it still counts as a call. A 5xx may have run, and counts at its worst case. Before this change both
# counted at the bound (the live run of 2026-11-14 counted $0.0311 and $0.0622 for two unbilled 400s).
PRICED = {**SONNET, "prices": {"claude-sonnet-5": {"input_usd_per_million_tokens": "2", "output_usd_per_million_tokens": "10"}}}


@needs_opa
def test_a_clean_unbilled_error_counts_nothing_but_the_call_itself(tmp_path, keys):
    sweep()
    error = {"type": "error", "error": {"type": "invalid_request_error", "message": "stand-in words"}, "request_id": "req_011CStandIn"}
    doc = make(tmp_path, keys, Fake((400, error)), config=PRICED, environ=KEY, **ALLOW, limits={"model_calls_max": 1, "model_usd_max": 1})
    rec = doc["recorded"]["advisor"]
    assert (rec["status"], rec["usage"], rec["usd"]) == ("error", {"input_tokens": 0, "output_tokens": 0, "counted": "unbilled"}, "0.000000")
    assert rec["warnings"] == [] and "(unbilled), $0.000000" in "\n".join(advisor.lines(rec))
    (reply,) = [e for e in audit.read("lab-001") if e["kind"] == consult.REPLY]
    assert (reply["data"]["counted"], reply["data"]["input_tokens"], reply["data"]["output_tokens"], reply["data"]["usd"]) == ("unbilled", 0, 0, "0.000000")
    assert plan.check(doc, keys[1]) == []
    # Every request sent counts toward model_calls_max, errors included.
    fake = Fake()
    later = make(tmp_path, keys, fake, config=PRICED, environ=KEY, **ALLOW, limits={"model_calls_max": 1, "model_usd_max": 1})
    assert fake.calls == [] and later["recorded"]["advisor"]["reason"].startswith("model_calls_max 1 is used up")


UNBILLED_400 = {"type": "error", "error": {"type": "invalid_request_error", "message": "stand-in words"}, "request_id": "req_011CStandIn"}


@needs_opa
@pytest.mark.parametrize("cap", ["model_usd_max", "tokens_max"])
def test_a_later_plan_sees_an_unbilled_call_as_spending_nothing(tmp_path, keys, cap):
    # A cap above one call's worst case and below two. Were the unbilled call
    # counted at its worst case, the later plan would be refused; it calls.
    sweep()
    make(tmp_path, keys, Fake((400, UNBILLED_400)), config=PRICED, environ=KEY, **ALLOW, limits={"model_usd_max": 1})
    (call,) = [e for e in audit.read("lab-001") if e["kind"] == consult.CALL]
    worst = call["data"]["worst"]
    limit = (float(worst["usd"]) * 1.5) if cap == "model_usd_max" else int((worst["input_tokens"] + worst["output_tokens"]) * 1.5)
    fake = Fake((200, anthropic_reply('{"proposals": []}')))
    later = make(tmp_path, keys, fake, config=PRICED, environ=KEY, **ALLOW, limits={cap: limit})
    assert len(fake.calls) == 1 and later["recorded"]["advisor"]["status"] == "answered"


@needs_opa
def test_an_unbilled_call_still_counts_in_the_request_window(tmp_path, keys):
    # Tests Low 3.
    sweep()
    make(tmp_path, keys, Fake((400, UNBILLED_400)), config=PRICED, environ=KEY, **ALLOW, limits={"model_usd_max": 1})
    fake = Fake()
    later = make(tmp_path, keys, fake, config=PRICED, environ=KEY, **ALLOW, limits={"model_requests_per_window": {"requests": 1, "window": "1h"}})
    assert fake.calls == [] and later["recorded"]["advisor"]["reason"].startswith("model_requests_per_window 1 per 1h is used up")


@needs_opa
@pytest.mark.parametrize(
    "failure",
    [
        (529, {"type": "error", "error": {"type": "overloaded_error", "message": "Overloaded"}}),
        (400, b"<html>Bad Request</html>"),
        (400, {"type": "error", "error": {"type": "invalid_request_error", "message": "Output blocked by content filtering policy"}}),
        providers.ProviderError("timeout", "the provider did not answer within 120 seconds"),
    ],
)
def test_a_failure_that_may_have_run_counts_at_its_worst_case(tmp_path, keys, failure):
    # A 5xx, a body that is not Anthropic's, a blocked output and a transport failure, each at consult level.
    sweep()
    doc = make(tmp_path, keys, Fake(failure), config=PRICED, environ=KEY, **ALLOW, limits={"model_usd_max": 1})
    rec = doc["recorded"]["advisor"]
    (call,) = [e for e in audit.read("lab-001") if e["kind"] == consult.CALL]
    worst = call["data"]["worst"]
    assert rec["usage"] == {"input_tokens": worst["input_tokens"], "output_tokens": worst["output_tokens"], "counted": "bound"}
    assert rec["usd"] == worst["usd"] != "0.000000"


# --- a scope signed again while the plan is made --------------------------------------


@needs_opa
@pytest.mark.parametrize("what, by, says", [("halted", "halted", "signed again as halted"), ("taken-out", "scope", "signed again while the plan was made"),
                                            ("unsigned", "scope", "does not hold"), ("under-the-lock", "scope", "signed again while the plan was made"), ("same", None, None)])
def test_no_question_goes_out_under_a_scope_signed_again_while_the_plan_was_made(tmp_path, keys, monkeypatch, what, by, says):
    """The plan reads the scope file once, at its start, and asks the gate about every candidate before the advisor. A scope signed as halted
    in that time is the client's stop, and one with a target taken out no longer lets Knight send what was found there."""
    sweep()
    fake, asked, append = gemma_says(job()), plan.preflight, audit.append
    path, changed = tmp_path / "scope.yaml", []

    def again():
        if changed:
            return
        changed.append(what)
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        doc["scope"].update({"halted": {"halted": True}, "taken-out": {"operator": "operator-2"}, "under-the-lock": {"halted": True}}.get(what, {}))
        path.write_text(yaml.safe_dump(doc) + ("# another word\n" if what == "unsigned" else ""), encoding="utf-8")
        if what == "unsigned":
            scope.signature_path(path).unlink()
        else:
            scope.sign(path, keys[0])

    def late(engagement, kind, data, *args, **kwargs):
        if kind == consult.CALL:
            again()
        return append(engagement, kind, data, *args, **kwargs)

    if what == "under-the-lock":
        monkeypatch.setattr(audit, "append", late)
    else:
        monkeypatch.setattr(plan, "preflight", lambda *args: (asked(*args), again())[0])
    doc = make(tmp_path, keys, fake)
    record = doc["recorded"]["advisor"]
    assert changed == [what] and record["stopped_by"] == by, record
    if by is None:
        assert len(fake.calls) == 1 and record["status"] == "answered"
    else:
        assert fake.calls == [] and says in record["reason"] and not [e for e in audit.read("lab-001") if e["kind"] == consult.CALL]
    # The plan itself goes on with the rules alone.
    assert doc["candidates"]
