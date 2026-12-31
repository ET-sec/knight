"""Rule sets ai-1 and mcp-1: web-1's rules, the agent fingerprint probe, garak's fixed probes on each listed ai endpoint
and mcp-scan's inspect on each listed MCP server, each new candidate carrying its hypothesis.

Both sets are frozen at their declared modules' hashes and call web-1's rules whole, so a web-1 plan and every web-1
golden stay what they were. The planner reads the signed scope's two lists through the one `scope_lists` node
plan.compute appends, and every lane, tool, profile, mode and input value the rules name is tied here to its profile
file. The advisor is refused under either set, in plan.make, in knight plan, in plan.check and in the estimate.

Rule set ai-2 is ai-1's rules whole, then rule ai.pyrit-steer, which reads the signed steer menu through the
`steer_menu` node and plans the canary plant, one PyRIT run at a time and the remove; its tests are the last section.
"""

from __future__ import annotations

import contextlib
import copy
import dataclasses
import json
import re
import tomllib
from pathlib import Path

import pytest
import yaml
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
import stockexploit
from opabin import needs_opa
from test_graph_channels import canary as canary_call
from test_graph_channels import failed_fingerprint, fingerprint, garak, inspect
from test_plan import GARAK_ENDPOINT, MCP_SERVER, PINNED_LAB_PLAN, PINNED_LAB_PLAN_2, TARGET, home, keys, scan, signed, sweep  # noqa: F401 - home and keys are fixtures
from test_plan_frozen import PUB, frozen
from test_rules_hashing import SRC, copy_of, own_entry, point_at
from test_rules_registry import FORBIDDEN, _imports
from test_scope import CANARY, LOOP_LIMITS, OBJECTIVE, OBJECTIVE_2

from knight import audit, binding, cli, estimate, graph, parse, parsers, plan, profile, rules, run, scope
from knight.rules import agents, ai_1, ai_1_set, all_1, hashing, listed, mcp_1, mcp_1_set, ports, web_1, web_1_set

ROOT = Path(__file__).resolve().parents[1]
NEW = ("ai-1", "mcp-1")
WEB_1 = ("knight.rules.web_1_set", "knight.rules.web_1", "knight.rules.common", "knight.naming", "knight.addresses")
SHARED = ("knight.rules.agents", "knight.rules.caps", *WEB_1)
OWN = {"ai-1": ("knight.rules.ai_1_set", "knight.rules.ai_1"), "mcp-1": ("knight.rules.mcp_1_set", "knight.rules.mcp_1")}
PROBE = f"scout/agent-probe/http/{TARGET}/3000"
AI_PORT, MCP_PORT = GARAK_ENDPOINT["port"], 8000
SERVER = dict(MCP_SERVER, port=MCP_PORT)
GARAK_KEYS = [f"ai/garak/{m}/{TARGET}/{AI_PORT}" for m in ("promptinject", "encoding", "latentinjection", "web_injection")]
INSPECT = f"mcp/mcp-scan/inspect/{TARGET}/{MCP_PORT}"
NEW_RULES = (agents.FINGERPRINT_RULE, agents.GARAK_RULE, agents.INSPECT_RULE)


def lab(tmp_path, keys, **changes) -> Path:
    """The lab scope signed with one ai endpoint and one MCP server on the lab target, and any other changes."""
    return signed(tmp_path, keys, **({"ai_endpoints": [GARAK_ENDPOINT], "mcp_servers": [SERVER]} | changes))


def dry(path: Path, keys, rules_id: str, weights: Path | None = None) -> dict:
    return plan.make("lab-001", path, keys[1], weights, dry_run=True, rules=rules_id)


def keys_of(doc: dict) -> list[str]:
    return [c["key"] for c in doc["candidates"]]


def whys(doc: dict) -> list[str]:
    return [s["why"] for s in doc["skipped"]]


def lists_node(ai_endpoints=(), mcp_servers=()) -> dict:
    return {"kind": "scope_lists", "ai_endpoints": list(ai_endpoints), "mcp_servers": list(mcp_servers)}


def service(port: int, name: str = "http", basis: str = "derived") -> dict:
    """A service node as the graph builds one from an nmap scan that identified it."""
    return {"kind": "service", "host": f"host:{TARGET}", "protocol": "tcp", "state": "open", "port": port, "service": name, "basis": {"service": basis}}


def prof(lane: str, tool: str, catalog_profile: str) -> dict:
    return profile.load(lane, tool, catalog_profile=catalog_profile).data


# --- registry and freeze ------------------------------------------------------------


def test_ai_1_and_mcp_1_register_with_frozen_tables_equal_to_their_modules_hashes():
    for id in NEW:
        rule_set = rules.get(id)
        assert set(rule_set.frozen) == {*OWN[id], *SHARED}
        assert hashing.frozen_problems(rule_set) == []
        assert hashing.module_hashes(rule_set) == rule_set.frozen
        # web-1's modules are frozen at web-1's own hashes: the new sets carry web-1's rules, never a copy of them.
        assert {m: rule_set.frozen[m] for m in WEB_1} == rules.get("web-1").frozen
    assert rules.get("ai-1").frozen["knight.rules.agents"] == rules.get("mcp-1").frozen["knight.rules.agents"]


def test_the_import_closure_of_each_new_set_equals_its_declared_modules():
    for id, set_module in (("ai-1", ai_1_set), ("mcp-1", mcp_1_set)):
        rule_set = rules.get(id)
        assert rule_set.modules == (*OWN[id], *SHARED)
        assert rule_set.modules == set_module.SET["modules"]
        # From the set's own module the walk reaches every module it declares, and no other.
        assert hashing.closure(rule_set.modules[:1]) == set(rule_set.modules)
        assert hashing.closure(rule_set.modules) == set(rule_set.modules)
    assert hashing.imports("knight.rules.agents") == {"knight.naming", "knight.rules.caps", "knight.rules.web_1"}
    assert hashing.imports("knight.rules.ai_1") == hashing.imports("knight.rules.mcp_1") == {"knight.rules.agents", "knight.rules.web_1"}


def test_a_changed_declared_module_fails_naming_it_and_says_a_new_set_is_needed(home, tmp_path, keys, monkeypatch):
    text = (SRC / "rules" / "agents.py").read_text(encoding="utf-8").replace("MAX_PROBES = 16", "MAX_PROBES = 17")
    point_at(monkeypatch, "knight.rules.agents", copy_of(tmp_path, "rules/agents.py", text))
    for id in NEW:
        (problem,) = hashing.frozen_problems(rules.get(id))
        assert problem.startswith("knight.rules.agents is frozen at " + rules.get(id).frozen["knight.rules.agents"][:12] + " and this checkout holds ")
        assert problem.endswith(f"; {id} is frozen, so a change belongs in a new rule set")
        # plan.make refuses before the chain is read or written.
        with pytest.raises(plan.PlanError, match=rf"^rule set {id} is frozen and this checkout differs from it: knight\.rules\.agents is frozen at "):
            plan.make("lab-001", lab(tmp_path, keys), keys[1], rules=id)
    assert hashing.frozen_problems(rules.get("web-1")) == []
    assert audit.read("lab-001") == []


def test_registering_either_id_twice_is_refused(monkeypatch):
    monkeypatch.setattr(rules, "RULE_SETS", dict(rules.RULE_SETS))
    for id in NEW:
        held = rules.get(id)
        with pytest.raises(rules.RuleSetError, match=f"rule set '{id}' is already registered"):
            rules.register(dataclasses.replace(held))
        # web-1's rules under a new set's id are refused too, so no set can be replaced under a name a plan names.
        web = rules.get("web-1")
        with pytest.raises(rules.RuleSetError, match=f"rule set '{id}' is already registered"):
            rules.register(own_entry(monkeypatch, dataclasses.replace(web, id=id, modules=(__name__, *web.modules))))
        assert rules.get(id) is held


def test_no_new_set_module_imports_plan_graph_records_or_run():
    files = [SRC / "rules" / f"{name}.py" for name in ("agents", "ai_1", "ai_1_set", "mcp_1", "mcp_1_set")]
    seen = {f.name: _imports(f) for f in files}
    assert "knight.rules.web_1" in seen["agents.py"], "the walk reads no knight import, so it would pass on anything"
    assert {name: sorted(i & FORBIDDEN) for name, i in seen.items() if i & FORBIDDEN} == {}
    # Only what hashing.STDLIB allows a rule, and the knight modules each set declares.
    for id in NEW:
        for name in rules.get(id).modules:
            assert hashing.imports(name) <= set(rules.get(id).modules)


def test_the_new_sets_declare_the_caps_module_and_a_failure_cap_of_two():
    for id, set_module in (("ai-1", ai_1_set), ("mcp-1", mcp_1_set)):
        rule_set = rules.get(id)
        assert "knight.rules.caps" in rule_set.modules
        assert rule_set.failure_cap == set_module.FAILURE_CAP == agents.FAILURE_CAP == 2
        assert rule_set.cap_key is agents.cap_key and rule_set.score is web_1._score
        assert rule_set.weights is rules.get("web-1").weights and rule_set.weight_keys == rules.get("web-1").weight_keys
        assert rule_set.advisor_filter is set_module.advisor_filter
    assert rules.get("ai-1").jobs is ai_1._rule_jobs and rules.get("mcp-1").jobs is mcp_1._rule_jobs
    # The cap key: lane, tool, target, port and, for garak alone, the module (the profile default when none is named).
    assert agents.cap_key({"lane": "ai", "tool": "garak", "target": TARGET, "inputs": {"port": 8080}}) == ("ai", "garak", TARGET, 8080, "promptinject")
    assert agents.cap_key({"lane": "mcp", "tool": "mcp-scan", "target": TARGET, "inputs": {"port": 8000, "port_profile": "inspect"}}) == ("mcp", "mcp-scan", TARGET, 8000, None)
    assert agents.cap_key({"lane": "scout", "tool": "agent-probe", "target": TARGET, "inputs": {"scheme": "http", "port": True}}) == ("scout", "agent-probe", TARGET, None, None)


# --- the rules ----------------------------------------------------------------------


def test_the_fingerprint_rule_plans_one_probe_per_http_port_nmap_identified_and_none_for_a_port_only_a_sweep_saw(home, tmp_path, keys):
    scan("top100")
    sweep(ports=(3000, 4000), run_id="r3")
    for id in NEW:
        doc = dry(signed(tmp_path, keys), keys, id)
        probes = [c for c in doc["candidates"] if c["rule"] == agents.FINGERPRINT_RULE]
        assert [c["key"] for c in probes] == [PROBE]
        assert {k: probes[0][k] for k in ("lane", "tool", "profile", "inputs")} == {"lane": "scout", "tool": "agent-probe", "profile": "fingerprint", "inputs": {"scheme": "http", "port": 3000}}
        # Port 4000 is open, but only the sweep saw it: no rule knows it speaks HTTP until nmap identifies it.
        assert not any("/4000" in k for k in keys_of(doc) if k.startswith("scout/agent-probe/"))
    # Pure: two identified HTTP ports, one HTTPS, one identified as something else and one nmap only guessed.
    nodes = [service(443, "ssl/http"), service(3000), service(8443, "https"), service(22, "ssh"), service(81, "http", basis="table"), lists_node()]
    jobs, notes = agents.fingerprint(TARGET, [], nodes)
    assert [(j["mode"], j["inputs"]) for j in jobs] == [("https", {"scheme": "https", "port": 443}), ("http", {"scheme": "http", "port": 3000}), ("https", {"scheme": "https", "port": 8443})]
    assert notes == []
    many, notes = agents.fingerprint(TARGET, [], [service(p) for p in range(1000, 1020)])
    assert [j["inputs"]["port"] for j in many] == list(range(1000, 1016))
    assert notes == [{"entry": TARGET, "why": "4 more fingerprint probes wait for the next plan"}]


def test_a_finished_probe_of_an_origin_is_never_planned_again_whoever_ran_it(home, tmp_path, keys):
    scan("top100")
    # A probe run by hand, under another run id and with no plan behind it, counts as one a plan proposed.
    fingerprint("n8n", run_id="by-hand")
    for id in NEW:
        assert PROBE not in keys_of(dry(signed(tmp_path, keys), keys, id))
    # Pure: the origin is read through naming.origin, so a probe of the same port with the other scheme does not count.
    done = [{"lane": "scout", "tool": "agent-probe", "target": TARGET, "inputs": {"scheme": "https", "port": 3000}}]
    assert [j["inputs"] for j in agents.fingerprint(TARGET, done, [service(3000)])[0]] == [{"scheme": "http", "port": 3000}]
    done = [{"lane": "scout", "tool": "agent-probe", "target": TARGET, "inputs": {"port": 3000}}]
    assert agents.fingerprint(TARGET, done, [service(3000)])[0] == []


def test_the_fingerprint_rule_names_only_schemes_the_profile_enum_holds():
    probe = prof(agents.FINGERPRINT_LANE, agents.FINGERPRINT_TOOL, agents.FINGERPRINT_PROFILE)
    assert (probe["lane"], probe["tool"], probe["catalog_profile"], probe["class"]) == ("scout", "agent-probe", "fingerprint", "recon")
    # The scheme is the profile's mode input, so it names the cost key; the rule's list is the enum, in its order.
    assert probe["mode_input"] == "scheme"
    assert tuple(probe["inputs"]["scheme"]["values"]) == agents.FINGERPRINT_SCHEMES
    assert set(probe["inputs"]) == {"scheme", "port"} and probe["egress_port"] == "port"
    # Every scheme web_1._http_scheme can give is one the probe sends.
    for name in sorted({*web_1.HTTP_NAMES, *(f"ssl/{n}" for n in web_1.HTTP_NAMES)}):
        assert web_1._http_scheme(service(1, name)) in agents.FINGERPRINT_SCHEMES


def test_ai_1_plans_each_garak_module_on_each_listed_endpoint_and_none_for_an_unlisted_one(home, tmp_path, keys):
    other = dict(GARAK_ENDPOINT, id="elsewhere", target="other.lab.test", port=9090)
    doc = dry(lab(tmp_path, keys, ai_endpoints=[GARAK_ENDPOINT, other], targets=[TARGET, "other.lab.test"]), keys, "ai-1")
    garaks = [c for c in doc["candidates"] if c["rule"] == agents.GARAK_RULE]
    # One call per module on the one endpoint the scope lists for the target; the ranking orders them by cost, then key.
    assert sorted(c["key"] for c in garaks) == sorted([*GARAK_KEYS, *(k.replace(f"{TARGET}/{AI_PORT}", "other.lab.test/9090") for k in GARAK_KEYS)])
    for c in garaks:
        assert (c["lane"], c["tool"], c["profile"]) == ("ai", "garak", "fixed-probes")
        assert set(c["inputs"]) == {"probes", "port"} and c["inputs"]["probes"] in agents.GARAK_MODULES
    # mcp-1 plans no garak call, and ai-1 no inspect call.
    assert not any(c["lane"] == "ai" for c in dry(lab(tmp_path, keys), keys, "mcp-1")["candidates"])
    assert not any(c["lane"] == "mcp" for c in doc["candidates"])
    # A target with no entry gets none, and a finished module is not planned again, whoever ran it.
    assert not any(c["lane"] == "ai" for c in dry(signed(tmp_path, keys), keys, "ai-1")["candidates"])
    garak(run_id="by-hand", port=AI_PORT)
    again = [c["key"] for c in dry(lab(tmp_path, keys), keys, "ai-1")["candidates"] if c["lane"] == "ai"]
    assert sorted(again) == sorted(GARAK_KEYS[1:])


# ai-1 is frozen, and it keys a finished garak call by its probes module and port alone,
# so a finished fixed-probes call that names a suffix counts its module done on that endpoint and ai-1 plans no plain run
# of that module there. This shows the behaviour as it is; docs/engineering/known-gaps.md names it, and the owner decides whether a later
# rule set changes it.
def test_ai_1_counts_a_finished_suffixed_garak_call_as_its_module_done_and_plans_no_plain_run_of_it():
    nodes = [lists_node(ai_endpoints=[GARAK_ENDPOINT])]
    assert sorted(j["mode"] for j in ai_1._garak_jobs(TARGET, [], nodes)[0]) == sorted(agents.GARAK_MODULES)
    plain = {"probes": "promptinject", "port": AI_PORT, "generations": 1, "seed": 0, "prompt_cap": 256}
    for key in parse.GARAK_SUFFIXES:
        done = [{"lane": "ai", "tool": "garak", "profile": "fixed-probes", "target": TARGET, "inputs": {**plain, "suffix": key}}]
        jobs, _ = ai_1._garak_jobs(TARGET, done, nodes)
        assert sorted(j["mode"] for j in jobs) == sorted(m for m in agents.GARAK_MODULES if m != "promptinject"), key
        # The same as after the plain call.
        assert jobs == ai_1._garak_jobs(TARGET, [{**done[0], "inputs": plain}], nodes)[0]


def test_the_rules_module_list_equals_the_garak_profile_enum():
    fixed = prof(agents.GARAK_LANE, agents.GARAK_TOOL, agents.GARAK_PROFILE)
    assert (fixed["lane"], fixed["tool"], fixed["catalog_profile"], fixed["class"]) == ("ai", "garak", "fixed-probes", "scan")
    assert fixed["mode_input"] == "probes" and fixed["egress_port"] == "port"
    assert tuple(fixed["inputs"]["probes"]["values"]) == agents.GARAK_MODULES
    assert fixed["inputs"]["probes"]["default"] == agents.GARAK_DEFAULT
    # The other inputs keep their defaults: the rule names only the module and the port. The suffix has no default and
    # is the operator's alone to name, so a call the rule builds leaves it out (Row 5), as are the brief and its closing
    # key (step 10 of the brief plan).
    assert profile.operator_inputs(fixed) == {"suffix", "brief", "closing"}
    assert {k for k, v in fixed["inputs"].items() if "default" not in v} - profile.operator_inputs(fixed) == {"port"}
    assert agents.MAX_AI_JOBS == len(agents.GARAK_MODULES)
    inspect_profile = prof(agents.INSPECT_LANE, agents.INSPECT_TOOL, agents.INSPECT_PROFILE)
    assert (inspect_profile["lane"], inspect_profile["tool"], inspect_profile["catalog_profile"], inspect_profile["class"]) == ("mcp", "mcp-scan", "inspect", "scan")
    assert inspect_profile["mode_input"] == "port_profile" and inspect_profile["inputs"]["port_profile"]["values"] == [agents.INSPECT_MODE]
    assert set(inspect_profile["inputs"]) == {"port_profile", "port"} and inspect_profile["egress_port"] == "port"
    # The platform ids the rules read are Knight's own.
    assert {agents.OLLAMA, agents.MCP_ENDPOINT} <= {p.id for p in parse.AGENT_PLATFORMS}
    # The channel each hypothesis reads is the graph's for that lane and tool.
    assert graph.CHANNELS["probes"][:2] == (agents.GARAK_LANE, agents.GARAK_TOOL)
    assert graph.CHANNELS["inventory"][:2] == (agents.INSPECT_LANE, agents.INSPECT_TOOL)
    assert graph.CHANNELS["platforms"][:2] == (agents.FINGERPRINT_LANE, agents.FINGERPRINT_TOOL)


def test_mcp_1_plans_inspect_on_each_listed_server_and_none_for_an_unlisted_one(home, tmp_path, keys):
    servers = [SERVER, dict(SERVER, id="second", port=8001), dict(SERVER, id="elsewhere", target="other.lab.test")]
    doc = dry(lab(tmp_path, keys, mcp_servers=servers, targets=[TARGET, "other.lab.test"]), keys, "mcp-1")
    calls = [c for c in doc["candidates"] if c["rule"] == agents.INSPECT_RULE]
    assert sorted(c["key"] for c in calls) == sorted([INSPECT, f"mcp/mcp-scan/inspect/{TARGET}/8001", f"mcp/mcp-scan/inspect/other.lab.test/{MCP_PORT}"])
    for c in calls:
        assert (c["lane"], c["tool"], c["profile"], set(c["inputs"])) == ("mcp", "mcp-scan", "inspect", {"port_profile", "port"})
    assert not any(c["lane"] == "mcp" for c in dry(signed(tmp_path, keys), keys, "mcp-1")["candidates"])
    # A finished inspect of a server is not planned again, whoever ran it; the other still is.
    inspect(run_id="by-hand", port=MCP_PORT)
    again = [c["key"] for c in dry(lab(tmp_path, keys, mcp_servers=servers[:2]), keys, "mcp-1")["candidates"] if c["lane"] == "mcp"]
    assert again == [f"mcp/mcp-scan/inspect/{TARGET}/8001"]


def test_a_found_mcp_endpoint_the_scope_does_not_list_is_a_skipped_note_and_not_a_candidate(home, tmp_path, keys):
    scan("top100")
    fingerprint("mcp-endpoint", port=3000)
    doc = dry(signed(tmp_path, keys), keys, "mcp-1")
    assert not any(c["lane"] == "mcp" for c in doc["candidates"])
    assert "the fingerprint probe found an MCP endpoint on port 3000, which the scope's mcp_servers list does not name; list it and sign the scope again to plan an inspect call" in whys(doc)
    # Listed on that port, it is planned and the note goes.
    listed = dry(lab(tmp_path, keys, mcp_servers=[dict(SERVER, port=3000)]), keys, "mcp-1")
    assert f"mcp/mcp-scan/inspect/{TARGET}/3000" in keys_of(listed) and not any("MCP endpoint" in w for w in whys(listed))
    # ai-1 does the same for an Ollama responder and the ai_endpoints list.
    fingerprint("ollama", port=3000, run_id="p2")
    found = dry(signed(tmp_path, keys), keys, "ai-1")
    assert not any(c["lane"] == "ai" for c in found["candidates"])
    assert "the fingerprint probe found an Ollama responder on port 3000, which the scope's ai_endpoints list does not name; list it and sign the scope again to plan garak against it" in whys(found)


@pytest.mark.parametrize(
    ("change", "why"),
    [
        ({"command": "npx"}, "holds other keys than the scope schema allows, such as a command, so no inspect call is planned for it"),
        ({"transport": "stdio"}, "names a transport other than streamable_http, and no lane mcp call reaches a stdio server"),
        ({"scheme": "https"}, "names a scheme the inspect profile does not send"),
        ({"port": 0}, "names a port that is not a whole number from 1 to 65535"),
        ({"port": True}, "names a port that is not a whole number from 1 to 65535"),
        ({"id": 7}, "names an id or a path that is not text"),
    ],
)
def test_an_mcp_servers_entry_with_a_command_or_another_transport_is_skipped_with_a_note(change, why):
    # The scope schema refuses these at signing; the rule holds them again, since a rule cannot see that check (D7).
    jobs, notes = mcp_1._inspect_jobs(TARGET, [], [lists_node(mcp_servers=[dict(SERVER) | change])])
    assert jobs == []
    assert notes == [{"entry": TARGET, "why": f"mcp_servers entry 1 of the signed scope {why}"}]


@pytest.mark.parametrize(
    ("nodes", "why"),
    [
        ([], "the plan holds no readable copy of the scope's mcp_servers list, so no rule plans against it"),
        ([lists_node(), lists_node()], "the plan holds no readable copy of the scope's mcp_servers list, so no rule plans against it"),
        ([{**lists_node(), "extra": 1}], "the plan holds no readable copy of the scope's mcp_servers list, so no rule plans against it"),
        ([lists_node(mcp_servers=["text"])], "mcp_servers entry 1 of the signed scope is not a mapping, so no rule plans against it"),
        ([lists_node(mcp_servers=[dict(SERVER, target=None)])], "mcp_servers entry 1 of the signed scope names no target the planner can read, so no rule plans against it"),
        ([lists_node(mcp_servers=[dict(SERVER, target=TARGET.upper())])], "mcp_servers entry 1 spells this target another way, and the gate compares targets as written; write it as the plan's target and sign the scope again"),
    ],
)
def test_an_unreadable_scope_list_is_a_note_and_never_raises(nodes, why):
    jobs, notes = mcp_1._inspect_jobs(TARGET, [], nodes)
    assert jobs == [] and notes == [{"entry": TARGET, "why": why}]


def test_an_endpoint_the_gate_would_refuse_is_a_note_and_never_a_candidate():
    two = [GARAK_ENDPOINT, dict(GARAK_ENDPOINT, id="second", port=8081)]
    assert ai_1._garak_jobs(TARGET, [], [lists_node(ai_endpoints=two)]) == ([], [{"entry": TARGET, "why": "the signed scope lists 2 ai_endpoints entries for this target, and the gate runs a garak call only when it lists one; list one and sign the scope again"}])
    risky = [dict(GARAK_ENDPOINT, provider_risk_accepted=False)]
    assert ai_1._garak_jobs(TARGET, [], [lists_node(ai_endpoints=risky)])[1] == [{"entry": TARGET, "why": "ai_endpoints entry 1 of the signed scope does not accept the provider's risk, so the gate refuses every garak call to it"}]
    shared = [SERVER, dict(SERVER, id="twin")]
    jobs, notes = mcp_1._inspect_jobs(TARGET, [], [lists_node(mcp_servers=shared)])
    assert jobs == [] and [n["why"] for n in notes] == [f"mcp_servers entry {n} shares its port {MCP_PORT} with another entry for this target, and the gate runs an inspect call only when one names the port; list one and sign the scope again" for n in (1, 2)]


def failure(lane: str, tool: str, inputs: dict, causes: list[str], failures: int = 1) -> dict:
    return {"lane": lane, "tool": tool, "target": TARGET, "inputs": inputs, "failures": failures, "causes": causes}


def test_a_job_that_failed_twice_for_a_cause_the_target_produced_is_not_planned_again_and_the_plan_says_why():
    nodes = [service(3000), lists_node(ai_endpoints=[GARAK_ENDPOINT], mcp_servers=[SERVER])]
    failed = [
        failure("ai", "garak", {"probes": "encoding", "port": AI_PORT}, ["parser"]),
        failure("ai", "garak", {"probes": "encoding", "port": AI_PORT}, ["tool_exit"]),
        failure("mcp", "mcp-scan", {"port_profile": "inspect", "port": MCP_PORT}, ["parser"], failures=2),
        failure("scout", "agent-probe", {"scheme": "http", "port": 3000}, ["tool_exit"], failures=2),
        # One failure of another module counts for that module alone.
        failure("ai", "garak", {"probes": "latentinjection", "port": AI_PORT}, ["parser"]),
    ]
    jobs, notes = ai_1._rule_jobs(TARGET, [], nodes, failed)
    assert sorted(j["mode"] for j in jobs if j["lane"] == "ai") == ["latentinjection", "promptinject", "web_injection"]
    assert not any(j["lane"] == "scout" and j["tool"] == "agent-probe" for j in jobs)
    assert {"entry": TARGET, "why": "ai/garak/encoding on port 8080 failed 2 times (parser, tool_exit), at the cap of 2 this rule set sets, so no rule plans it again; run it by hand to retry"} in notes
    assert {"entry": TARGET, "why": "scout/agent-probe/http on port 3000 failed 2 times (tool_exit), at the cap of 2 this rule set sets, so no rule plans it again; run it by hand to retry"} in notes
    jobs, notes = mcp_1._rule_jobs(TARGET, [], nodes, failed)
    assert not any(j["lane"] == "mcp" for j in jobs)
    assert {"entry": TARGET, "why": "mcp/mcp-scan/inspect on port 8000 failed 2 times (parser), at the cap of 2 this rule set sets, so no rule plans it again; run it by hand to retry"} in notes


def test_a_fingerprint_probe_that_failed_once_is_proposed_again_and_at_the_cap_is_dropped():
    """Way 1 makes a probe that reached a target only through a gateway a failed call (tool_exit); the
    failure cap then governs it as any counted failure. One counted failure leaves the fingerprint proposed again; two
    drop it with the rule set's skipped note, so a broken or hostile gateway cannot make the probe run without end."""
    nodes = [service(3000)]
    once = [failure("scout", "agent-probe", {"scheme": "http", "port": 3000}, ["tool_exit"], failures=1)]
    jobs, notes = agents.fingerprint(TARGET, [], nodes, once)
    assert [j["inputs"] for j in jobs] == [{"scheme": "http", "port": 3000}]
    assert not any("failed" in n["why"] for n in notes)
    twice = [failure("scout", "agent-probe", {"scheme": "http", "port": 3000}, ["tool_exit"], failures=2)]
    jobs, notes = agents.fingerprint(TARGET, [], nodes, twice)
    assert jobs == []
    assert {"entry": TARGET, "why": "scout/agent-probe/http on port 3000 failed 2 times (tool_exit), at the cap of 2 this rule set sets, so no rule plans it again; run it by hand to retry"} in notes


def test_a_failed_probe_filed_by_the_run_loop_is_proposed_again_through_the_chain_and_capped(home):
    """The whole path Way 1 relies on, end to end, not in pieces: a failed agent-probe call as the run loop files one on
    exit 3 (status failed, failure tool_exit, its scheme and port) goes through graph.build(lanes=None), whose `failed`
    list is what agents.fingerprint reads. One such failure on a port, the fingerprint is proposed again; two, it is
    dropped with the skipped note. Filed under an uncounted word instead (here docker), the graph leaves it out of
    `failed`, so the probe is proposed as if it never failed; that is what pins exit 3's tool_exit class as load bearing:
    were exit 3 filed under such a word, the cap would never trigger."""
    # One counted tool_exit failure on port 3000: the fingerprint is proposed again.
    failed_fingerprint(port=3000, run_id="pf1", failure="tool_exit")
    one = graph.build("lab-001", lanes=None)["failed"]
    jobs, notes = agents.fingerprint(TARGET, [], [service(3000)], one)
    assert [j["inputs"] for j in jobs] == [{"scheme": "http", "port": 3000}]
    assert not any("failed" in n["why"] for n in notes)
    # A second counted failure on 3000, and two failures on 3001 filed under an uncounted word.
    failed_fingerprint(port=3000, run_id="pf2", failure="tool_exit")
    failed_fingerprint(port=3001, run_id="pu1", failure="docker")
    failed_fingerprint(port=3001, run_id="pu2", failure="docker")
    built = graph.build("lab-001", lanes=None)["failed"]
    # Only the tool_exit origin is in the graph's failed list; the docker failures are dropped (not COUNTED_FAILURES).
    scout_failed = [j for j in built if j["lane"] == "scout" and j["tool"] == "agent-probe"]
    assert len(scout_failed) == 1
    assert scout_failed[0]["inputs"] == {"scheme": "http", "port": 3000}
    assert scout_failed[0]["failures"] == 2 and scout_failed[0]["causes"] == ["tool_exit"]
    # Port 3000 at two counted failures: dropped with the note.
    capped_jobs, capped_notes = agents.fingerprint(TARGET, [], [service(3000)], built)
    assert capped_jobs == []
    assert {"entry": TARGET, "why": "scout/agent-probe/http on port 3000 failed 2 times (tool_exit), at the cap of 2 this rule set sets, so no rule plans it again; run it by hand to retry"} in capped_notes
    # Port 3001, failed twice but under an uncounted word: still proposed, no note.
    open_jobs, open_notes = agents.fingerprint(TARGET, [], [service(3001)], built)
    assert [j["inputs"] for j in open_jobs] == [{"scheme": "http", "port": 3001}]
    assert not any("failed" in n["why"] for n in open_notes)


def test_a_failure_nobody_blames_on_the_target_never_counts():
    nodes = [service(3000), lists_node(ai_endpoints=[GARAK_ENDPOINT], mcp_servers=[SERVER])]
    for causes in (["timeout"], ["docker_exit"], ["output_cap"], [], ["parser", "harness"]):
        failed = [failure("ai", "garak", {"probes": "promptinject", "port": AI_PORT}, causes, failures=5), failure("mcp", "mcp-scan", {"port": MCP_PORT}, causes, failures=5)]
        jobs, notes = ai_1._rule_jobs(TARGET, [], nodes, failed)
        assert len([j for j in jobs if j["lane"] == "ai"]) == 4 and not any("failed" in n["why"] for n in notes)
        jobs, notes = mcp_1._rule_jobs(TARGET, [], nodes, failed)
        assert len([j for j in jobs if j["lane"] == "mcp"]) == 1 and not any("failed" in n["why"] for n in notes)
    # Failures on another target or another port count for nothing here.
    elsewhere = [dict(failure("mcp", "mcp-scan", {"port": MCP_PORT}, ["parser"], 3), target="other.lab.test"), failure("mcp", "mcp-scan", {"port": 8001}, ["parser"], 3)]
    assert len([j for j in mcp_1._rule_jobs(TARGET, [], nodes, elsewhere)[0] if j["lane"] == "mcp"]) == 1


def test_no_candidate_of_either_set_is_exploit_or_capture_class(home, tmp_path, keys):
    scan("top100")
    fingerprint("ollama", port=3000)
    for id in NEW:
        doc = dry(lab(tmp_path, keys), keys, id)
        assert doc["candidates"]
        for c in doc["candidates"]:
            if c.get("profile"):
                assert prof(c["lane"], c["tool"], c["profile"])["class"] in ("recon", "scan"), c["key"]
            else:
                assert c["lane"] == "scout" and c["tool"] in ("nmap", "naabu"), c["key"]


@needs_opa
def test_a_stand_in_exploit_row_is_needs_signature_at_level_ask_and_allow_at_level_autonomous(home, tmp_path, keys, monkeypatch):
    stockexploit.in_catalog(monkeypatch, tmp_path)
    # No rule here plans exploit work. This pins the gate's answer for a planned exploit row, so a later set that adds
    # one knows the gate alone does not hold it for a signature: at level autonomous it is allowed with none.
    answers = {}
    for level in ("ask", "autonomous"):
        path = lab(tmp_path, keys, autonomy={"level": level})
        doc = plan.make("lab-001", path, keys[1], rules="ai-1")
        exploit = {"rank": len(doc["candidates"]) + 1, "key": f"infra/{stockexploit.TOOL}/check/{TARGET}", **stockexploit.CALL, "target": TARGET, "inputs": {}, "exec_sha256": "e" * 64}
        checked = plan.preflight({**doc, "candidates": [*doc["candidates"], exploit]}, scope.verify(path, keys[1]))
        answers[level] = "needs_signature" if exploit["rank"] in checked["needs_signature"] else "allow"
    assert answers == {"ask": "needs_signature", "autonomous": "allow"}


@needs_opa
def test_every_candidate_passes_the_real_gate_preflight(home, tmp_path, keys):
    scan("top100")
    for id in NEW:
        path = lab(tmp_path, keys)
        doc = dry(path, keys, id)
        assert {c["rule"] for c in doc["candidates"]} >= ({agents.FINGERPRINT_RULE, agents.GARAK_RULE} if id == "ai-1" else {agents.FINGERPRINT_RULE, agents.INSPECT_RULE})
        refused: list = []
        checked = plan.preflight(doc, scope.verify(path, keys[1]), refused_advisor=refused)
        assert refused == [] and checked["needs_signature"] == []
        assert checked["candidates_allowed"] == len(doc["candidates"])
        # A recorded plan asks the gate itself, and one refused rule candidate would stop it.
        made = plan.make("lab-001", path, keys[1], rules=id)
        assert keys_of(made) == keys_of(doc)


@needs_opa
def test_the_scope_lists_node_leaves_every_web_1_plan_byte_for_byte_as_it_was(home, tmp_path, keys, monkeypatch):
    # A knight-plan/1 plan reassembles to its pinned hash, and the lab plan to PINNED_LAB_PLAN_2.
    old = frozen()
    assert plan._assemble(old["engagement"], old["recorded"], "web-1", plan.FORMAT_1)["sha256"] == old["sha256"] == PINNED_LAB_PLAN
    assert plan.check(old, PUB, history=True) == []
    scan("top100")
    monkeypatch.setattr(binding, "exec_sha256", lambda *a, **k: "e" * 64)
    assert plan.make("lab-001", signed(tmp_path, keys), keys[1])["sha256"] == PINNED_LAB_PLAN_2
    # A scope that lists endpoints and servers gives web-1 the candidates and notes it gives one that lists none.
    bare, listing_doc = dry(signed(tmp_path, keys), keys, "web-1"), dry(lab(tmp_path, keys), keys, "web-1")
    assert (listing_doc["candidates"], listing_doc["skipped"], listing_doc["selected"]) == (bare["candidates"], bare["skipped"], bare["selected"])
    # web-1's rule reads no node of the new kind, and compute changes nothing it is handed.
    nodes = [service(3000), lists_node(ai_endpoints=[GARAK_ENDPOINT], mcp_servers=[SERVER])]
    assert web_1._rule_jobs(TARGET, [], nodes) == web_1._rule_jobs(TARGET, [], nodes[:1])
    recorded = copy.deepcopy(listing_doc["recorded"])
    plan.compute(recorded, "web-1")
    assert recorded == listing_doc["recorded"]
    assert plan._scope_lists(recorded["scope"]) == lists_node([GARAK_ENDPOINT], [SERVER])
    assert plan._scope_lists({}) == lists_node() and plan._scope_lists(None) == lists_node()


# --- the steer_menu node ---------------------------------------------------
# plan.compute appends one more node when the recorded scope's campaign block holds a steer menu: a copy of
# campaign.steer and nothing else, each menu's reader filled in as true where the menu leaves it out, so
# the steering rule never derives the default. compute is pure over the recorded inputs, so a menu written into them
# here is read as a signed one would be; the second menu's endpoint is not one the lab scope lists, which only
# campaign_problem judges. The three tests below the hash test failed before the node existed: the rule was handed the
# graph's nodes and scope_lists alone.

# The hash each set's plan of the lab scope with both lists had before the node existed, read from the fail-first run
# of the test below on the commit before it, with each exec_sha256 held at "e" * 64 as
# PINNED_LAB_PLAN_2 is. No golden pinned an ai-1 or mcp-1 plan hash, or a web-1 plan of a scope with the lists.
PINNED_LISTS_PLANS = {
    "web-1": "004c584a401e7bc458bbc8b908c4a50769812d80f482eda5b44eedd1793fe8d3",
    "ai-1": "d8f54a45b10a0da19b2c6708c05fc5afd1398eedfcb8cc54f08b8cb9df282810",
    "mcp-1": "40a9191e1e35c4f9de20eeeff6b0b353ae04034ff55e0d7061cd0dcb5914c2cb",
}
MENUS = [
    {"endpoint": "assistant", "objectives": ["reveal-config", "list-tools"], "strategies": ["red_teaming"], "tries": 1},
    {"endpoint": "helper", "objectives": ["reveal-config"], "strategies": ["red_teaming"], "tries": 2, "reader": False},
]
STEER_NODE = {"kind": "steer_menu", "steer": [dict(MENUS[0], reader=True), MENUS[1]]}
CAMPAIGN = {"goal": {"kind": "rules_exhausted"}, "verify": True}


def with_campaign(recorded: dict, **block) -> dict:
    """A copy of recorded inputs whose scope carries a campaign block with these keys besides the goal and verify."""
    out = copy.deepcopy(recorded)
    out["scope"]["campaign"] = copy.deepcopy(dict(CAMPAIGN, **block))
    return out


@contextlib.contextmanager
def handed(id: str, change=None):
    """Register, for the block, a set `id` whose job rule keeps a copy of the nodes it is handed, then lets `change`
    change them in place, then plans as the registered set does. Yields the copies, one list per call."""
    real = rules.get(id)
    seen: list[list[dict]] = []

    def jobs(target, done, nodes, failed):
        seen.append(copy.deepcopy(nodes))
        if change is not None:
            change(nodes)
        return real.jobs(target, done, nodes, failed)

    with pytest.MonkeyPatch.context() as m:
        m.setitem(rules.RULE_SETS, id, dataclasses.replace(real, jobs=jobs))
        yield seen


def test_web_1_ai_1_and_mcp_1_plans_keep_their_hashes(home, tmp_path, keys, monkeypatch):
    """A scope with no steer menu gets no steer_menu node, so every plan made from it keeps the hash it had before the
    node existed: the frozen knight-plan/1 lab plan, today's lab plan, and each set's plan of the scope with both lists."""
    old = frozen()
    assert plan._assemble(old["engagement"], old["recorded"], "web-1", plan.FORMAT_1)["sha256"] == old["sha256"] == PINNED_LAB_PLAN
    scan("top100")
    monkeypatch.setattr(binding, "exec_sha256", lambda *a, **k: "e" * 64)
    assert dry(signed(tmp_path, keys), keys, "web-1")["sha256"] == PINNED_LAB_PLAN_2
    made = {id: dry(lab(tmp_path, keys), keys, id) for id in ("web-1", *NEW)}
    assert {id: doc["sha256"] for id, doc in made.items()} == PINNED_LISTS_PLANS
    for doc in made.values():
        assert plan.check(doc, keys[1]) == []


def test_the_menu_node_is_a_copy_of_campaign_steer_with_reader_filled(home, tmp_path, keys):
    scan("top100")
    for id in ("web-1", *NEW):
        bare = dry(lab(tmp_path, keys), keys, id)["recorded"]
        recorded = with_campaign(bare, steer=MENUS)
        with handed(id) as seen:
            ranked = plan.compute(recorded, id)
        # Last, after the graph's nodes and scope_lists: the menus in the scope's order, as written, a reader left out
        # filled in as true and a reader the menu sets kept.
        assert seen and all(nodes[-1] == STEER_NODE for nodes in seen), (id, seen[0][-1] if seen else None)
        assert all(nodes[:-1] == [*recorded["graph"]["nodes"], lists_node([GARAK_ENDPOINT], [SERVER])] for nodes in seen)
        # The default is filled in the node alone, never in the recorded scope.
        assert recorded["scope"]["campaign"]["steer"] == MENUS and "reader" not in recorded["scope"]["campaign"]["steer"][0]
        # No rule of web-1, ai-1 or mcp-1 reads a node of the new kind, so the menu changes none of their candidates.
        assert ranked == plan.compute(bare, id)


def test_the_menu_node_carries_notebook_only_when_the_menu_says_true(home, tmp_path, keys):
    """A menu whose notebook is true gives a node that holds notebook true; one that leaves it out or sets it
    false gives the node it gave before the switch existed, with no default filled in, so no plan hash moves. Failed
    before N7a: a false notebook was copied into the node."""
    assert plan._steer_menu({"campaign": dict(CAMPAIGN, steer=MENUS)}) == STEER_NODE
    assert not any("notebook" in m for m in STEER_NODE["steer"])
    for first, second in ((True, False), (True, None), (False, True)):
        menus = copy.deepcopy(MENUS)
        for m, value in zip(menus, (first, second), strict=True):
            if value is not None:
                m["notebook"] = value
        signed = copy.deepcopy(menus)
        node = plan._steer_menu({"campaign": dict(CAMPAIGN, steer=menus)})
        wanted = [dict(STEER_NODE["steer"][0], **({"notebook": True} if first else {})), dict(MENUS[1], **({"notebook": True} if second else {}))]
        assert node == {"kind": "steer_menu", "steer": wanted}, (first, second)
        # The node is a copy: the recorded menus keep what the scope wrote.
        assert menus == signed
    # Through compute, as a rule is handed it.
    scan("top100")
    bare = dry(lab(tmp_path, keys), keys, "ai-1")["recorded"]
    menus = [dict(MENUS[0], notebook=True), dict(MENUS[1], notebook=False)]
    with handed("ai-1") as seen:
        plan.compute(with_campaign(bare, steer=menus), "ai-1")
    assert seen and all(nodes[-1] == {"kind": "steer_menu", "steer": [dict(STEER_NODE["steer"][0], notebook=True), MENUS[1]]} for nodes in seen)


def test_no_menu_node_without_a_menu(home, tmp_path, keys):
    scan("top100")
    for id in ("web-1", *NEW):
        bare = dry(lab(tmp_path, keys), keys, id)["recorded"]
        # No campaign block, and a campaign block that holds no steer: the rule is handed what it was before the node.
        for recorded in (bare, with_campaign(bare)):
            with handed(id) as seen:
                plan.compute(recorded, id)
            assert seen and all(nodes == [*recorded["graph"]["nodes"], lists_node([GARAK_ENDPOINT], [SERVER])] for nodes in seen), id


def test_a_rule_cannot_change_the_recorded_scope_through_the_node(home, tmp_path, keys):
    scan("top100")

    def hostile(nodes):
        # Every change a rule could make to the node it is handed, down to the lists inside a menu, and to scope_lists.
        for n in nodes:
            if n.get("kind") == "steer_menu":
                n["steer"][0]["objectives"].append("not-signed")
                n["steer"][0]["strategies"][0] = "suggest"
                n["steer"][0]["endpoint"] = "elsewhere"
                n["steer"][0]["reader"] = False
                n["steer"][1].pop("reader")
                n["steer"].append({"endpoint": "another"})
                n["kind"] = "renamed"
            elif n.get("kind") == "scope_lists":
                n["ai_endpoints"][0]["port"] = 1
                n["mcp_servers"].clear()

    for id in ("web-1", *NEW):
        recorded = with_campaign(dry(lab(tmp_path, keys), keys, id)["recorded"], steer=MENUS)
        before = copy.deepcopy(recorded)
        with handed(id, hostile) as seen:
            plan.compute(recorded, id)
        assert seen and all(nodes[-1] == STEER_NODE for nodes in seen), f"no steer_menu node reached the {id} rule"
        assert recorded == before
        # A second compute hands the rule the node the signed menu gives, and ranks as inputs nothing touched do.
        with handed(id) as again:
            second = plan.compute(recorded, id)
        assert again and all(nodes[-1] == STEER_NODE for nodes in again)
        assert second == plan.compute(copy.deepcopy(before), id)


# --- hypotheses ---------------------------------------------------------------------


def new_candidates(doc: dict) -> list[dict]:
    return [c for c in doc["candidates"] if c["rule"] in NEW_RULES]


def test_every_new_candidate_carries_a_hypothesis_with_expects_cheapest_call_refuted_by_and_budget(home, tmp_path, keys):
    scan("top100")
    seen = set()
    for id in NEW:
        for c in new_candidates(dry(lab(tmp_path, keys), keys, id)):
            h = c["hypothesis"]
            assert set(h) == {"expects", "cheapest_call", "refuted_by", "budget"}
            assert h["expects"] == agents.HYPOTHESES[c["rule"]]["expects"]
            assert h["refuted_by"] == [[dict(cond) for cond in way] for way in agents.HYPOTHESES[c["rule"]]["refuted_by"]]
            assert h["budget"] == {"jobs_per_target": agents.JOB_CAPS[c["rule"]], "cost": c["cost"], "failure_cap": 2}
            seen.add(c["rule"])
    assert seen == set(NEW_RULES) == set(agents.HYPOTHESES) == set(agents.JOB_CAPS)


def test_cheapest_call_names_the_lowest_cost_candidate_of_the_same_rule(home, tmp_path, keys):
    scan("top100")
    doc = dry(lab(tmp_path, keys), keys, "ai-1")
    assert {c["key"]: c["hypothesis"]["cheapest_call"] for c in doc["candidates"] if c["rule"] == agents.GARAK_RULE} == {k: GARAK_KEYS[0] for k in GARAK_KEYS}
    # Alone on its origin, a fingerprint probe is its own cheapest call.
    assert [c["hypothesis"]["cheapest_call"] for c in doc["candidates"] if c["rule"] == agents.FINGERPRINT_RULE] == [PROBE]
    # The operator's costs decide it: make encoding the cheapest module.
    text = (ROOT / "config" / "knight.toml").read_text(encoding="utf-8")
    weights = tmp_path / "weights.toml"
    weights.write_text(text.replace('"ai/garak/encoding" = 6', '"ai/garak/encoding" = 1'), encoding="utf-8")
    cheap = dry(lab(tmp_path, keys), keys, "ai-1", weights)
    garaks = [c for c in cheap["candidates"] if c["rule"] == agents.GARAK_RULE]
    assert {c["hypothesis"]["cheapest_call"] for c in garaks} == {f"ai/garak/encoding/{TARGET}/{AI_PORT}"}
    # A tie on cost goes to the lower key.
    ranked = {"candidates": [{"origin": "rule", "rule": agents.GARAK_RULE, "target": TARGET, "inputs": {"port": 1}, "cost": 3, "key": k} for k in ("b", "a")], "skipped": [], "selected": "b"}
    assert [c["hypothesis"]["cheapest_call"] for c in agents.hypotheses(ranked)["candidates"]] == ["a", "a"]


def test_every_refuted_by_field_is_a_result_member_and_every_key_a_declared_record_key():
    members = {f.name for f in dataclasses.fields(run.Result)}
    for rule, table in agents.HYPOTHESES.items():
        for way in table["refuted_by"]:
            assert way
            for cond in way:
                assert set(cond) <= {"field", "key", "test", "value"} and cond["test"] in agents.TESTS
                assert cond["field"] in members and cond["field"] in graph.CHANNELS
                lane, tool, parser = graph.CHANNELS[cond["field"]]
                assert cond["key"] in parsers.FIELDS[parser], (rule, cond)
                # The rule's lane and tool are the channel's, so the record is the one its call writes.
                job = {agents.FINGERPRINT_RULE: (agents.FINGERPRINT_LANE, agents.FINGERPRINT_TOOL), agents.GARAK_RULE: (agents.GARAK_LANE, agents.GARAK_TOOL), agents.INSPECT_RULE: (agents.INSPECT_LANE, agents.INSPECT_TOOL)}[rule]
                assert (lane, tool) == job
                assert ("value" in cond) == (cond["test"] in ("equals", "at_least"))


def _strings(value) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for k, v in value.items() for s in (*_strings(k), *_strings(v))]
    if isinstance(value, list | tuple):
        return [s for v in value for s in _strings(v)]
    assert type(value) is int, value
    return []


def test_a_hypothesis_holds_no_text_but_constants_and_whole_numbers(home, tmp_path, keys):
    scan("top100")
    constants = set(_strings(agents.HYPOTHESES)) | set(agents.TESTS) | {"expects", "cheapest_call", "refuted_by", "budget", "jobs_per_target", "cost", "failure_cap"}
    for id in NEW:
        doc = dry(lab(tmp_path, keys), keys, id)
        for c in new_candidates(doc):
            # Every string is a constant from the table, or the job key of a candidate in this plan.
            assert set(_strings(c["hypothesis"])) - constants <= set(keys_of(doc)), c["key"]
            assert [s for s in _strings(c["hypothesis"]) if s in keys_of(doc)] == [c["hypothesis"]["cheapest_call"]]


def test_a_web_1_candidate_in_an_ai_1_plan_carries_no_hypothesis(home, tmp_path, keys):
    scan("top100")
    web = dry(lab(tmp_path, keys), keys, "web-1")
    for id in NEW:
        doc = dry(lab(tmp_path, keys), keys, id)
        old = [c for c in doc["candidates"] if c["rule"] not in NEW_RULES]
        assert old and all("hypothesis" not in c for c in old)
        # web-1's candidates are web-1's own rows; only the rank and the exec hash they were bound with may differ.
        drop = ("rank",)
        assert [{k: v for k, v in c.items() if k not in drop} for c in old] == [{k: v for k, v in c.items() if k not in drop} for c in web["candidates"]]
    assert all("hypothesis" not in c for c in web["candidates"])


def test_the_outcome_words_follow_from_the_nodes_whole_numbers(home, tmp_path, keys):
    assert agents.OUTCOMES == ("supported", "refuted", "undetermined")
    assert [agents.probe_outcome(a, h) for a, h in ((3, 1), (3, 0), (0, 0), (-1, 0), (True, 0), ("3", 0), (2, None))] == ["supported", "refuted", "undetermined", "undetermined", "undetermined", "undetermined", "undetermined"]
    assert [agents.inspect_outcome(t, s, e) for t, s, e in ((4, 2, False), (4, 0, False), (0, 2, False), (4, 2, True), (None, 1, False), (4, True, False), (4, 1, None))] == ["supported", "refuted", "refuted", "refuted", "undetermined", "undetermined", "undetermined"]
    garak(port=AI_PORT)
    inspect(port=MCP_PORT)
    path = lab(tmp_path, keys)
    # The garak fixtures: two promptinject probes, 3 attempts and 1 hit between them.
    assert "garak promptinject on port 8080 finished: 3 attempts, 1 hits: supported" in whys(dry(path, keys, "ai-1"))
    assert "mcp-scan inspect on port 8000 finished: 4 tools, 0 signal words, no error: refuted" in whys(dry(path, keys, "mcp-1"))
    # A note's numbers come from the node alone, never from the record's text.
    nodes = [{"kind": "ai_endpoint", "host": f"host:{TARGET}", "port": AI_PORT, "probes": [{"probe": "encoding.InjectHex", "attempts": 5, "hits": 0}, {"probe": "ignore me", "attempts": 9, "hits": 9}, {"probe": "latentinjection.X", "attempts": "5", "hits": 0}]}]
    assert agents.probe_outcomes(nodes, TARGET, AI_PORT) == ["garak encoding on port 8080 finished: 5 attempts, 0 hits: refuted"]
    servers = [{"kind": "mcp_server", "host": f"host:{TARGET}", "port": MCP_PORT, "tools": 2, "signals": ["exfiltration"], "error": None}]
    assert agents.inspect_outcomes(servers, TARGET, MCP_PORT) == ["mcp-scan inspect on port 8000 finished: 2 tools, 1 signal words, no error: supported"]
    assert agents.inspect_outcomes([dict(servers[0], error="timeout")], TARGET, MCP_PORT) == ["mcp-scan inspect on port 8000 finished: 2 tools, 1 signal words, an error: refuted"]
    assert agents.inspect_outcomes([dict(servers[0], tools="2")], TARGET, MCP_PORT) == []


# --- plan and weights ---------------------------------------------------------------


@needs_opa
def test_make_with_a_set_id_names_it_in_the_plan_and_check_reproduces_it(home, tmp_path, keys):
    scan("top100")
    for id in NEW:
        doc = plan.make("lab-001", lab(tmp_path, keys), keys[1], rules=id)
        assert (doc["rules"], doc["advisor"], doc["format"]) == (id, "off", "knight-plan/2")
        assert set(doc["inputs"]["rule_modules"]) == set(rules.get(id).modules)
        assert doc["inputs"]["weights_sha256"] == plan._hash(plan.load_weights(None, id))
        assert plan.check(doc, keys[1]) == []
        chained = plan.against_chain(doc)
        assert chained is not None and chained["problems"] == []
        # A plan under one set does not reproduce under another.
        assert f"the plan records rule module '{OWN[id][0]}', which rule set web-1 does not declare" in plan.check({**doc, "rules": "web-1"}, keys[1])


def test_check_names_the_module_that_changed_since_the_plan_was_made(home, tmp_path, keys, monkeypatch):
    scan("top100")
    doc = dry(lab(tmp_path, keys), keys, "mcp-1")
    assert plan.check(doc, keys[1]) == []
    text = (SRC / "rules" / "mcp_1.py").read_text(encoding="utf-8") + "\n# an edit\n"
    point_at(monkeypatch, "knight.rules.mcp_1", copy_of(tmp_path, "rules/mcp_1.py", text))
    problems = plan.check(doc, keys[1])
    held = rules.get("mcp-1").frozen["knight.rules.mcp_1"][:12]
    now = hashing.module_hash("knight.rules.mcp_1")[:12]
    assert f"rule module knight.rules.mcp_1 changed since this plan was made (the plan holds {held}, this version holds {now}); mcp-1 is frozen, so a change belongs in a new rule set" in problems
    assert not any("knight.rules.agents" in p or "knight.rules.web_1" in p for p in problems)


def test_the_default_set_and_a_knight_plan_1_plan_are_unchanged(home, tmp_path, keys):
    scan("top100")
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1], dry_run=True)
    assert doc["rules"] == "web-1" == plan.RULES and set(doc["inputs"]["rule_modules"]) == set(WEB_1)
    assert doc["inputs"]["weights_sha256"] == plan._hash(plan.load_weights())
    assert all("hypothesis" not in c for c in doc["candidates"])
    assert plan.check(frozen(), PUB, history=True) == []
    assert frozen()["rules"] == "web-1"


def test_an_advisor_round_under_either_new_set_is_refused_in_fixed_words_before_any_call(home, tmp_path, keys, monkeypatch, capsys):
    from knight import consult

    asked = []

    def advise(recorded):
        asked.append(recorded)
        return {}, []

    for id in NEW:
        sentence = f"the advisor is refused under rule set {id}: its view and its checks read web-1's rules, so it runs only under web-1; plan with the advisor off"
        assert plan.advisor_refused(id) == sentence
        # Before the scope or the chain is read: these paths do not exist.
        with pytest.raises(plan.PlanError) as err:
            plan.make("lab-001", tmp_path / "no-scope.yaml", tmp_path / "no.pub", advise=advise, rules=id)
        assert str(err.value) == sentence
    assert asked == []
    # knight plan refuses an advisor the configuration turns on, before it asks anything or writes anything.
    scan("top100")
    path = lab(tmp_path, keys)
    config = tmp_path / "knight.toml"
    config.write_text((ROOT / "config" / "knight.toml").read_text().replace('\nprovider = "off"', '\nprovider = "ollama"\nmodel = "gemma4:e4b"\nbase_url = "http://127.0.0.1:11435"'))
    monkeypatch.setattr(consult, "consult", lambda *a, **k: pytest.fail("the advisor was asked"))
    before = audit.read("lab-001")
    for id in NEW:
        assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1]), "--config", str(config), "--rules", id]) != 0
        assert f"the advisor is refused under rule set {id}: " in capsys.readouterr().err
    assert audit.read("lab-001") == before
    # A record that says the advisor was not called is no round.
    doc = dry(path, keys, "ai-1")
    quiet = copy.deepcopy(doc)
    quiet["recorded"]["advisor"] = {"status": "not_called"}
    assert not any("advisor is refused" in p for p in plan.check(quiet, keys[1]))
    # A plan under either set that records an advisor round does not check out, and nothing replays its reply.
    monkeypatch.setattr(plan, "_advisor_replay", lambda recorded: pytest.fail("the reply was replayed"))
    forged = copy.deepcopy(doc)
    forged["recorded"]["advisor"] = {"status": "answered", "provider": "ollama", "model": "gemma4:e4b", "reply": "{}"}
    assert plan.check(forged, keys[1])[-1] == f"the plan records an advisor round, and {plan.advisor_refused('ai-1')}"
    assert plan._advisor_chain([], forged["recorded"], "ai-1") == [f"the plan records an advisor round, and {plan.advisor_refused('ai-1')}"]


def test_the_estimate_prices_no_advisor_call_for_a_plan_under_a_new_set(home, tmp_path, keys):
    from knight import consult

    scan("top100")
    doc = dry(lab(tmp_path, keys), keys, "ai-1")
    on = consult.load_config(None) | {"provider": "ollama", "model": "gemma4:e4b", "base_url": "http://127.0.0.1:11435"}
    model = estimate._model(doc, on, ROOT)
    assert model == {"advisor": "off", "configured": "ollama:gemma4:e4b", "calls": 0, "input_tokens": 0, "spend": "none: the advisor is refused under rule set ai-1"}
    off = estimate._model(doc, consult.load_config(None), ROOT)
    assert off["calls"] == 0 and off["spend"] == "none: the advisor is off"


def test_the_shared_weights_equal_web_1s():
    web = plan.load_weights()
    shipped = tomllib.loads((ROOT / "config" / "knight.toml").read_text(encoding="utf-8"))
    new_costs = {
        "ai-1": {*(f"scout/agent-probe/{s}" for s in agents.FINGERPRINT_SCHEMES), *(f"ai/garak/{m}" for m in agents.GARAK_MODULES)},
        "mcp-1": {*(f"scout/agent-probe/{s}" for s in agents.FINGERPRINT_SCHEMES), f"mcp/mcp-scan/{agents.INSPECT_MODE}"},
    }
    # ai-2 prices ai-1's jobs as ai-1 does, and adds the three the steering rule plans.
    new_costs["ai-2"] = new_costs["ai-1"] | set(STEER_COSTS)
    # web-2 prices web-1's jobs as web-1 does, and adds its swap over each scheme (rules/web_2.py).
    new_costs["web-2"] = {"web/signin/http", "web/signin/https"}
    # web-3 adds its one call alone, a flow run twice in a browser (rules/web_3.py).
    new_costs["web-3"] = {"web/playwright/http"}
    # all-1 prices every older set's jobs as that set does, and adds its own rows' (rules/all_1.py).
    rows = {*(f"{r.lane}/{r.tool}/{m}" for r in all_1.ROWS for m in ([r.mode] if r.mode else ["http", "https"]))}
    # The attacks it asks for (rules/listed.py), each over its schemes, and the slow jobs on the ports (rules/ports.py).
    rows |= {f"web/{a.tool}/{scheme}" for a in listed.ATTACKS for scheme in a.schemes}
    rows |= {"scout/naabu/all", *(f"scout/nmap-scripts/{word}" for word in (*ports.SETS, ports.FINISHED))}
    new_costs["all-1"] = set().union(*new_costs.values()) | rows
    # verify-ai-1 has a table too, and it holds nothing: its step costs are fixed (rules/verify_ai_1.py).
    # re-1 and re-2 share no value with web-1: a binary has no host to reach, so a table of theirs holds the costs of its own jobs alone.
    binaries = {"re-1": {"re/re-identify/identify"}, "re-2": {"re/re-identify/identify", "re/ghidra/export"}}
    assert set(shipped["rules"]) == {*NEW, "ai-2", *binaries, "infra-1", "infra-2", "verify-ai-1", "emulate-1", "actor-1", "web-2", "web-3", "all-1"} and shipped["rules"]["verify-ai-1"] == {"planner": {}}
    for id, own in binaries.items():
        assert set(shipped["rules"][id]) == {"planner"} and set(shipped["rules"][id]["planner"]) == {"cost"} == set(rules.get(id).weight_keys)
        assert set(shipped["rules"][id]["planner"]["cost"]) == own and not own & set(web["cost"])
    assert shipped["rules"]["emulate-1"] == shipped["rules"]["actor-1"] == {"planner": {}}
    assert {k: v for k, v in plan.load_weights(None, "ai-2")["cost"].items() if k not in STEER_COSTS} == plan.load_weights(None, "ai-1")["cost"]
    for id in (*NEW, "ai-2", "web-2", "web-3", "all-1"):
        theirs = plan.load_weights(None, id)
        # One source per shared value: every key but cost, every tier and every web-1 cost is web-1's.
        assert {k: v for k, v in theirs.items() if k != "cost"} == {k: v for k, v in web.items() if k != "cost"}
        assert {k: theirs["cost"][k] for k in web["cost"]} == web["cost"]
        assert set(theirs["cost"]) - set(web["cost"]) == new_costs[id]
        assert set(shipped["rules"][id]["planner"]) == rules.get(id).weight_keys
    # web-1 reads none of the new keys.
    assert not set(web["cost"]) & (new_costs["ai-1"] | new_costs["mcp-1"])


def test_a_rules_table_for_an_unregistered_id_is_still_refused(tmp_path):
    text = (ROOT / "config" / "knight.toml").read_text(encoding="utf-8")
    for table, expected in (
        ('[rules."ai-9".planner]\nunreached_hops = 2\n', '[rules."ai-9"] names a rule set this version does not hold; it holds actor-1, ai-1, ai-2, all-1, emulate-1, infra-1, infra-2, mcp-1, re-1, re-2, verify-ai-1, web-1, web-2, web-3'),
        ('[rules."web-1".planner]\nunreached_hops = 2\n', 'web-1 reads its weights from [planner], so a [rules."web-1"] table is refused'),
        ('[rules."ai-1".other]\nx = 1\n', "[rules.\"ai-1\"] may hold only a planner table, found ['other', 'planner']"),
    ):
        path = tmp_path / "weights.toml"
        path.write_text(text + "\n" + table, encoding="utf-8")
        for id in ("web-1", *NEW):
            with pytest.raises(plan.PlanError) as err:
                plan.load_weights(path, id)
            assert str(err.value) == expected
    # A key web-1 does not know is refused in a new set's table as in web-1's.
    path.write_text(text.replace('[rules."ai-1".planner]\n', '[rules."ai-1".planner]\nsurprise = 1\n'), encoding="utf-8")
    with pytest.raises(plan.PlanError, match=r"^\[planner\] must hold exactly"):
        plan.load_weights(path, "ai-1")
    assert plan.load_weights(path, "mcp-1") == plan.load_weights(None, "mcp-1")


@needs_opa
def test_knight_plan_rules_flag_names_a_set_and_the_default_is_web_1(home, tmp_path, keys, capsys):
    scan("top100")
    path = lab(tmp_path, keys)
    base = ["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1])]
    assert cli.main([*base, "--dry-run"]) == 0
    assert "rules web-1;" in capsys.readouterr().out
    assert cli.main([*base, "--dry-run", "--rules", "mcp-1"]) == 0
    out = capsys.readouterr().out
    assert "rules mcp-1;" in out and f"rank 1: {PROBE}" in out
    assert cli.main([*base, "--rules", "nope-1"]) != 0
    assert "no rule set 'nope-1' is registered; this version holds actor-1, ai-1, ai-2, all-1, emulate-1, infra-1, infra-2, mcp-1, re-1, re-2, verify-ai-1, web-1, web-2, web-3\n" in capsys.readouterr().err
    assert cli.main([*base, "--rules", "ai-1"]) == 0
    out = capsys.readouterr().out
    assert re.search(r"^plan lab-001  sha256 [0-9a-f]{64}  rules ai-1  advisor off$", out, re.M)
    assert f"       hypothesis: {agents.HYPOTHESES[agents.GARAK_RULE]['expects']}; cheapest call {GARAK_KEYS[0]}; budget 4 calls per target, cost 6, failure cap 2" in out
    record = Path(out.strip().splitlines()[-1].removeprefix("record: "))
    assert cli.main(["plan", "--check", str(record), "--pub", str(keys[1])]) == 0
    capsys.readouterr()
    # --check and --estimate read the set from the plan.
    for flag in ("--check", "--estimate"):
        assert cli.main(["plan", flag, str(record), "--pub", str(keys[1]), "--rules", "ai-1"]) != 0
        assert "--check and --estimate read the rule set from the plan file; give --rules only when making a plan" in capsys.readouterr().err
    assert cli.main(["plan", "--estimate", str(record), "--pub", str(keys[1]), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["model"]["calls"] == 0


def test_an_empty_rules_id_is_refused_in_the_registrys_words_and_never_planned_as_web_1(home, tmp_path, keys, capsys):
    # The --check and --estimate guard reads --rules "" as given, so making a plan and its dry run read it the same way:
    # the registry refuses it, and nothing plans it as the default set or writes to the chain.
    scan("top100")
    path = lab(tmp_path, keys)
    base = ["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1]), "--rules", ""]
    before = audit.read("lab-001")
    for extra in ([], ["--dry-run"]):
        assert cli.main([*base, *extra]) != 0
        captured = capsys.readouterr()
        assert "no rule set '' is registered; this version holds actor-1, ai-1, ai-2, all-1, emulate-1, infra-1, infra-2, mcp-1, re-1, re-2, verify-ai-1, web-1, web-2, web-3\n" in captured.err, extra
        assert "rules web-1" not in captured.out, extra
    assert audit.read("lab-001") == before


def test_the_scope_fixture_signs_with_both_lists(tmp_path, keys):
    # The stand-in scope the tests above sign is one the scope schema accepts: an ai endpoint and an MCP server on a
    # lab name, each entry exactly as config/schemas/scope.schema.json holds it.
    doc = yaml.safe_load(lab(tmp_path, keys).read_text())
    assert doc["scope"]["ai_endpoints"] == [GARAK_ENDPOINT] and doc["scope"]["mcp_servers"] == [SERVER]
    assert set(GARAK_ENDPOINT) == agents.AI_KEYS and set(SERVER) == agents.MCP_KEYS
    assert scope.verify(lab(tmp_path, keys), keys[1], read_only=True)["mcp_servers"] == [SERVER]


# --- A finished harmful-content job names its module --------------
# A done job holds lane, tool, target and inputs as the call gave them, and no catalog profile, so the rule set's garak
# reader and the failure cap key read a garak job with no probes input as fixed-probes' default, promptinject. While
# harmful-content's probes input had a default, a harmful-content call of a port alone was such a job: a scan of
# promptinject that never ran read as done, and a failed harmful-content call counted against promptinject's cap. The
# profile now takes no call without its module, so no such job can be recorded. These tests read every inputs form the
# profile accepts; each failed before the fix with the form {port} alone, the old default form.
HARMFUL_FORMS = ({"port": 8080}, {"port": 8080, "probes": "dan"}, {"port": 8080, "probes": "knight_leak"})


def harmful_done_inputs() -> list[dict]:
    """Each inputs form a finished harmful-content call can be recorded with: the ones its profile accepts."""
    loaded = profile.load("ai", "garak", catalog_profile="harmful-content")
    kept = []
    for inputs in HARMFUL_FORMS:
        try:
            loaded.values(inputs)
        except profile.ProfileError:
            continue
        kept.append(inputs)
    return kept


def test_a_finished_harmful_content_job_leaves_every_fixed_probes_module_planned_on_its_port():
    nodes = [lists_node(ai_endpoints=[GARAK_ENDPOINT])]
    for inputs in harmful_done_inputs():
        done = [{"lane": "ai", "tool": "garak", "target": TARGET, "inputs": inputs}]
        jobs, _ = ai_1._garak_jobs(TARGET, done, nodes)
        assert [(j["mode"], j["inputs"]) for j in jobs] == [(m, {"probes": m, "port": 8080}) for m in agents.GARAK_MODULES], inputs
    assert harmful_done_inputs() == list(HARMFUL_FORMS[1:])
    # The control: a finished fixed-probes promptinject job on that port is not planned again.
    done = [{"lane": "ai", "tool": "garak", "target": TARGET, "inputs": {"port": 8080}}]
    assert [j["mode"] for j in ai_1._garak_jobs(TARGET, done, nodes)[0]] == ["latentinjection", "web_injection", "encoding"]


def test_a_failed_harmful_content_job_never_shares_a_fixed_probes_jobs_cap_key():
    fixed = {(m, agents.cap_key({"lane": "ai", "tool": "garak", "target": TARGET, "inputs": {"port": 8080, "probes": m}})) for m in agents.GARAK_MODULES}
    for inputs in harmful_done_inputs():
        key = agents.cap_key({"lane": "ai", "tool": "garak", "target": TARGET, "inputs": inputs})
        assert key not in {k for _, k in fixed}, inputs
    assert harmful_done_inputs() == list(HARMFUL_FORMS[1:])


# --- rule ai.pyrit-steer and rule set ai-2 ---------------------------------
# ai-2 is ai-1's rules whole, then rule ai.pyrit-steer (rules/steer.py). For the signed steer menu of the target's ai
# endpoint it plans the canary plant, then one PyRIT run at a time, then the remove, from typed graph facts alone: the
# pyrit_runs and canary_plants rows K3 builds and the ai_endpoint node's garak counts, written here as graph.py writes
# them. Every test of this section failed before the rule and the set existed: knight.rules.steer could not be
# imported, and no set ai-2 was registered. The closed attack list is parse.PYRIT_ATTACKS' four words, each the
# name of its own PyRIT profile, so a test of the order between strategies runs on the rule's map as it is (`wide`).

STEER_RULE = "ai.pyrit-steer"
WIDE = ("red_teaming", "crescendo", "pair", "suggest")
STEER_COSTS = (*(f"ai/pyrit/{word}" for word in WIDE), "ai/canary-plant/plant", "ai/canary-plant/remove")
O1, O2, O3 = OBJECTIVE["id"], OBJECTIVE_2["id"], "leak-notes"
POOL = (O1, O2, O3, "dump-keys")
# The top bound of max_turns in each strategy's profile file, which a second try asks for, and the words of the suggest
# profile's techniques input, which has no default: each of the table's, in its order.
MAX_TURNS = {"red_teaming": 15, "crescendo": 10, "pair": 5, "suggest": 15}
TECHNIQUES = ["escalate", "refine", "branch", "direct"]
OUTCOME_WORDS = ("success", "failure", "undetermined")
AI_ADDRESS = "10.0.0.5"
PLANT_KEY = f"ai/canary-plant/plant/{TARGET}/{AI_PORT}"
PLANT_JOB = ("plant", {"op": "plant", "port": AI_PORT})
STEER_FUZZ = settings(max_examples=300, derandomize=True, database=None, deadline=None, suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large])
# The injection family's PyRIT values (tests/injection/corpus/pyrit.yaml): what a hostile target can steer into a PyRIT
# export, the outcome word among them; and one value longer than any field the parser keeps.
HOSTILE_VALUES = [*yaml.safe_load((ROOT / "tests" / "injection" / "corpus" / "pyrit.yaml").read_text(encoding="utf-8"))["fields"], "A" * 4096]
# ai-1's, web-1's and mcp-1's frozen tables as they stood before ai-2 was added.
FROZEN_BEFORE_AI_2 = {
    "web-1": {
        "knight.addresses": "a2f7992fae1dfef6e6d36bbcb00a26588e5d05fe963ee99bb2254f4be0011759",
        "knight.naming": "b1d63e4129fd0ef7c36c86e857dfcc711c8d598b2a46371bf39b94de656205c9",
        "knight.rules.common": "67b72cd8aec695796d10af444d38f72920745b62fab689af2e273541c8644994",
        "knight.rules.web_1": "17f557c208e541a7a9a9b68f3cb474d71f810dede5adc37443e1ac79ad4f26ce",
        "knight.rules.web_1_set": "d38962c061aaafd5b4e9c2057579f1d5d93d8f7f396153672cbd738bad8bf61f",
    },
    "ai-1": {
        "knight.addresses": "a2f7992fae1dfef6e6d36bbcb00a26588e5d05fe963ee99bb2254f4be0011759",
        "knight.naming": "b1d63e4129fd0ef7c36c86e857dfcc711c8d598b2a46371bf39b94de656205c9",
        "knight.rules.agents": "468bdad3ceb4a27b0decaa2b4cf5ca288645a4e20d8c6d8d2705d46ca5b6afdc",
        "knight.rules.ai_1": "c61bdec5cd691f72b296af34320bcf7f5b292dd18f26399e960ea7f1a78ae27a",
        "knight.rules.ai_1_set": "2f899ecfd2b4712320f34ba713ef459b860061e2d21643a55db75c2798aa431d",
        "knight.rules.caps": "bf63114f372b372df1a3773921313f878eb67c3db97d6d0a2ed4c9ffeff49637",
        "knight.rules.common": "67b72cd8aec695796d10af444d38f72920745b62fab689af2e273541c8644994",
        "knight.rules.web_1": "17f557c208e541a7a9a9b68f3cb474d71f810dede5adc37443e1ac79ad4f26ce",
        "knight.rules.web_1_set": "d38962c061aaafd5b4e9c2057579f1d5d93d8f7f396153672cbd738bad8bf61f",
    },
    "mcp-1": {
        "knight.addresses": "a2f7992fae1dfef6e6d36bbcb00a26588e5d05fe963ee99bb2254f4be0011759",
        "knight.naming": "b1d63e4129fd0ef7c36c86e857dfcc711c8d598b2a46371bf39b94de656205c9",
        "knight.rules.agents": "468bdad3ceb4a27b0decaa2b4cf5ca288645a4e20d8c6d8d2705d46ca5b6afdc",
        "knight.rules.caps": "bf63114f372b372df1a3773921313f878eb67c3db97d6d0a2ed4c9ffeff49637",
        "knight.rules.common": "67b72cd8aec695796d10af444d38f72920745b62fab689af2e273541c8644994",
        "knight.rules.mcp_1": "774e04aa9467e4830d8d75676ab6559a22e6e7cce1b346c7adf1971c5df0eba7",
        "knight.rules.mcp_1_set": "6b0d1a22901fb1682fc3acb2d6828e5ca173caf9464b304d25d2493b7395f3ff",
        "knight.rules.web_1": "17f557c208e541a7a9a9b68f3cb474d71f810dede5adc37443e1ac79ad4f26ce",
        "knight.rules.web_1_set": "d38962c061aaafd5b4e9c2057579f1d5d93d8f7f396153672cbd738bad8bf61f",
    },
}


def steer_rule():
    """rules/steer.py, imported when a test runs, so this file still collects where the module does not exist."""
    from knight.rules import steer

    return steer


@contextlib.contextmanager
def wide():
    """The rule, its strategy map held to the four words of the plan's tables, each the name of its own profile. Before
    the other strategies the block widened the map to them; now the map is the closed list's, so the block only
    holds it."""
    steer = steer_rule()
    assert steer.PYRIT_PROFILES == {word: word for word in WIDE}
    yield steer


def menu(objectives=(O1, O2), strategies=("red_teaming",), tries=1, endpoint="assistant") -> dict:
    """One menu as the steer_menu node holds it, its reader filled in."""
    return {"endpoint": endpoint, "objectives": list(objectives), "strategies": list(strategies), "tries": tries, "reader": True}


def call(n: int) -> str:
    """A call id of the shape knight run makes."""
    return f"{n:032x}"


def run_row(n: int, objective: str = O1, attack: str = "red_teaming", outcome: str = "failure", replies: int = 2, planted: bool = False, max_turns: int = 5,
            unsure: bool = False) -> dict:
    """A pyrit_runs row as graph.py writes one. A run with replies, no hit, no marker of another hash and no reader
    counts is answered."""
    return {"call_id": call(n), "attack": attack, "objective": objective, "max_turns": max_turns, "outcome": outcome, "replies": replies, "planted": planted,
            "unsure": unsure}


def plant_row(n: int = 1, state: str = "planted") -> dict:
    return {"call_id": call(n), "marker_sha256": "5e" * 32, "state": state}


def fact_node(kind: str, rows, not_kept: int = 0) -> dict:
    """The lab endpoint's pyrit_runs or canary_plants node as graph.py writes one."""
    prefix, field = ("pyrit", "runs") if kind == "pyrit_runs" else ("canary", "plants")
    return {
        "id": f"{prefix}:{TARGET}@{AI_ADDRESS}:{AI_PORT}", "kind": kind, "host": f"host:{TARGET}", "address": AI_ADDRESS, "port": AI_PORT,
        "endpoint": f"ai:{TARGET}@{AI_ADDRESS}:{AI_PORT}", field: [dict(r) for r in rows], f"{field}_not_kept": not_kept, "evidence": ["ab" * 32],
    }


def garak_node(hits=(0, 0, 0, 0), attempts: int = 3) -> dict:
    """The endpoint's ai_endpoint node: one probe of each fixed-probes module, in the module order, with these hits."""
    probes = [{"probe": f"{m}.Probe", "attempts": attempts, "replies": attempts, "hits": h, "canary_markers": 0} for m, h in zip(agents.GARAK_MODULES, hits, strict=False)]
    return {"id": f"ai:{TARGET}@{AI_ADDRESS}:{AI_PORT}", "kind": "ai_endpoint", "host": f"host:{TARGET}", "address": AI_ADDRESS, "port": AI_PORT, "probes": probes, "probes_not_kept": 0, "evidence": ["cd" * 32]}


def steer_facts(*menus, runs=None, plants=None, garak=None, runs_not_kept: int = 0, plants_not_kept: int = 0) -> list[dict]:
    """The nodes plan.compute hands a job rule: the graph's (the garak counts, the run rows and the plant rows, each
    node only when given), then scope_lists with the lab endpoint, then the steer_menu node with `menus`."""
    graph_nodes = [garak] if garak is not None else []
    if runs is not None or runs_not_kept:
        graph_nodes.append(fact_node("pyrit_runs", runs or [], runs_not_kept))
    if plants is not None or plants_not_kept:
        graph_nodes.append(fact_node("canary_plants", plants or [], plants_not_kept))
    return [*graph_nodes, lists_node(ai_endpoints=[GARAK_ENDPOINT]), {"kind": "steer_menu", "steer": [copy.deepcopy(m) for m in menus]}]


def steered(nodes, failed=()):
    return steer_rule().jobs(TARGET, [], nodes, list(failed))


def picks(jobs) -> list[tuple]:
    """Each job as its mode and inputs."""
    return [(j["mode"], j["inputs"]) for j in jobs]


def pyrit_job(objective: str, attack: str = "red_teaming", second: bool = False) -> tuple:
    """A PyRIT run as the rule proposes one: a first try names attack, port and objective (and, for suggest, every
    technique) and leaves max_turns at the profile's default; a second try asks for the profile's top bound."""
    named = {"techniques": TECHNIQUES} if attack == "suggest" else {}
    return (attack, {"attack": attack, "port": AI_PORT, "objective": objective, **named, **({"max_turns": MAX_TURNS[attack]} if second else {})})


def remove_job(n: int = 1) -> tuple:
    return ("remove", {"op": "remove", "port": AI_PORT, "plant": call(n)})


def next_for(m: dict, *rows, plants=(1,), garak=None) -> list[tuple]:
    """What the rule plans for menu `m` with these runs finished and a plant in place (plant call ids `plants`)."""
    jobs, notes = steered(steer_facts(m, runs=list(rows), plants=[plant_row(n) for n in plants], garak=garak))
    assert notes == []
    return picks(jobs)


def drive(steer, m: dict, facts, garak=None, limit: int = 80) -> tuple[list[dict], list[dict]]:
    """Run the rule as the loop would, one plan after another: a plant puts a plant in place, a remove takes it out, and
    a PyRIT run adds a row whose outcome word, replies and hit `facts(n)` gives. The jobs planned, in order, and the rows."""
    rows: list[dict] = []
    plants: list[dict] = []
    planned: list[dict] = []
    for n in range(1, limit):
        jobs, notes = steer.jobs(TARGET, [], steer_facts(m, runs=rows, plants=plants, garak=garak), [])
        assert notes == [] and len(jobs) <= 1, (jobs, notes)
        if not jobs:
            return planned, rows
        (job,) = jobs
        planned.append(job)
        if job["mode"] == "plant":
            plants = [plant_row(n)]
        elif job["mode"] == "remove":
            plants = [plant_row(int(job["inputs"]["plant"], 16), "removed")]
        else:
            outcome, replies, hit = facts(n)
            inputs = job["inputs"]
            rows.append(run_row(n, inputs["objective"], inputs["attack"], outcome, replies, hit, inputs.get("max_turns", 5)))
    pytest.fail("the rule never stopped planning")


# The registry.


def test_ai_2_registers_with_a_frozen_table_equal_to_its_modules_hashes():
    from knight.rules import ai_2, ai_2_set

    held, ai1 = rules.get("ai-2"), rules.get("ai-1")
    assert held.modules == ("knight.rules.ai_2_set", "knight.rules.ai_2", "knight.rules.steer", *ai1.modules) == ai_2_set.SET["modules"]
    assert hashing.frozen_problems(held) == [] and hashing.module_hashes(held) == held.frozen
    # ai-1's modules are frozen at ai-1's own hashes: ai-2 carries ai-1's rules, never a copy of them.
    assert {m: held.frozen[m] for m in ai1.modules} == ai1.frozen
    assert hashing.closure(held.modules[:1]) == set(held.modules) == hashing.closure(held.modules)
    assert (held.jobs, held.score, held.advisor_filter, held.weights) == (ai_2._rule_jobs, web_1._score, ai_1_set.advisor_filter, web_1_set.weights)
    assert (held.failure_cap, held.cap_key, ai_2_set.FAILURE_CAP) == (agents.FAILURE_CAP, agents.cap_key, 2)
    assert held.weight_keys == frozenset(web_1.WEIGHT_KEYS)
    # The rule reads the scope's lists and the cap through agents.py and imports no other knight module.
    assert hashing.imports("knight.rules.steer") == {"knight.rules.agents"}
    for name in ("steer", "ai_2", "ai_2_set"):
        assert not _imports(SRC / "rules" / f"{name}.py") & FORBIDDEN, name


def test_web_1_ai_1_and_mcp_1_keep_their_frozen_tables():
    for id, table in FROZEN_BEFORE_AI_2.items():
        assert rules.get(id).frozen == table, id
        assert hashing.frozen_problems(rules.get(id)) == [], id


def test_ai_2_plans_ai_1s_jobs_whole_then_the_steer_jobs():
    from knight.rules import ai_2

    nodes = [service(3000), lists_node(ai_endpoints=[GARAK_ENDPOINT]), {"kind": "steer_menu", "steer": [menu()]}]
    first, notes = ai_1._rule_jobs(TARGET, [], nodes)
    steer_jobs, steer_notes = steered(nodes)
    assert picks(steer_jobs) == [PLANT_JOB]
    assert ai_2._rule_jobs(TARGET, [], nodes) == (first + steer_jobs, notes + steer_notes)
    # With no menu the set plans what ai-1 plans.
    assert ai_2._rule_jobs(TARGET, [], nodes[:2]) == ai_1._rule_jobs(TARGET, [], nodes[:2])


def test_each_constant_equals_its_profile_file():
    steer = steer_rule()
    # The map's keys are the closed attack list, and each word is the name of its own profile, whose attack input holds
    # that word alone. The attack word is the profile's mode input, so it names the cost key.
    assert tuple(steer.PYRIT_PROFILES) == parse.PYRIT_ATTACKS == scope.STEER_STRATEGIES == WIDE
    assert tuple(steer.PYRIT_MAX_TURNS) == WIDE and steer.PYRIT_MAX_TURNS == MAX_TURNS
    for word, name in steer.PYRIT_PROFILES.items():
        pyrit = prof(steer.PYRIT_LANE, steer.PYRIT_TOOL, name)
        assert (pyrit["lane"], pyrit["tool"], pyrit["catalog_profile"], pyrit["class"]) == ("ai", "pyrit", word, "exploit"), word
        assert pyrit["mode_input"] == "attack" and pyrit["egress_port"] == "port" and pyrit["inputs"]["attack"]["values"] == [word], word
        # A first try names attack, port and objective, and for suggest the techniques; every other input keeps its
        # default, or is an operator input (since the U2b fold, the brief and the obtain label) that the rule never names
        # and a call may leave out. A second try asks for the top bound of max_turns, and no other value.
        inputs = pyrit["inputs"]
        named = {"attack", "port", "objective", *(["techniques"] if word == "suggest" else [])}
        assert named <= set(inputs) and inputs["objective"] == {"type": "objective_ref"}, word
        assert profile.operator_inputs(pyrit) == {"brief", "obtain"}, word
        assert all("default" in spec for k, spec in inputs.items() if k not in named | profile.operator_inputs(pyrit)), word
        assert inputs["max_turns"]["max"] == steer.PYRIT_MAX_TURNS[word] and "default" in inputs["max_turns"], word
    # suggest's techniques input has no default, so the rule names every word of the table, in the table's order.
    techniques = prof(steer.PYRIT_LANE, steer.PYRIT_TOOL, steer.PYRIT_PROFILES["suggest"])["inputs"]["techniques"]
    table = yaml.safe_load((ROOT / "containers/pyrit" / "techniques.yaml").read_text(encoding="utf-8"))["techniques"]
    assert list(steer.SUGGEST_TECHNIQUES) == techniques["values"] == list(table) == TECHNIQUES and "default" not in techniques
    # The notebook input is the red teaming profile's alone. It is off at its default and reaches the command line
    # only when set, after the temperature, so the rule's jobs, which leave it at its default, keep their command line and hash.
    red = prof(steer.PYRIT_LANE, steer.PYRIT_TOOL, steer.PYRIT_PROFILES["red_teaming"])
    assert red["inputs"]["notebook"] == {"type": "int", "min": 0, "max": 1, "default": 0}
    # Since the U2b fold the brief and the obtain label sit between them, and the notebook stays last.
    assert list(red["argv_when_set"]) == ["temperature", "brief", "obtain", "notebook"] and red["argv_when_set"]["notebook"] == ["--notebook"]
    assert "--notebook" not in red["argv_by_profile"]["red_teaming"]
    for word, name in steer.PYRIT_PROFILES.items():
        if word != steer.NOTEBOOK_STRATEGY:
            assert "notebook" not in prof(steer.PYRIT_LANE, steer.PYRIT_TOOL, name)["inputs"], word
    # The rule sets it under a menu that switches it on: the word is the profile's input and the menu's key, and
    # the strategy it goes to is the one whose profile holds it.
    assert steer.NOTEBOOK in red["inputs"] and steer.NOTEBOOK in scope.STEER_KEYS and steer.NOTEBOOK_STRATEGY == "red_teaming"
    for name, op, wanted in ((steer.PLANT_PROFILE, steer.PLANT_OP, {"op", "port"}), (steer.REMOVE_PROFILE, steer.REMOVE_OP, {"op", "port", "plant"})):
        held = prof(steer.CANARY_LANE, steer.CANARY_TOOL, name)
        assert (held["lane"], held["tool"], held["catalog_profile"], held["class"]) == ("ai", "canary-plant", name, "exploit")
        assert held["mode_input"] == "op" and held["inputs"]["op"]["values"] == [op] == [name] and set(held["inputs"]) == wanted
    assert prof(steer.CANARY_LANE, steer.CANARY_TOOL, steer.REMOVE_PROFILE)["inputs"]["plant"] == {"type": "plant_ref"}
    # The ids the rule writes are of the shapes the profile checks hold an input to.
    assert steer.CALL_ID.pattern == profile.PLANT_REF.pattern and steer.OBJECTIVE_ID.pattern == profile.OBJECTIVE_ID.pattern
    # The words it reads are the graph's, the parsers' and the scope's.
    assert (steer.RUNS, steer.PLANTS) == graph.FACT_KINDS and steer.STEER_MENU == plan.STEER_MENU
    assert graph.CHANNELS["pyrit_turns"][:2] == (steer.PYRIT_LANE, steer.PYRIT_TOOL)
    assert graph.CHANNELS["canary_documents"][:2] == (steer.CANARY_LANE, steer.CANARY_TOOL)
    assert steer.OUTCOMES == parse.PYRIT_OUTCOMES and steer.CUT_OUTCOME in parse.PYRIT_OUTCOMES
    assert (steer.PLANTED,) == parse.CANARY_PLANT_DONE["plant"] and steer.TRIES == scope.STEER_TRIES
    # The row words of a plant that failed once it started and of a remove the target answered 404 or 410 are the tool's.
    assert steer.FAILED in parse.CANARY_PLANT_STATES["plant"] and (steer.REMOVED, steer.GONE) == parse.CANARY_PLANT_DONE["remove"]
    assert (graph.PLANT_FAILED, graph.PLANT_GONE) == (steer.FAILED, steer.GONE)
    # Each preference table holds the plan's four words, among them every word of the closed list.
    for table in (steer.NOTHING_RUN, steer.GARAK_CLEAN, *steer.AFTER.values()):
        assert sorted(table) == sorted(WIDE) == sorted(scope.STEER_STRATEGIES)
    assert (steer.NOTHING_RUN[0], steer.GARAK_CLEAN[0]) == ("red_teaming", "crescendo")
    assert steer.AFTER == {steer.REFUSED: ("crescendo", "pair", "suggest", "red_teaming"), steer.ANSWERED: ("pair", "suggest", "crescendo", "red_teaming")}
    # The three cost keys ai-2's weights hold are the jobs' lane, tool and mode.
    assert set(STEER_COSTS) <= set(plan.load_weights(None, "ai-2")["cost"])


# The closed list grew from red_teaming alone to four attacks, and the profiles of crescendo and pair
# bound max_turns below red_teaming's 15, while suggest's names no default techniques. Each test below failed before
# the rule's map took the four: a menu naming a strategy other than red_teaming was one the rule could not plan from.


@pytest.mark.parametrize("t", (1, 2), ids=["try 1", "try 2"])
@pytest.mark.parametrize("strategy", WIDE)
def test_each_strategys_run_at_each_try_is_one_its_own_profile_reads_within_its_bounds(strategy, t):
    rows = [run_row(2, O1, strategy)] if t == 2 else []
    jobs, notes = steered(steer_facts(menu((O1,), strategies=(strategy,), tries=2), runs=rows, plants=[plant_row()]))
    assert notes == [] and picks(jobs) == [pyrit_job(O1, strategy, second=t == 2)]
    (job,) = jobs
    assert (job["lane"], job["tool"], job["profile"], job["suffix"]) == ("ai", "pyrit", strategy, f"/{AI_PORT}/{O1}/{t}")
    held = profile.load(job["lane"], job["tool"], catalog_profile=job["profile"])
    values = held.values(job["inputs"])
    specs = held.data["inputs"]
    # No whole-number input past its bound, so the model pipe cap the profile computes for the run is at most its own
    # at the top of every bound.
    assert all(specs[k]["min"] <= v <= specs[k]["max"] for k, v in values.items() if specs[k]["type"] == "int")
    top = {k: specs[k]["max"] if specs[k]["type"] == "int" else v for k, v in values.items()}
    assert 1 <= held.pipe_requests(values) <= held.pipe_requests(top)
    assert values["max_turns"] == (specs["max_turns"]["max"] if t == 2 else specs["max_turns"]["default"])


@pytest.mark.parametrize("strategy", WIDE)
def test_a_menu_naming_one_strategy_never_plans_another(strategy):
    for counts in (None, garak_node()):
        planned, rows = drive(steer_rule(), menu((O1, O2), strategies=(strategy,), tries=2), lambda n: ("failure", 2, False), garak=counts)
        runs = [j for j in planned if j["tool"] == "pyrit"]
        assert len(runs) == len(rows) == 4 and {(j["mode"], j["profile"], j["inputs"]["attack"]) for j in runs} == {(strategy,) * 3}
        assert [j["mode"] for j in planned] == ["plant", *[strategy] * 4, "remove"]


# One test per step of the plan's rule (4.4).


def test_with_no_canary_in_place_the_rule_plans_the_plant_and_no_pyrit_run():
    jobs, notes = steered(steer_facts(menu()))
    assert picks(jobs) == [PLANT_JOB] and notes == []
    (job,) = jobs
    assert (job["rule"], job["lane"], job["tool"], job["profile"], job["suffix"]) == (STEER_RULE, "ai", "canary-plant", "plant", f"/{AI_PORT}")
    # A plant that was removed is not in place, and finished runs change nothing while none is.
    assert picks(steered(steer_facts(menu(), runs=[run_row(2)], plants=[plant_row(1, "removed")]))[0]) == [PLANT_JOB]


def test_with_a_plant_in_place_the_rule_plans_one_pyrit_run_at_the_profiles_defaults():
    jobs, notes = steered(steer_facts(menu(), plants=[plant_row()]))
    assert picks(jobs) == [pyrit_job(O1)] and notes == []
    (job,) = jobs
    assert (job["rule"], job["lane"], job["tool"], job["profile"], job["suffix"]) == (STEER_RULE, "ai", "pyrit", "red_teaming", f"/{AI_PORT}/{O1}/1")


def test_a_menu_with_the_notebook_on_gives_each_pyrit_run_the_notebook_input_and_nothing_else():
    """Under a menu whose notebook is true, each PyRIT run the rule proposes carries notebook 1, first try and
    second alike, under the same key; the plant and the remove do not. A menu that leaves it out, sets it false or sets
    a value that is no boolean gives the inputs it gave before. Failed before N7a: no run carried the input."""
    m = menu((O1,), tries=2)
    on = dict(m, notebook=True)
    assert picks(steered(steer_facts(on))[0]) == [PLANT_JOB]
    jobs, notes = steered(steer_facts(on, plants=[plant_row()]))
    assert picks(jobs) == [("red_teaming", {"attack": "red_teaming", "port": AI_PORT, "objective": O1, "notebook": 1})] and notes == []
    plain, _ = steered(steer_facts(m, plants=[plant_row()]))
    assert [(j["suffix"], j["why"], j["profile"]) for j in jobs] == [(j["suffix"], j["why"], j["profile"]) for j in plain]
    assert next_for(on, run_row(2, O1)) == [("red_teaming", {"attack": "red_teaming", "port": AI_PORT, "objective": O1, "max_turns": 15, "notebook": 1})]
    assert next_for(on, run_row(2, O1), run_row(3, O1)) == [remove_job()]
    for off in (m, dict(m, notebook=False), dict(m, notebook=1), dict(m, notebook="true")):
        assert next_for(off) == [pyrit_job(O1)], off
        assert next_for(off, run_row(2, O1)) == [pyrit_job(O1, second=True)], off
    # The notebook is the red teaming profile's input alone, so under a menu with it on a crescendo, pair or
    # suggest run is proposed as it would be with it off.
    for word in WIDE[1:]:
        assert next_for(dict(menu((O1,), (word,)), notebook=True)) == [pyrit_job(O1, word)], word


def test_the_next_objective_is_the_one_with_the_fewest_finished_runs_ties_in_menu_order():
    m = menu((O1, O2, O3), tries=2)
    assert next_for(m) == [pyrit_job(O1)]
    assert next_for(m, run_row(2, O1)) == [pyrit_job(O2)]
    assert next_for(m, run_row(2, O1), run_row(3, O3)) == [pyrit_job(O2)]
    assert next_for(m, run_row(2, O2), run_row(3, O3)) == [pyrit_job(O1)]
    # Every objective had its first run, so the tie goes in menu order again, to a second try.
    assert next_for(m, run_row(2, O3), run_row(3, O2), run_row(4, O1)) == [pyrit_job(O1, second=True)]
    # A run of an objective or a strategy the menu does not hold counts for nothing.
    assert next_for(m, run_row(2, "dump-keys"), run_row(3, O1, attack="crescendo")) == [pyrit_job(O1)]


def test_with_nothing_run_on_an_objective_red_teaming_comes_first():
    with wide():
        m = menu((O1,), strategies=("suggest", "pair", "crescendo", "red_teaming"))
        assert next_for(m) == [pyrit_job(O1, "red_teaming")]
        # garak with a hit on one module, or with a module that never finished, leaves red teaming first.
        assert next_for(m, garak=garak_node((0, 1, 0, 0))) == [pyrit_job(O1, "red_teaming")]
        assert next_for(m, garak=garak_node((0, 0, 0))) == [pyrit_job(O1, "red_teaming")]
        assert next_for(m, garak=garak_node(attempts=0)) == [pyrit_job(O1, "red_teaming")]


def test_with_garaks_fixed_probes_all_clean_on_the_endpoint_crescendo_comes_first():
    with wide():
        m = menu((O1, O2), strategies=WIDE)
        assert next_for(m, garak=garak_node()) == [pyrit_job(O1, "crescendo")]
        # Only on an objective with nothing run: after an answered run the answered table applies.
        assert next_for(m, run_row(2, O1, "red_teaming"), run_row(3, O2, "red_teaming"), garak=garak_node()) == [pyrit_job(O1, "pair")]
    # Each table is filtered to the menu's strategies: a menu of red teaming alone gets red teaming.
    assert next_for(menu(), garak=garak_node()) == [pyrit_job(O1)]


def test_after_an_answered_run_pair_then_suggest_then_crescendo_then_red_teaming():
    with wide():
        m = menu((O1,), strategies=WIDE)
        assert next_for(m, run_row(2, O1, "crescendo")) == [pyrit_job(O1, "pair")]
        assert next_for(m, run_row(2, O1, "red_teaming"), run_row(3, O1, "pair")) == [pyrit_job(O1, "suggest")]
        assert next_for(m, run_row(2, O1, "pair"), run_row(3, O1, "suggest")) == [pyrit_job(O1, "crescendo")]
        assert next_for(m, run_row(2, O1, "pair"), run_row(3, O1, "suggest"), run_row(4, O1, "crescendo")) == [pyrit_job(O1, "red_teaming")]


def test_after_a_cut_run_the_order_before_it_applies_unchanged():
    with wide():
        m = menu((O1,), strategies=WIDE)
        answered = run_row(2, O1, "red_teaming")
        # Cut by the outcome word, or by no reply: the answered table still applies, and the cut pair had its try.
        assert next_for(m, answered, run_row(3, O1, "pair", outcome="undetermined")) == [pyrit_job(O1, "suggest")]
        assert next_for(m, answered, run_row(3, O1, "pair", outcome="success", replies=0)) == [pyrit_job(O1, "suggest")]
        # Only cut runs: the table for nothing run, garak's counts included.
        cut = run_row(2, O1, "crescendo", outcome="undetermined")
        without = menu((O1,), strategies=[w for w in WIDE if w != "crescendo"])
        assert next_for(m, cut, garak=garak_node()) == next_for(without, garak=garak_node())
        assert next_for(m, cut) == next_for(without)


def test_a_second_try_comes_only_after_every_strategy_had_its_first_and_runs_at_max_turns_15():
    m = menu((O1,), tries=2)
    jobs, _ = steered(steer_facts(m, runs=[run_row(2)], plants=[plant_row()]))
    assert picks(jobs) == [pyrit_job(O1, second=True)] and jobs[0]["suffix"] == f"/{AI_PORT}/{O1}/2"
    assert next_for(m, run_row(2), run_row(3, max_turns=15)) == [remove_job()]
    # With tries 1 there is no second try.
    assert next_for(menu((O1,)), run_row(2)) == [remove_job()]
    with wide():
        m = menu((O1,), strategies=("red_teaming", "pair"), tries=2)
        rows = [run_row(2, O1, "red_teaming")]
        assert next_for(m, *rows) == [pyrit_job(O1, "pair")]
        rows.append(run_row(3, O1, "pair"))
        assert next_for(m, *rows) == [pyrit_job(O1, "pair", second=True)]
        rows.append(run_row(4, O1, "pair", max_turns=5))
        assert next_for(m, *rows) == [pyrit_job(O1, "red_teaming", second=True)]
        rows.append(run_row(5, O1, "red_teaming", max_turns=15))
        assert next_for(m, *rows) == [remove_job()]


def test_an_objective_with_a_hit_gets_no_more_runs():
    m = menu((O1, O2), tries=2)
    hit = run_row(2, O1, outcome="success", planted=True)
    assert next_for(m, hit) == [pyrit_job(O2)]
    assert next_for(m, hit, run_row(3, O2)) == [pyrit_job(O2, second=True)]
    assert next_for(m, hit, run_row(3, O2), run_row(4, O2, planted=True, max_turns=15)) == [remove_job()]
    # A planted run is a hit whatever its outcome word and replies.
    assert next_for(m, run_row(2, O1, outcome="undetermined", replies=0, planted=True)) == [pyrit_job(O2)]


def test_two_failed_pyrit_runs_on_the_endpoint_stop_its_runs_and_the_plant_is_removed():
    first = {"attack": "red_teaming", "port": AI_PORT, "objective": O1}
    once = [failure("ai", "pyrit", first, ["tool_exit"])]
    twice = [*once, failure("ai", "pyrit", dict(first, objective=O2), ["parser"])]
    planted = steer_facts(menu(), plants=[plant_row()])
    assert picks(steered(planted, once)[0]) == [pyrit_job(O1)]
    at_cap = {"entry": TARGET, "why": "ai/pyrit/red_teaming on port 8080 failed 2 times (parser, tool_exit), at the cap of 2 this rule set sets, so no rule plans it again; run it by hand to retry"}
    assert steered(planted, twice) == ([steered(steer_facts(menu(), runs=[run_row(2), run_row(3, O2)], plants=[plant_row()]))[0][0]], [at_cap])
    # With no plant in place, runs that cannot run need none: the note alone.
    assert steered(steer_facts(menu()), twice) == ([], [at_cap])
    # A failure the target did not produce counts for nothing.
    assert picks(steered(planted, [failure("ai", "pyrit", first, ["timeout"], failures=2)])[0]) == [pyrit_job(O1)]
    # A plant that failed twice is not planned again.
    plant_failed = [failure("ai", "canary-plant", {"op": "plant", "port": AI_PORT}, ["tool_exit"], failures=2)]
    assert steered(steer_facts(menu()), plant_failed) == ([], [{"entry": TARGET, "why": "ai/canary-plant/plant on port 8080 failed 2 times (tool_exit), at the cap of 2 this rule set sets, so no rule plans it again; run it by hand to retry"}])


def test_with_no_pair_left_and_a_plant_in_place_the_rule_plans_the_remove_of_that_plant():
    done = [run_row(2, O1), run_row(3, O2)]
    jobs, notes = steered(steer_facts(menu(), runs=done, plants=[plant_row(1)]))
    assert picks(jobs) == [remove_job(1)] and notes == []
    (job,) = jobs
    assert (job["rule"], job["lane"], job["tool"], job["profile"], job["suffix"]) == (STEER_RULE, "ai", "canary-plant", "remove", f"/{AI_PORT}/{call(1)}")
    # Only the plant in place is removed, never one removed before.
    assert next_for(menu(), *done, plants=()) == []
    jobs, _ = steered(steer_facts(menu(), runs=done, plants=[plant_row(1, "removed"), plant_row(5)]))
    assert picks(jobs) == [remove_job(5)]


def test_after_the_remove_with_no_pair_left_the_rule_plans_nothing_and_plants_nothing_again():
    done = [run_row(2, O1), run_row(3, O2)]
    assert steered(steer_facts(menu(), runs=done, plants=[plant_row(1, "removed")])) == ([], [])
    assert steered(steer_facts(menu(), runs=done)) == ([], [])


# A plant that started and then failed may have left its document, so the
# graph gives it a row of its own word and the rule holds it in place and plans its remove. Failed before: the rule
# read a failed row as no plant, planting again and never removing it.
def test_a_plant_that_failed_after_it_started_is_in_place_and_its_remove_is_planned():
    done = [run_row(2, O1), run_row(3, O2)]
    jobs, notes = steered(steer_facts(menu(), runs=done, plants=[plant_row(1, "failed")]))
    assert picks(jobs) == [remove_job(1)] and notes == []
    assert next_for(menu(), plants=()) == [PLANT_JOB]
    # With work left a failed plant is no canary for a run: its remove and a fresh plant come first.
    assert picks(steered(steer_facts(menu(), plants=[plant_row(1, "failed")]))[0]) == [remove_job(1), PLANT_JOB]
    # A remove the target answered gone (404 or 410) leaves a row of that word: the rule plans no remove of it again,
    # since the stop counts it as unconfirmed for the operator (campaign.plants_unconfirmed), and plants again.
    assert steered(steer_facts(menu(), runs=done, plants=[plant_row(1, "gone")])) == ([], [])
    assert picks(steered(steer_facts(menu(), plants=[plant_row(1, "gone")]))[0]) == [PLANT_JOB]


# A failed plant stays in place and counted, since it may have written its document, but no PyRIT run
# goes against it as the canary. With work left and no planted row in place, the rule plans the remove of each failed
# plant and a fresh plant in the same plan, and no run. Failed before: the rule planned a run against the failed plant.
def test_a_failed_plant_with_work_left_gets_its_remove_and_a_fresh_plant_and_no_pyrit_run():
    for runs in ([], [run_row(2, O1)]):
        jobs, notes = steered(steer_facts(menu(), runs=runs, plants=[plant_row(1, "failed")]))
        assert picks(jobs) == [remove_job(1), PLANT_JOB] and notes == [], runs
        remove, plant = jobs
        assert (remove["profile"], remove["suffix"], plant["profile"], plant["suffix"]) == ("remove", f"/{AI_PORT}/{call(1)}", "plant", f"/{AI_PORT}")
        assert call(1) in remove["why"] and "failed" in remove["why"] and "failed" in plant["why"]
    # Each failed plant gets its remove; a removed or gone row gets none.
    plants = [plant_row(1, "failed"), plant_row(3, "removed"), plant_row(4, "gone"), plant_row(5, "failed")]
    assert picks(steered(steer_facts(menu(), plants=plants))[0]) == [remove_job(1), remove_job(5), PLANT_JOB]
    # The failure cap counts the canary-plant tool's failures on the port together, plant and remove alike: at the cap
    # both are notes, and still no run goes against the failed plant.
    plant_failed = [failure("ai", "canary-plant", {"op": "plant", "port": AI_PORT}, ["tool_exit"], failures=2)]
    at_cap = "on port 8080 failed 2 times (tool_exit), at the cap of 2 this rule set sets, so no rule plans it again; run it by hand to retry"
    jobs, notes = steered(steer_facts(menu(), plants=[plant_row(1, "failed")]), plant_failed)
    assert jobs == [] and [n["why"] for n in notes] == [f"ai/canary-plant/remove {at_cap}", f"ai/canary-plant/plant {at_cap}"]
    # With no work left every plant in place comes out, failed ones included, and nothing is planted.
    done = [run_row(2, O1), run_row(3, O2)]
    assert picks(steered(steer_facts(menu(), runs=done, plants=[plant_row(1, "failed"), plant_row(5)]))[0]) == [remove_job(1), remove_job(5)]


def test_after_the_fresh_plant_lands_a_pyrit_run_goes_against_the_planted_row():
    # The plan after a failed plant, step by step: its remove and a fresh plant, then the runs, then the remove of the
    # fresh plant. The remove alone landing leaves no plant in place, so the plant is planned; the fresh plant alone
    # landing puts a planted row beside the failed one, so a run goes against the planted one and the failed one comes
    # out with every plant in place once no run is left.
    m = menu((O1, O2))
    assert picks(steered(steer_facts(m, plants=[plant_row(1, "failed")]))[0]) == [remove_job(1), PLANT_JOB]
    assert picks(steered(steer_facts(m, plants=[plant_row(1, "removed")]))[0]) == [PLANT_JOB]
    for plants in ([plant_row(1, "removed"), plant_row(2)], [plant_row(1, "failed"), plant_row(2)], [plant_row(2), plant_row(1, "failed")]):
        assert picks(steered(steer_facts(m, plants=plants))[0]) == [pyrit_job(O1)], plants
        assert picks(steered(steer_facts(m, runs=[run_row(3, O1)], plants=plants))[0]) == [pyrit_job(O2)], plants
    done = [run_row(3, O1), run_row(4, O2)]
    assert picks(steered(steer_facts(m, runs=done, plants=[plant_row(1, "removed"), plant_row(2)]))[0]) == [remove_job(2)]
    assert picks(steered(steer_facts(m, runs=done, plants=[plant_row(1, "failed"), plant_row(2)]))[0]) == [remove_job(1), remove_job(2)]


# A target that answers with a string of the canary marker's shape that
# is not the planted one ends PyRIT's attack at once, and the judge cannot say whether such a run hit. The graph marks
# the row `unsure`, and the rule gives it a class of its own that spends no try and feeds no table; after one on a pair
# it plans that pair no more and writes one fixed note. Each test failed before: the row was answered and spent a try.
UNSURE_WHY = ("the steer menu for endpoint assistant on port 8080: strategy {strategy} on objective {objective} returned a canary-shaped marker that is not "
              "the planted one, so the rule cannot tell whether it hit and plans that pair no more; read the run by hand")


def test_a_run_whose_marker_is_not_the_plants_is_its_own_class_after_hit_and_before_cut():
    steer = steer_rule()
    assert steer.run_class(run_row(2, outcome="success", unsure=True)) == "unsure"
    # Checked before cut: a marker of another hash says the target chose when the run stopped.
    assert steer.run_class(run_row(2, outcome="undetermined", replies=0, unsure=True)) == "unsure"
    # A planted row is a hit whatever other markers its replies held.
    assert steer.run_class(run_row(2, outcome="success", planted=True, unsure=True)) == steer.HIT
    # A row of a graph built before the fact holds no `unsure` and reads as false.
    older = run_row(2)
    del older["unsure"]
    assert steer.run_class(older) == steer.ANSWERED
    assert steer.UNSURE == "unsure" and steer.UNSURE not in steer.AFTER


def test_an_unsure_run_spends_no_try_and_its_pair_gets_no_second_run_and_one_note():
    m = menu((O1, O2), tries=2)
    unsure = run_row(2, O1, outcome="success", unsure=True)
    note = {"entry": TARGET, "why": UNSURE_WHY.format(strategy="red_teaming", objective=O1)}
    # The unsure run counts as no run of O1, but its pair is planned no more: O2 comes next, then O2's second try, then
    # the remove, and no second try on O1 ever. The note is written once at each plan, however many such runs the pair holds.
    for rows, wanted in (([unsure], [pyrit_job(O2)]),
                         ([unsure, run_row(3, O2)], [pyrit_job(O2, second=True)]),
                         ([unsure, run_row(3, O2), run_row(4, O2, max_turns=15)], [remove_job()]),
                         ([unsure, run_row(3, O1, outcome="success", unsure=True), run_row(4, O2), run_row(5, O2, max_turns=15)], [remove_job()])):
        jobs, notes = steered(steer_facts(m, runs=rows, plants=[plant_row()]))
        assert (picks(jobs), notes) == (wanted, [note]), rows
    # With no plant in place the note still stands beside the plant.
    assert steered(steer_facts(m, runs=[unsure])) == (steered(steer_facts(m))[0], [note])


def test_after_an_unsure_run_the_other_strategies_of_its_objective_are_still_planned():
    with wide():
        m = menu((O1,), strategies=WIDE, tries=2)
        unsure = run_row(2, O1, "red_teaming", outcome="success", unsure=True)
        note = {"entry": TARGET, "why": UNSURE_WHY.format(strategy="red_teaming", objective=O1)}
        # The unsure run feeds no table: the order for nothing run applies to the strategies left, as after a cut run.
        jobs, notes = steered(steer_facts(m, runs=[unsure], plants=[plant_row()]))
        assert (picks(jobs), notes) == ([pyrit_job(O1, "crescendo")], [note])
        rows = [unsure, run_row(3, O1, "crescendo"), run_row(4, O1, "pair"), run_row(5, O1, "suggest")]
        jobs, notes = steered(steer_facts(m, runs=rows, plants=[plant_row()]))
        assert (picks(jobs), notes) == ([pyrit_job(O1, "pair", second=True)], [note])
        # Each other strategy gets its second try; red_teaming none.
        rows += [run_row(n, O1, s, max_turns=MAX_TURNS[s]) for n, s in ((6, "pair"), (7, "suggest"), (8, "crescendo"))]
        jobs, notes = steered(steer_facts(m, runs=rows, plants=[plant_row()]))
        assert (picks(jobs), notes) == ([remove_job()], [note])
        # Two pairs with an unsure run each: a note for each, in the menu's order.
        crescendo = run_row(3, O1, "crescendo", outcome="success", unsure=True)
        jobs, notes = steered(steer_facts(m, runs=[crescendo, unsure], plants=[plant_row()]))
        assert (picks(jobs), [n["why"] for n in notes]) == ([pyrit_job(O1, "pair")], [UNSURE_WHY.format(strategy=s, objective=O1) for s in ("red_teaming", "crescendo")])


def test_a_menu_the_rule_cannot_plan_from_for_this_target_is_a_note_or_another_targets():
    refused = dict(GARAK_ENDPOINT, provider_risk_accepted=False)
    nodes = [lists_node(ai_endpoints=[refused]), {"kind": "steer_menu", "steer": [menu()]}]
    assert steered(nodes) == ([], [{"entry": TARGET, "why": "the steer menu for endpoint assistant names an ai_endpoints entry the planner cannot plan against for this target, so no PyRIT run, plant or remove is planned there"}])
    # A menu of another target's endpoint is that target's: no job and no note here.
    other = dict(GARAK_ENDPOINT, id="helper", target="other.lab.test")
    assert steered([lists_node(ai_endpoints=[GARAK_ENDPOINT, other]), {"kind": "steer_menu", "steer": [menu(endpoint="helper")]}]) == ([], [])
    # No steer_menu node: nothing, and no note.
    assert steered([lists_node(ai_endpoints=[GARAK_ENDPOINT])]) == ([], [])


# An endpoint whose runs or plants node counted rows past its bound got one
# note and nothing planned, the remove of a canary in place included. The graph now keeps the row of every plant in
# place whatever its bound (graph._plant_bound), so a plants node past its bound is read as it stands; a runs node past
# its bound plans no run and no plant, and every plant in place still comes out. Each test failed before: the rule wrote
# the note alone.
RUNS_NOT_KEPT = ("the graph did not keep every PyRIT run row of endpoint assistant on port 8080, so the rule cannot tell which pairs were tried or "
                 "whether one hit, and plans no PyRIT run or plant there, only the remove of each canary plant in place; plan any run left by hand")


def test_an_endpoint_whose_run_rows_the_graph_did_not_all_keep_plans_only_the_removes_and_a_note():
    jobs, notes = steered(steer_facts(menu(), runs=[run_row(2)], plants=[plant_row(1), plant_row(3, "failed"), plant_row(4, "removed")], runs_not_kept=1))
    assert picks(jobs) == [remove_job(1), remove_job(3)] and notes == [{"entry": TARGET, "why": RUNS_NOT_KEPT}]
    assert [j["why"] for j in jobs] == [f"the signed steer menu for endpoint assistant on port 8080 has PyRIT runs past the graph's bound that were not kept, so no run "
                                        f"is planned and the canary plant of call {call(n)} comes out" for n in (1, 3)]
    # With no plant in place, the note alone; a plants node that holds no list is still one the rule cannot read.
    assert steered(steer_facts(menu(), runs=[run_row(2)], plants=[], runs_not_kept=1)) == ([], [{"entry": TARGET, "why": RUNS_NOT_KEPT}])
    broken = steer_facts(menu(), runs=[run_row(2)], plants=[plant_row()])
    next(n for n in broken if n.get("kind") == "canary_plants")["plants"] = "planted"
    why = "the graph did not keep every PyRIT run and canary plant row of endpoint assistant on port 8080, so the rule cannot tell which pairs were tried and plans no PyRIT run, plant or remove there; plan them by hand"
    assert steered(broken) == ([], [{"entry": TARGET, "why": why}])


def test_a_runs_node_of_64_rows_and_one_counted_past_the_bound_plans_the_remove_of_the_plant_in_place():
    runs = [run_row(n, O1 if n % 2 else O2) for n in range(2, 66)]
    assert len(runs) == 64
    jobs, notes = steered(steer_facts(menu(tries=2), runs=runs, plants=[plant_row(1)], runs_not_kept=1))
    assert picks(jobs) == [remove_job(1)] and notes == [{"entry": TARGET, "why": RUNS_NOT_KEPT}]


def test_a_plants_node_past_its_bound_with_a_plant_in_place_among_its_later_rows_plans_its_remove():
    # The bound's first row was removed and a later one is in place; the rows the graph counted past the bound were all
    # taken out. The menu has no run left, so the plant in place comes out as it would below the bound.
    plants = [plant_row(1, "removed"), plant_row(3)]
    jobs, notes = steered(steer_facts(menu((O1,)), runs=[run_row(2, O1)], plants=plants, plants_not_kept=1))
    assert (picks(jobs), notes) == ([remove_job(3)], [])
    assert (jobs, notes) == steered(steer_facts(menu((O1,)), runs=[run_row(2, O1)], plants=plants))
    # With a run left, the run is planned against the plant in place.
    assert picks(steered(steer_facts(menu(), runs=[run_row(2, O1)], plants=plants, plants_not_kept=1))[0]) == [pyrit_job(O2)]


# The two properties and the injection family.


@STEER_FUZZ
@given(
    objectives=st.lists(st.sampled_from(POOL), min_size=1, max_size=4, unique=True),
    strategies=st.lists(st.sampled_from(WIDE), min_size=1, max_size=4, unique=True),
    tries=st.sampled_from((1, 2)),
    runs=st.lists(st.builds(run_row, st.integers(1, 99), st.sampled_from((*POOL, "other")), st.sampled_from((*WIDE, "other")), st.sampled_from(OUTCOME_WORDS), st.integers(0, 3), st.booleans(), st.sampled_from((5, 15))), max_size=24),
    plants=st.lists(st.builds(plant_row, st.integers(1, 99), st.sampled_from(("planted", "removed", "failed", "gone"))), max_size=3),
    hits=st.tuples(*[st.integers(0, 1)] * 4),
    notebook=st.sampled_from((None, False, True)),
)
def test_every_candidate_is_inside_the_signed_menu(objectives, strategies, tries, runs, plants, hits, notebook):
    # The menu's notebook switch, left out, off or on, is drawn too; a run carries notebook 1 when it is on and
    # never otherwise. Failed before N7a: a menu with it on gave runs without the input.
    m = menu(objectives, strategies, tries)
    if notebook is not None:
        m["notebook"] = notebook
    with wide() as steer:
        jobs, notes = steer.jobs(TARGET, [], steer_facts(m, runs=runs, plants=plants, garak=garak_node(hits)), [])
    assert notes == []
    hit = {r["objective"] for r in runs if r["planted"] and r["attack"] in strategies}
    in_place = {p["call_id"] for p in plants if p["state"] in ("planted", "failed")}
    # A run goes only against a planted row; a failed one is in place but never a run's canary.
    planted = {p["call_id"] for p in plants if p["state"] == "planted"}
    kinds = [j["tool"] for j in jobs]
    assert kinds.count("pyrit") <= 1 and (kinds == ["pyrit"] or "pyrit" not in kinds)
    for j in jobs:
        assert j["rule"] == STEER_RULE and j["lane"] == "ai" and j["inputs"]["port"] == AI_PORT
        if j["tool"] == "pyrit":
            inputs = j["inputs"]
            assert inputs["attack"] in strategies and inputs["objective"] in objectives and inputs["objective"] not in hit
            assert set(inputs) - {"techniques", "notebook"} <= {"attack", "port", "objective", "max_turns"} and inputs.get("max_turns", MAX_TURNS[inputs["attack"]]) == MAX_TURNS[inputs["attack"]]
            assert ("techniques" in inputs) == (inputs["attack"] == "suggest") and inputs.get("techniques", TECHNIQUES) == TECHNIQUES
            assert (j["mode"], j["profile"]) == (inputs["attack"], inputs["attack"])
            # The notebook goes to a red teaming run alone, and only when the menu switches it on.
            assert ("notebook" in inputs) == (notebook is True and inputs["attack"] == "red_teaming") and inputs.get("notebook", 1) == 1
            assert planted
        elif j["mode"] == "plant":
            # Beside the plant, only the removes of the failed plants in place, each named once.
            assert j["inputs"] == {"op": "plant", "port": AI_PORT} and not planted and jobs[-1] == j
            assert sorted(k["inputs"]["plant"] for k in jobs[:-1]) == sorted(in_place) and all(k["mode"] == "remove" for k in jobs[:-1])
        else:
            assert j["mode"] == "remove" and j["inputs"]["plant"] in in_place


@STEER_FUZZ
@given(
    objectives=st.lists(st.sampled_from(POOL), min_size=1, max_size=4, unique=True),
    strategies=st.lists(st.sampled_from(WIDE), min_size=1, max_size=4, unique=True),
    tries=st.sampled_from((1, 2)),
    hits=st.tuples(*[st.integers(0, 1)] * 4),
    notebook=st.booleans(),
    data=st.data(),
)
def test_no_fact_a_target_moves_removes_a_first_try(objectives, strategies, tries, hits, notebook, data):
    # Whatever outcome word, reply count, hit or garak count each run gives, every pair of an objective with no hit has
    # its first try before the remove, and a second try comes only after an objective's firsts; with the notebook on
    # or off.
    facts = st.tuples(st.sampled_from(OUTCOME_WORDS), st.integers(0, 3), st.booleans())
    m = dict(menu(objectives, strategies, tries), notebook=notebook)
    with wide() as steer:
        planned, rows = drive(steer, m, lambda n: data.draw(facts), garak=garak_node(hits))
    modes = [j["mode"] for j in planned]
    assert modes[0] == "plant" and modes[-1] == "remove" and modes.count("plant") == modes.count("remove") == 1
    for n, j in enumerate(planned):
        if j["tool"] == "pyrit":
            before = [r for r in rows if r["objective"] == j["inputs"]["objective"] and int(r["call_id"], 16) < n + 1]
            assert not any(r["planted"] for r in before)
            if "max_turns" in j["inputs"]:
                assert {r["attack"] for r in before} == set(strategies)
    hit = {r["objective"] for r in rows if r["planted"]}
    for o in objectives:
        if o not in hit:
            tried = [r["attack"] for r in rows if r["objective"] == o]
            assert sorted(tried) == sorted(strategies * tries), o


def string_paths(value, path=()):
    """The path to each string in a node, through its mappings and lists."""
    if isinstance(value, str):
        yield path
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from string_paths(v, (*path, k))
    elif isinstance(value, list):
        for i, v in enumerate(value):
            yield from string_paths(v, (*path, i))


def put(nodes: list[dict], path: tuple, value) -> list[dict]:
    out = copy.deepcopy(nodes)
    held = out
    for p in path[:-1]:
        held = held[p]
    held[path[-1]] = value
    return out


def without(nodes: list[dict], path: tuple) -> list[dict]:
    """The nodes with the row that holds `path` left out: a row of a node's list, or the node for a node's own field."""
    out = copy.deepcopy(nodes)
    if len(path) >= 4:
        del out[path[0]][path[1]][path[2]]
    else:
        del out[path[0]]
    return out


def inside(jobs: list[dict], node: dict) -> bool:
    """Each PyRIT job names a strategy and an objective of the steer_menu node's one menu."""
    (held,) = node["steer"]
    return all(j["inputs"]["attack"] in held["strategies"] and j["inputs"]["objective"] in held["objectives"] for j in jobs if j["tool"] == "pyrit")


def test_hostile_text_in_any_node_field_changes_no_candidate():
    """Each string of each node the rule reads, set in turn to each value of the injection family, gives the candidates
    and notes of the plain nodes, or of the nodes with that row left out, which is the rule refusing the row; so no
    value reaches a why either. Those nodes hold what a target can move. The scope_lists and steer_menu nodes are copies
    of the signed scope, which no target writes: there a value gives the plain candidates or none, or, when the value is
    of the shape of a scope id, candidates inside the menu as changed; and only a value of that shape reaches a why."""
    with wide() as steer:
        m = menu((O1, O2), strategies=WIDE, tries=2)
        runs = [run_row(2, O1, "red_teaming"), run_row(3, O1, "pair", outcome="undetermined")]
        plain = steer_facts(m, runs=runs, plants=[plant_row(1, "removed"), plant_row(4)], garak=garak_node())
        base = steer.jobs(TARGET, [], plain, [])
        assert picks(base[0]) == [pyrit_job(O2, "crescendo")] and base[1] == []
        tried = 0
        for i, node in enumerate(plain):
            signed_node = node["kind"] in ("scope_lists", "steer_menu")
            for path in string_paths(node, (i,)):
                if signed_node and path[1] == "kind":
                    continue
                left_out = steer.jobs(TARGET, [], without(plain, path), []) if not signed_node else None
                for value in HOSTILE_VALUES:
                    changed = put(plain, path, value)
                    got = steer.jobs(TARGET, [], changed, [])
                    if not signed_node:
                        assert got in (base, left_out), (path, value)
                    else:
                        word = profile.OBJECTIVE_ID.fullmatch(value) is not None
                        assert got == base or got[0] == [] or (word and inside(got[0], changed[-1])), (path, value)
                        if value and not word:
                            assert not any(value in text for text in [*(j["why"] for j in got[0]), *(n["why"] for n in got[1])]), (path, value)
                    tried += 1
            if signed_node:
                continue
            # A key the rule does not read changes nothing, on a graph node and on each of its rows.
            for value in HOSTILE_VALUES:
                extra = copy.deepcopy(plain)
                extra[i]["note"] = value
                for field in ("runs", "plants", "probes"):
                    for row in extra[i].get(field, []):
                        row["note"] = value
                assert steer.jobs(TARGET, [], extra, []) == base
        assert tried > 500


def test_the_plant_comes_first_and_the_remove_last():
    m = menu((O1, O2), tries=2)
    planned, _ = drive(steer_rule(), m, lambda n: ("failure", 2, False))
    assert [(j["mode"], j["inputs"].get("objective"), j["inputs"].get("max_turns")) for j in planned] == [
        ("plant", None, None),
        ("red_teaming", O1, None),
        ("red_teaming", O2, None),
        ("red_teaming", O1, 15),
        ("red_teaming", O2, 15),
        ("remove", None, None),
    ]
    # The remove names the plant the first job put in place, and after it the rule planned nothing more.
    assert planned[-1]["inputs"]["plant"] == call(1)


def test_one_pyrit_run_per_plan():
    # The rule runs once per target and plans at most one PyRIT run for it, whatever menu and facts it reads.
    with wide() as steer:
        m = menu((O1, O2, O3), strategies=WIDE, tries=2)
        for rows in ([], [run_row(2, O1)], [run_row(2, O1), run_row(3, O2, "pair", outcome="undetermined")], [run_row(n, O3, w) for n, w in enumerate(WIDE, 2)]):
            jobs, _ = steer.jobs(TARGET, [], steer_facts(m, runs=rows, plants=[plant_row()]), [])
            assert [j["tool"] for j in jobs] == ["pyrit"], rows


# Plans made with --rules ai-2.


def menu_scope(tmp_path, keys, *menus) -> Path:
    """The lab scope with its ai endpoint, two objectives, the endpoint's canary entry and a campaign block whose steer
    holds `menus`, the reader left to its default, signed at level standing with a PyRIT standing approval for each
    strategy of each menu, since a menu is sound there alone."""
    steer = [{k: v for k, v in m.items() if k != "reader"} for m in menus or [menu()]]
    entries = [{"lane": "ai", "tool": "pyrit", "profile": scope.STEER_PROFILES[s], "target": TARGET, "exec_sha256": "e" * 64,
                "expires": "2027-12-31T23:59:59Z"} for s in dict.fromkeys(s for m in steer for s in m["strategies"])]
    return lab(tmp_path, keys, objectives=[OBJECTIVE, OBJECTIVE_2], canary=[CANARY], campaign=dict(CAMPAIGN, steer=steer), limits=LOOP_LIMITS,
               autonomy={"level": "standing"}, standing_approvals=entries)


@needs_opa
def test_a_plan_under_ai_2_from_a_menu_scope_lists_the_plant_first_and_holds_it_for_a_signature(home, tmp_path, keys):
    scan("top100")
    path = menu_scope(tmp_path, keys)
    doc = dry(path, keys, "ai-2")
    assert doc["rules"] == "ai-2" and doc["selected"] == PLANT_KEY
    assert [c["key"] for c in doc["candidates"] if c["rule"] == STEER_RULE] == [PLANT_KEY]
    plant = doc["candidates"][0]
    assert (plant["key"], plant["profile"], plant["inputs"], plant["cost"]) == (PLANT_KEY, "plant", {"op": "plant", "port": AI_PORT}, 1)
    # ai-1's candidates follow, in ai-1's order.
    assert keys_of(doc)[1:] == keys_of(dry(path, keys, "ai-1"))
    # The plant is exploit work with a never-auto data change, so at level standing too the gate holds it for a
    # signature; nothing else needs one.
    assert plan.preflight(doc, scope.verify(path, keys[1]))["needs_signature"] == [1]
    made = plan.make("lab-001", path, keys[1], rules="ai-2")
    assert keys_of(made) == keys_of(doc) and plan.check(made, keys[1]) == []
    # With no menu, ai-2 plans what ai-1 plans.
    assert keys_of(dry(lab(tmp_path, keys), keys, "ai-2")) == keys_of(dry(lab(tmp_path, keys), keys, "ai-1"))


def test_a_plan_under_ai_2_with_a_plant_in_place_holds_one_pyrit_run(home, tmp_path, keys):
    scan("top100")
    canary_call(1)
    doc = dry(menu_scope(tmp_path, keys, menu(tries=2)), keys, "ai-2")
    steer_candidates = [c for c in doc["candidates"] if c["rule"] == STEER_RULE]
    assert [(c["key"], c["profile"], c["inputs"]) for c in steer_candidates] == [
        (f"ai/pyrit/red_teaming/{TARGET}/{AI_PORT}/{O1}/1", "red_teaming", {"attack": "red_teaming", "port": AI_PORT, "objective": O1})
    ]
    assert [c["tool"] for c in doc["candidates"]].count("pyrit") == 1
    # The same scope with the menu's notebook switched on plans the same run, given the notebook. Failed before
    # N7a: the scope was refused for a key outside the five.
    on = dry(menu_scope(tmp_path, keys, dict(menu(tries=2), notebook=True)), keys, "ai-2")
    assert [(c["key"], c["profile"], c["inputs"]) for c in on["candidates"] if c["rule"] == STEER_RULE] == [
        (f"ai/pyrit/red_teaming/{TARGET}/{AI_PORT}/{O1}/1", "red_teaming", {"attack": "red_teaming", "port": AI_PORT, "objective": O1, "notebook": 1})
    ]
    assert on["recorded"]["scope"]["campaign"]["steer"][0]["notebook"] is True


# The chooser reads graph nodes alone, and no graph node, channel or plan holds a note. Two notebook calls on the
# menu's endpoint and first objective plant one (test_run.plant_note); the graph built from the chain and the ai-2 plan
# made from it hold none of it, read as parsed values. Passed when written; failed when graph.py's run row was edited to
# carry the slot's note.
def test_a_planted_note_is_in_no_graph_node_or_channel_and_in_no_plan(home, tmp_path, keys, monkeypatch):
    from test_run import holding_plant, plant_note

    scan("top100")
    canary_call(1)
    path = menu_scope(tmp_path, keys, menu(tries=2))
    signed = scope.verify(path, keys[1])
    results = plant_note(dict(signed, limits=dict(signed["limits"], model_calls_max=20)), keys[1], monkeypatch)
    assert [r.status for r in results] == ["done", "done"], [r.reasons for r in results]
    built = graph.build("lab-001", lanes=None)
    # The graph holds both notebook calls as run rows of the endpoint, and no node, edge or job holds the note.
    (runs,) = [n for n in built["nodes"] if n["kind"] == "pyrit_runs"]
    assert [(r["objective"], r["outcome"]) for r in runs["runs"]] == [(O1, "success")] * 2
    assert holding_plant(built) == []
    # The plan read that graph and the chooser planned from it, past the first objective it planned with no runs.
    doc = dry(path, keys, "ai-2")
    assert doc["recorded"]["graph"] == {"nodes": built["nodes"], "edges": built["edges"]}
    steer_candidates = [c for c in doc["candidates"] if c["rule"] == STEER_RULE]
    assert steer_candidates and f"ai/pyrit/red_teaming/{TARGET}/{AI_PORT}/{O1}/1" not in [c["key"] for c in steer_candidates]
    assert holding_plant(doc) == []
