"""Rule sets ai-1 and mcp-1: web-1's rules, the agent fingerprint probe, garak's fixed probes on each listed ai endpoint
and mcp-scan's inspect on each listed MCP server, each new candidate carrying its hypothesis.

Both sets are frozen at their declared modules' hashes and call web-1's rules whole, so a web-1 plan and every web-1
golden stay what they were. The planner reads the signed scope's two lists through the one `scope_lists` node
plan.compute appends, and every lane, tool, profile, mode and input value the rules name is tied here to its profile
file. The advisor is refused under either set, in plan.make, in knight plan, in plan.check and in the estimate.
"""

from __future__ import annotations

import copy
import dataclasses
import json
import re
import tomllib
from pathlib import Path

import pytest
import yaml
from opabin import needs_opa
from test_graph_channels import failed_fingerprint, fingerprint, garak, inspect
from test_plan import GARAK_ENDPOINT, MCP_SERVER, PINNED_LAB_PLAN, PINNED_LAB_PLAN_2, TARGET, home, keys, scan, signed, sweep  # noqa: F401 - home and keys are fixtures
from test_plan_frozen import PUB, frozen
from test_rules_hashing import SRC, copy_of, own_entry, point_at
from test_rules_registry import FORBIDDEN, _imports

from knight import audit, binding, cli, estimate, graph, parse, parsers, plan, profile, rules, run, scope
from knight.rules import agents, ai_1, ai_1_set, hashing, mcp_1, mcp_1_set, web_1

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
# of that module there. This shows the behaviour as it is; LIMITATIONS.md names it, and the owner decides whether a later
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
    # is the operator's alone to name, so a call the rule builds leaves it out (Row 5).
    assert profile.operator_inputs(fixed) == {"suffix"}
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
def test_a_stand_in_exploit_row_is_needs_signature_at_level_ask_and_allow_at_level_autonomous(home, tmp_path, keys):
    # No rule here plans exploit work. This pins the gate's answer for a planned exploit row, so a later set that adds
    # one knows the gate alone does not hold it for a signature: at level autonomous it is allowed with none.
    answers = {}
    for level in ("ask", "autonomous"):
        path = lab(tmp_path, keys, autonomy={"level": level})
        doc = plan.make("lab-001", path, keys[1], rules="ai-1")
        exploit = {"rank": len(doc["candidates"]) + 1, "key": f"infra/metasploit/check/{TARGET}", "lane": "infra", "tool": "metasploit", "profile": "check", "target": TARGET, "inputs": {}, "exec_sha256": "e" * 64}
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
    assert set(shipped["rules"]) == set(NEW)
    for id in NEW:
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
        ('[rules."ai-2".planner]\nunreached_hops = 2\n', '[rules."ai-2"] names a rule set this version does not hold; it holds ai-1, mcp-1, web-1'),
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
    assert "no rule set 'nope-1' is registered; this version holds ai-1, mcp-1, web-1" in capsys.readouterr().err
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
        assert "no rule set '' is registered; this version holds ai-1, mcp-1, web-1" in captured.err, extra
        assert "rules web-1" not in captured.out, extra
    assert audit.read("lab-001") == before


def test_the_scope_fixture_signs_with_both_lists(tmp_path, keys):
    # The stand-in scope the tests above sign is one the scope schema accepts: an ai endpoint and an MCP server on a
    # lab name, each entry exactly as schemas/scope.schema.json holds it.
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
