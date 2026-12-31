"""rules/listed.py in rule set all-1: ZAP's active and API scans, the attacks that need a staging target, and the kinds of work the
client's letter allows. Every job of the first three is a question that waits for a signature.

Each test failed before the module existed, so each imports it for itself.
"""

from __future__ import annotations

import copy
import importlib
import itertools
import json
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from opabin import needs_opa
from test_gate import SCAN, verified  # noqa: F401 - fixture
from test_plan import crawled, home, keys, scan, signed  # noqa: F401 - fixtures
from test_rules_all_1 import CRAWLED, DONE, LISTS, NODES, PORT, TARGET, app, done_as, job, notes, service
from test_rules_all_1 import ranked as ranked_by

from knight import gate, plan, profile, tools

OTHER, ADDRESS = "www.lab.test", "172.18.0.2"
SHA = "ab" * 32
ENTRY = {"id": "shop-api", "target": TARGET, "scheme": "http", "port": PORT, "base_path": "/", "kind": "openapi", "format": "json", "sha256": SHA, "bytes": 1024,
         "methods": ["read"], "values": ["fixed"]}
STAGING = [{"target": TARGET, "environment": "staging"}]
STAGED = {"web.request-smuggling", "web.cache-poisoning", "web.hidden-parameters"}
ASKED = {*STAGED, "web.zap-active", "web.zap-api"}


def module() -> Any:
    return importlib.import_module("knight.rules.listed")


def ranked(*args: Any, **sc: Any) -> dict:
    """A plan of all-1 under a scope that names knight-net, the one place an attack on a web origin runs."""
    return ranked_by(*args, **{"web_daemon": "knight-net", **sc})


def asked(got: dict) -> list[dict]:
    return [c for c in got["candidates"] if c["rule"] in ASKED]


def policies(got: dict) -> set[str]:
    return {c["inputs"]["policy"] for c in asked(got) if c["rule"] == "web.zap-active"}


def rules_of(got: dict) -> set[str]:
    return {c["rule"] for c in asked(got)}


def mark(*targets: str, word: str = "staging") -> list[dict]:
    return [{"target": t, "environment": word} for t in targets]


# --- when each is planned ---------------------------------------------------------------------------------------


def test_a_crawled_origin_gets_zaps_active_scan_and_at_a_staging_target_the_three_that_need_one():
    assert rules_of(ranked([service()])) == set()
    assert rules_of(ranked(NODES, [CRAWLED])) == {"web.zap-active"}
    every = asked(ranked(NODES, [CRAWLED], environments=STAGING))
    assert {(c["inputs"]["policy"], c["key"]) for c in every if c["tool"] == "zap"} == {(p, f"web/zap/http/{TARGET}/active/{PORT}/{p}") for p in module().POLICIES}
    got = {c["rule"]: (c["tool"], c["profile"], c["inputs"], c["key"]) for c in every if c["tool"] != "zap"}
    where = {"scheme": "http", "port": PORT}
    assert got == {
        "web.zap-active": ("zap", "active", {**where, "policy": "lab-1"}, f"web/zap/http/{TARGET}/active/{PORT}"),
        "web.request-smuggling": ("smugglex", "scan", where, f"web/smugglex/http/{TARGET}/scan/{PORT}"),
        "web.cache-poisoning": ("web-cache-vulnerability-scanner", "scan", where, f"web/web-cache-vulnerability-scanner/http/{TARGET}/scan/{PORT}"),
        "web.hidden-parameters": ("param-finder", "guess", {**where, "page": "/"}, f"web/param-finder/http/{TARGET}/guess/{PORT}")}


def test_an_https_origin_gets_the_scans_whose_profile_takes_https_and_no_other():
    got = ranked([service(8443, "ssl/http"), *app(8443, "https")], [CRAWLED], environments=STAGING)
    assert {(c["rule"], c["inputs"]["scheme"]) for c in asked(got)} == {("web.zap-active", "https")}


@pytest.mark.parametrize("rule", sorted(ASKED))
def test_a_scan_that_finished_is_not_asked_for_again_and_one_that_failed_twice_stops(rule):
    lists = {"environments": STAGING, "api_definitions": [ENTRY]}
    before = ranked(NODES, [CRAWLED], **lists)
    assert rules_of(before) == ASKED
    its = [c for c in asked(before) if c["rule"] == rule]
    assert len(its) == ({"web.zap-active": len(module().POLICIES), "web.zap-api": len(module().API_POLICIES)}.get(rule, 1))
    assert rules_of(ranked(NODES, [CRAWLED, *map(done_as, its)], **lists)) == ASKED - {rule}
    # One finished policy stops no other.
    left = asked(ranked(NODES, [CRAWLED, *map(done_as, its[1:])], **lists))
    assert {c["rule"] for c in left} == ASKED and [c["key"] for c in left if c["rule"] == rule] == [its[0]["key"]]
    failed = [{**done_as(c), "failures": 2, "causes": ["tool_exit"]} for c in its]
    got = ranked(NODES, [CRAWLED], failed, **lists)
    assert rules_of(got) == ASKED - {rule} and "failed 2 times (tool_exit)" in notes(got)


def test_a_call_that_left_an_input_out_ran_at_the_profiles_default():
    """So a person's plain active scan counts, and a callback scan or a read-only API scan is no run of another word."""
    ran = job("web", "zap", "active", {"port": PORT})
    assert policies(ranked(NODES, [CRAWLED, ran])) == set(module().POLICIES) - {"lab-1"}
    assert rules_of(ranked(NODES, [CRAWLED, job("web", "zap", "active", {"port": PORT, "policy": "lab-oast-1", "oast": 1})])) == {"web.zap-active"}
    assert "lab-1" in policies(ranked(NODES, [CRAWLED, job("web", "zap", "active", {"port": PORT, "policy": "lab-oast-1", "oast": 1})]))
    entry = {**ENTRY, "methods": ["read", "write"]}
    left = asked(ranked((), [job("web", "zap", "api", {"port": PORT, "definition": SHA})], api_definitions=[entry]))
    assert {(c["inputs"]["methods"], c["inputs"]["policy"]) for c in left} == set(itertools.product(("read", "write"), module().API_POLICIES)) - {("read", "lab-1")}
    for (tool, name), words in ((("zap", "active"), ("scheme", "port", "policy")), (("zap", "api"), ("scheme", "port", "methods", "values", "policy")), (("smugglex", "scan"), ("scheme", "port")),
                                (("web-cache-vulnerability-scanner", "scan"), ("scheme", "port")), (("param-finder", "guess"), ("scheme", "port"))):
        inputs = profile.load("web", tool, catalog_profile=name).data["inputs"]
        assert {w: inputs[w]["default"] for w in words} == {w: module().DEFAULTS[w] for w in words}, tool


def test_each_attack_is_one_its_profile_takes_in_each_scheme_it_names_and_the_weights_price():
    cost = plan.load_weights(None, "all-1")["cost"]
    for row in module().ATTACKS:
        prof = profile.load("web", row.tool, catalog_profile=row.profile)
        assert set(prof.data["argv_by_profile"]) == set(row.schemes), row.rule
        for scheme in row.schemes:
            prof.values({"scheme": scheme, "port": PORT, **dict(row.inputs)})
            assert f"web/{row.tool}/{scheme}" in cost


def test_the_policies_are_every_plain_one_of_the_profile():
    def words(name):
        return profile.load("web", "zap", catalog_profile=name).data["inputs"]["policy"]["values"]
    assert set(module().POLICIES) == set(words("active")) - {"lab-oast-1"} and set(module().API_POLICIES) == set(words("api"))


def test_each_question_says_what_its_policy_sends_and_the_gravest_in_capitals():
    """A person signs the question and cannot sign for a name alone, so a policy added without its words is red."""
    said = module().SENDS
    assert set(said) == {*module().POLICIES, *module().API_POLICIES} and len(set(said.values())) == len(said)
    got = [c for c in asked(ranked(NODES, [CRAWLED], api_definitions=[ENTRY])) if c["tool"] == "zap"]
    assert {(c["profile"], c["inputs"]["policy"]) for c in got} == {*(("active", p) for p in module().POLICIES), *(("api", p) for p in module().API_POLICIES)}
    assert all(said[c["inputs"]["policy"]] in c["why"] for c in got)
    for policy, words in {"lab-1": "CHANGE OR DELETE EVERY ROW OF A TABLE", "crash": "CAN STOP A WEAK PROGRAM", "methods": "MOVE OR LOCK THE PAGE ITSELF", "xss": "STAYS",
                          "sql-time": "HOLDS A CONNECTION", "remote-file": "www.google.com"}.items():
        assert {p for p, text in said.items() if words in text} >= {policy}, policy


def test_the_attacks_rank_after_every_quicker_job_and_before_the_slow_ones():
    """Outside the lab the first attack uses knight-net up, so a scan that attacks nothing must not stand behind it."""
    got = ranked(NODES, [CRAWLED], environments=STAGING, api_definitions=[ENTRY])["candidates"]
    place = [1 if c["rule"] in ASKED else 2 if c["rule"].startswith("scout.look") or c["rule"] == "scout.every-port" else 0 for c in got]
    assert place == sorted(place) and {0, 1} <= set(place) and [c["rank"] for c in got] == list(range(1, len(got) + 1))


def test_outside_the_lab_a_plan_with_attacks_says_that_one_uses_the_network_up():
    away = "shop.example.com"
    nodes, done = json.loads(json.dumps([NODES, [CRAWLED]]).replace(TARGET, away))
    got = ranked(nodes, done, targets=[away])
    assert rules_of(got) == {"web.zap-active"} and [s["entry"] for s in got["skipped"] if "uses knight-net up" in s["why"]] == [away]
    assert "uses knight-net up" not in notes(ranked(NODES, [CRAWLED]))
    assert "uses knight-net up" not in notes(ranked_by(nodes, done, targets=[away]))


def test_every_question_of_one_target_stands_in_one_plan():
    """None waits behind sixteen that nobody signs."""
    entry = {**ENTRY, "methods": ["read", "write", "destructive"]}
    got = ranked(NODES, [CRAWLED], environments=STAGING, api_definitions=[entry])
    assert len(asked(got)) == len(module().POLICIES) + 3 * len(module().API_POLICIES) + 3 and "wait for the next plan" not in notes(got)


# --- they are questions -----------------------------------------------------------------------------------------


def test_every_attack_is_a_class_no_scope_starts_by_itself():
    for tool, name in {(r.tool, r.profile) for r in module().ATTACKS} | {("zap", "api")}:
        entry = tools.catalog()[tool]
        assert entry["profiles"][name] == "exploit" and "data_change" in entry["profile_never_auto"][name], tool
    assert {r.rule for r in module().ATTACKS if r.staging} == STAGED == {r.rule for r in module().ATTACKS if tools.catalog()[r.tool].get("staging_only")}


@pytest.mark.parametrize("daemon", [{}, {"web_daemon": "lanes"}], ids=["none named", "lanes"])
def test_without_knight_net_none_is_planned_and_a_note_stands_only_where_the_signer_meant_one(daemon):
    """The gate runs exploit class web work on knight-net alone, and one refused job stops the whole plan."""
    plain = ranked_by(NODES, [CRAWLED], **daemon)
    assert rules_of(plain) == set() and "knight-net" not in notes(plain) and {"zap", "api-map"} <= {c["tool"] for c in plain["candidates"]}
    for lists, said in (({"environments": STAGING}, "the scope marks this target staging, and"), ({"api_definitions": [ENTRY]}, "the scope lists an API definition here, and")):
        got = ranked_by(NODES, [CRAWLED], **daemon, **lists)
        assert rules_of(got) == set() and said in notes(got) and notes(got).count("runs on knight-net alone") == 1


# --- API definitions --------------------------------------------------------------------------------------------


def test_each_word_of_a_listed_definition_is_asked_for_once():
    got = asked(ranked(api_definitions=[{**ENTRY, "methods": ["write", "read"], "values": ["examples"]}]))
    where = {"scheme": "http", "port": PORT, "definition": SHA, "values": "examples"}
    assert [(c["rule"], c["inputs"], c["key"]) for c in got] == [("web.zap-api", {**where, "methods": w, "policy": p}, f"web/zap/http/{TARGET}/api/{PORT}/shop-api/{w}/{p}")
                                                               for w, p in sorted(itertools.product(("read", "write"), module().API_POLICIES))]
    assert all("knight input add" in c["why"] for c in got)


def test_a_scan_that_deletes_is_asked_for_at_a_staging_target_alone():
    entry = {**ENTRY, "methods": ["read", "destructive"]}
    assert {c["inputs"]["methods"] for c in asked(ranked(api_definitions=[entry]))} == {"read"}
    assert {c["inputs"]["methods"] for c in asked(ranked(api_definitions=[entry], environments=STAGING))} == {"read", "destructive"}


@pytest.mark.parametrize("more", [{"id": "other"}, {"sha256": "cd" * 32}])
def test_an_entry_the_harness_could_not_tell_from_another_plans_none_and_says_so(more):
    got = ranked(api_definitions=[ENTRY, {**ENTRY, **more}])
    assert asked(got) == [] and "beside another entry of the same id or the same definition" in notes(got)
    assert len(asked(ranked(api_definitions=[ENTRY, {**ENTRY, "id": "other", "sha256": "cd" * 32}]))) == 2 * len(module().API_POLICIES)


def test_a_person_s_scan_that_named_no_port_ran_on_port_80_and_counts():
    at_80 = [service(80), *app(80)]
    assert rules_of(ranked(at_80, [CRAWLED])) == {"web.zap-active"}
    assert policies(ranked(at_80, [CRAWLED, job("web", "zap", "active", {})])) == set(module().POLICIES) - {"lab-1"}
    twice = [{**job("web", "zap", "active", {}), "failures": 2, "causes": ["tool_exit"]}]
    assert policies(ranked(at_80, [CRAWLED], twice)) == set(module().POLICIES) - {"lab-1"}


def test_an_entry_in_another_spelling_or_for_an_ipv6_address_plans_none_and_says_so():
    got = ranked(api_definitions=[{**ENTRY, "target": "Juice-Shop.lab.test."}])
    assert asked(got) == [] and "in another spelling" in notes(got)
    six = ranked(targets=["2001:db8::1"], api_definitions=[{**ENTRY, "target": "2001:db8::1"}])
    assert asked(six) == [] and "over IPv6" in notes(six)


def test_an_entry_of_another_target_plans_nothing_here():
    got = ranked(api_definitions=[{**ENTRY, "target": OTHER}])
    assert asked(got) == [] and "api_definitions" not in notes(got)


# --- a staging target, held to the gate -------------------------------------------------------------------------

STAGE_IP, WWW_IP = "192.0.2.10", "192.0.2.20"
SCOPES = {
    "alone": (True, TARGET, {"targets": [TARGET], "environments": STAGING}),
    "production by word": (False, TARGET, {"targets": [TARGET], "environments": mark(TARGET, word="production")}),
    "no mark": (False, TARGET, {"targets": [TARGET]}),
    "both names marked": (True, TARGET, {"targets": [TARGET, OTHER], "environments": mark(TARGET, OTHER)}),
    "a production name with no address recorded": (False, TARGET, {"targets": [TARGET, OTHER], "environments": STAGING}),
    "both recorded apart": (True, TARGET, {"targets": [TARGET, OTHER], "environments": STAGING, "resolved": {TARGET: [STAGE_IP], OTHER: [WWW_IP]}}),
    "both recorded at one address": (False, TARGET, {"targets": [TARGET, OTHER], "environments": STAGING, "resolved": {TARGET: [STAGE_IP], OTHER: [STAGE_IP, WWW_IP]}}),
    "its own address not recorded": (False, TARGET, {"targets": [TARGET, OTHER], "environments": STAGING, "resolved": {OTHER: [WWW_IP]}}),
    "an address, marked": (True, STAGE_IP, {"targets": [STAGE_IP, WWW_IP], "environments": mark(STAGE_IP)}),
    "an address in a production range": (False, STAGE_IP, {"targets": [STAGE_IP, "192.0.2.0/24"], "environments": mark(STAGE_IP)}),
    "an address in a marked range too": (True, STAGE_IP, {"targets": [STAGE_IP, "192.0.2.0/24"], "environments": mark(STAGE_IP, "192.0.2.0/24")}),
    "a range alone marked": (False, STAGE_IP, {"targets": [STAGE_IP, "192.0.2.0/24"], "environments": mark("192.0.2.0/24")}),
    "an address beside a name elsewhere": (True, STAGE_IP, {"targets": [STAGE_IP, OTHER], "environments": mark(STAGE_IP), "resolved": {OTHER: [WWW_IP]}}),
    "a production name recorded twice": (False, TARGET, {"targets": [TARGET, OTHER], "environments": STAGING, "resolved": {TARGET: [STAGE_IP], OTHER: [STAGE_IP], "WWW.lab.test": []}}),
    "an address a production name has": (False, STAGE_IP, {"targets": [STAGE_IP, OTHER], "environments": mark(STAGE_IP), "resolved": {OTHER: [STAGE_IP]}}),
}


@needs_opa
@pytest.mark.parametrize("name", list(SCOPES))
def test_a_target_the_rule_calls_staging_is_one_the_gate_does(verified, name):  # noqa: F811 - fixture
    """The gate itself is asked, with a scan it allows but for the mark, at the target's own address."""
    want, target, sc = SCOPES[name]
    assert module().staging(target, module().node(sc)) is want
    catalog = (gate.repo_root() / gate.CATALOG).read_bytes()
    entry = b"    nmap:\n      lanes: [scout]\n"
    marked = catalog.replace(entry, b"    nmap:\n      staging_only:\n        reason: a test marks it\n      lanes: [scout]\n")
    whole = {**verified[0], "environments": [], **sc}
    answers = [gate.ask({**SCAN, "target": target, "resolved_address": at}, whole, catalog=marked) for at in sc.get("resolved", {}).get(target, [STAGE_IP])]
    staged = [not any("staging" in r for r in a.reasons) for a in answers]
    if name == "its own address not recorded":
        # The gate judges the one address the call carries; the rule does not know it, so it plans none.
        assert staged == [True]
    else:
        assert staged == [want] * len(answers), [a.reasons for a in answers]


def test_a_marked_target_that_could_share_an_address_with_an_unmarked_one_gets_a_note():
    got = ranked(NODES, [CRAWLED], targets=[TARGET, OTHER], environments=STAGING)
    assert rules_of(got) == {"web.zap-active"} and "a target it does not mark could share its address" in notes(got)
    assert "could share its address" not in notes(ranked(NODES, [CRAWLED])) + notes(ranked(NODES, [CRAWLED], environments=STAGING))


ENTRIES = st.sampled_from([TARGET, OTHER, STAGE_IP, WWW_IP, "192.0.2.0/24", "192.0.2.10/32", "2001:db8::1", "JUICE-SHOP.lab.test.", "x/y", 7, None])


@settings(max_examples=300, deadline=None)
@given(targets=st.lists(ENTRIES, max_size=4), marks=st.lists(ENTRIES, max_size=3), resolved=st.dictionaries(st.sampled_from([TARGET, OTHER]), st.lists(ENTRIES, max_size=2), max_size=2))
def test_a_scope_of_any_shape_never_breaks_the_rule_and_never_makes_production_staging(targets, marks, resolved):
    lists = {"targets": targets, "environments": [{"target": m, "environment": "staging"} for m in marks], "resolved": resolved}
    if module().staging(TARGET, lists):
        assert TARGET in [str(m).lower().rstrip(".") for m in marks]


# --- the client's letter ----------------------------------------------------------------------------------------


def test_a_job_of_work_the_letter_does_not_list_is_left_out_with_one_note_for_each_kind():
    whole = {"environments": STAGING, **LISTS}
    got = ranked(NODES, DONE, techniques=["scout/recon", "web/recon"], **whole)
    assert {c["lane"] for c in got["candidates"]} <= {"scout", "web"} and rules_of(got) == set()
    said = notes(got)
    for kind in ("web/scan", "web/exploit", "infra/scan", "mcp/scan", "scout/scan"):
        assert said.count(f"do not list {kind},") == 1, kind
    every = ranked(NODES, DONE, techniques=sorted({f"{lane}/{kind}" for (lane, _, _), kind in module().CLASSES.items()}), **whole)
    assert every["candidates"] == ranked(NODES, DONE, **whole)["candidates"]


def test_the_set_knows_the_kind_of_work_of_every_job_it_can_plan():
    cost = {tuple(k.split("/")[:2]) for k in plan.load_weights(None, "all-1")["cost"]}
    assert {(lane, tool) for lane, tool, _ in module().CLASSES} == cost
    for (_, tool, name), kind in module().CLASSES.items():
        entry = tools.catalog()[tool]
        assert kind == (entry["profiles"][name] if name else entry["class"]), (tool, name)


# --- the real gate ----------------------------------------------------------------------------------------------


@needs_opa
@pytest.mark.parametrize("autonomy", [{"level": "ask"}, {"level": "autonomous", "allow_never_auto": ["data_change", "off_plan"]}], ids=["ask", "all the scope can allow"])
def test_the_real_gate_asks_for_a_signature_for_every_one_of_them(home, tmp_path, keys, autonomy):  # noqa: F811
    scan("top1000")
    crawled()
    path = signed(tmp_path, keys, web_daemon="knight-net", autonomy=autonomy, environments=STAGING, api_definitions=[{**ENTRY, "methods": ["read", "write", "destructive"]}])
    doc = plan.make("lab-001", path, keys[1], rules="all-1")
    waiting = doc["recorded"]["gate_preflight"]["needs_signature"]
    assert rules_of(doc) == ASKED and len(asked(doc)) == len(module().POLICIES) + 3 * len(module().API_POLICIES) + 3
    assert {c["rank"] for c in asked(doc)} == set(waiting)
    assert plan.check(doc, keys[1]) == [] and plan.against_chain(doc)["problems"] == []


@needs_opa
@pytest.mark.parametrize("sc", [
    {"techniques": ["scout/recon"]}, {"techniques": []}, {"environments": mark(TARGET, word="production")}, {"environments": STAGING, "targets": [TARGET, OTHER]},
    {"api_definitions": [{**ENTRY, "methods": ["read", "write", "destructive"]}]},
    {"web_daemon": "lanes", "environments": STAGING, "api_definitions": [ENTRY]}], ids=["recon alone", "nothing", "production", "a second name", "deletes in production", "no knight-net"])
def test_a_scope_that_allows_less_still_gets_a_plan(home, tmp_path, keys, sc):  # noqa: F811
    """One job the gate refuses stops the whole plan, so each of these would leave the operator with none."""
    scan("top1000")
    crawled()
    doc = plan.make("lab-001", signed(tmp_path, keys, **{"web_daemon": "knight-net", **sc}), keys[1], rules="all-1")
    assert plan.check(doc, keys[1]) == []
    assert not rules_of(doc) & STAGED


def test_the_rules_read_the_scope_through_the_sets_own_ranking_and_change_nothing_they_read():
    sc = {"targets": [TARGET], "environments": STAGING, "api_definitions": [ENTRY], "accounts": [{"id": "a", "password": "x"}]}
    before = copy.deepcopy(sc)
    held = module().node(sc)
    assert sc == before and "accounts" not in held and "base_path" not in held["api_definitions"][0]
