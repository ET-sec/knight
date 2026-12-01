"""A rule set may cap how often a failed job is proposed again; web-1 keeps its own crawl cap and its wording.

The catalog holds no fuzz class, so the capped job here comes from a stand-in set registered inside each test and
never shipped: web-1's rules plus one job in lane `re` with a made-up tool, a cap of two, failures grouped by lane,
tool and target with the inputs ignored. The stand-in declares this file as its own module, where register reads its
entry and cap number and where its job rule and advisor filter apply the cap with knight.rules.caps, which it declares.
Everything runs through `plan.compute` on the frozen lab plan's recorded inputs, which is pure, so no gate, chain or
container is needed.
"""

import ast
import copy
import dataclasses

import pytest
from test_plan_frozen import frozen
from test_rules_hashing import SRC, own_entry

from knight import graph, plan, rules
from knight.rules import caps, web_1

TARGET = "juice-shop.lab.test"
OTHER = "other.lab.test"
STAND_IN = "stand-in-1"
FUZZ = "re/fuzzer-x/deep"
WHY = "a stand-in fuzz job, proposed once per target"
# The stand-in set declares this file as its own module, so its cap number is read here.
FAILURE_CAP = 2


def fuzz_jobs(target, done, nodes, failed):
    """web-1's jobs for the target and one fuzz job, whatever has failed: the cap, never the rule, drops it."""
    jobs, notes = web_1._rule_jobs(target, done, nodes, failed)
    fuzz = {"rule": "re.stand-in-fuzz", "lane": "re", "tool": "fuzzer-x", "profile": None, "mode": "deep", "inputs": {"depth": 3}, "suffix": "", "why": WHY}
    return [*jobs, fuzz], notes


def by_lane_tool_target(job):
    return (job["lane"], job["tool"], job["target"])


def by_lane_tool(job):
    return (job["lane"], job["tool"])


# The stand-in's cap key; register_stand_in sets it with the cap.
CAP_KEY = by_lane_tool_target


def capped_fuzz_jobs(target, done, nodes, failed):
    """The stand-in's job rule: fuzz_jobs with the cap applied after it, as a capped set's own module applies it."""
    jobs, notes = fuzz_jobs(target, done, nodes, failed)
    kept, more = caps.capped(jobs, target, failed, FAILURE_CAP, CAP_KEY)
    return kept, [*notes, *more]


def capped_advisor_filter(ranked, failed):
    """The stand-in's advisor filter: the advisor's proposals held to the same cap, after the ranking."""
    return caps.capped_advisor(ranked, failed, FAILURE_CAP, CAP_KEY)


def stand_in_modules() -> tuple[str, ...]:
    """This file first, as the set's own module, then the cap's code and web-1's modules."""
    return (__name__, "knight.rules.caps", *rules.get("web-1").modules)


def register_stand_in(monkeypatch, cap: int = 2, key=by_lane_tool_target) -> rules.RuleSet:
    """Register the stand-in with this cap and key, its cap number and entry written in this file, its own module."""
    monkeypatch.setattr(rules, "RULE_SETS", dict(rules.RULE_SETS))
    monkeypatch.setitem(globals(), "FAILURE_CAP", cap)
    monkeypatch.setitem(globals(), "CAP_KEY", key)
    stand_in = own_entry(monkeypatch, dataclasses.replace(rules.get("web-1"), id=STAND_IN, modules=stand_in_modules(), jobs=capped_fuzz_jobs, advisor_filter=capped_advisor_filter, failure_cap=cap, cap_key=key))
    rules.register(stand_in)
    return stand_in


def recorded(failed, targets=(TARGET,)):
    """The frozen lab plan's inputs with these failed jobs, the scope's targets, and a cost for the fuzz job."""
    rec = copy.deepcopy(frozen()["recorded"])
    rec["failed"] = failed
    rec["scope"]["targets"] = list(targets)
    rec["weights"]["cost"][FUZZ] = 6
    return rec


def failure(target=TARGET, failures=1, causes=("tool_exit",), inputs=None, lane="re", tool="fuzzer-x"):
    return {"lane": lane, "tool": tool, "target": target, "inputs": inputs if inputs is not None else {"depth": 3}, "failures": failures, "causes": list(causes)}


def fuzz_keys(doc):
    return [c["key"] for c in doc["candidates"] if c["lane"] == "re"]


def test_a_fuzz_job_is_not_reproposed_past_its_failure_cap(monkeypatch):
    register_stand_in(monkeypatch)
    assert fuzz_keys(plan.compute(recorded([]), STAND_IN)) == [f"{FUZZ}/{TARGET}"]
    # Two failed records of the job, with other inputs each: the cap groups by lane, tool and target alone.
    two = [failure(inputs={"depth": 3}), failure(inputs={"depth": 5}, causes=("parser",))]
    doc = plan.compute(recorded(two), STAND_IN)
    assert fuzz_keys(doc) == []
    why = "re/fuzzer-x/deep failed 2 times (parser, tool_exit), at the cap of 2 this rule set sets, so no rule plans it again; run it by hand to retry"
    assert doc["skipped"] == [{"entry": TARGET, "why": why}]
    # web-1's own candidates are untouched by the stand-in's cap.
    web = plan.compute(recorded(two), "web-1")
    assert [c["key"] for c in doc["candidates"]] == [c["key"] for c in web["candidates"]] == [c["key"] for c in frozen()["candidates"]]


def test_one_failure_below_the_cap_is_still_proposed(monkeypatch):
    register_stand_in(monkeypatch)
    doc = plan.compute(recorded([failure()]), STAND_IN)
    assert fuzz_keys(doc) == [f"{FUZZ}/{TARGET}"] and doc["skipped"] == []
    # A cap of three lets two failures through and stops three.
    rules.RULE_SETS.pop(STAND_IN)
    register_stand_in(monkeypatch, cap=3)
    assert fuzz_keys(plan.compute(recorded([failure(failures=2)]), STAND_IN)) == [f"{FUZZ}/{TARGET}"]
    assert fuzz_keys(plan.compute(recorded([failure(failures=3)]), STAND_IN)) == []


def test_a_failure_on_another_target_does_not_count(monkeypatch):
    register_stand_in(monkeypatch)
    doc = plan.compute(recorded([failure(target=OTHER, failures=2)], targets=(TARGET, OTHER)), STAND_IN)
    assert fuzz_keys(doc) == [f"{FUZZ}/{TARGET}"]
    assert [s["entry"] for s in doc["skipped"]] == [OTHER]
    # Another lane or tool on the same target is another job.
    for other in (failure(lane="scout", failures=2), failure(tool="fuzzer-y", failures=2)):
        assert fuzz_keys(plan.compute(recorded([other]), STAND_IN)) == [f"{FUZZ}/{TARGET}"]
    # The cap counts one target's failures even for a key that leaves the target out.
    rules.RULE_SETS.pop(STAND_IN)
    register_stand_in(monkeypatch, key=by_lane_tool)
    doc = plan.compute(recorded([failure(target=OTHER, failures=2)], targets=(TARGET, OTHER)), STAND_IN)
    assert fuzz_keys(doc) == [f"{FUZZ}/{TARGET}"] and [s["entry"] for s in doc["skipped"]] == [OTHER]


@pytest.mark.parametrize("causes", [("docker",), ("output_cap",), ("knight_timeout",), ("harness",), ("output_manifest",), ("sandbox_violation",), ("egress_proxy",), ("docker", "tool_exit"), ()])
def test_only_counted_causes_reach_the_cap(monkeypatch, causes):
    register_stand_in(monkeypatch)
    doc = plan.compute(recorded([failure(failures=5, causes=causes)]), STAND_IN)
    assert fuzz_keys(doc) == [f"{FUZZ}/{TARGET}"] and doc["skipped"] == []


def test_the_cap_counts_the_causes_the_graph_counts():
    assert caps.COUNTED == graph.COUNTED_FAILURES == ("tool_exit", "parser", "secrets_capped")


def test_web_1_crawl_cap_text_is_unchanged(monkeypatch):
    web = rules.get("web-1")
    assert (web.failure_cap, web.cap_key) == (None, None) and web_1.CRAWL_MAX_FAILURES == 2
    crawl = failure(lane="web", tool="scrapling", failures=2, causes=("parser", "tool_exit"), inputs={"max_pages": 50, "port": 3000, "scheme": "http"})
    doc = plan.compute(recorded([crawl]), "web-1")
    why = "the crawl of http port 3000 failed 2 times (the parser refused its output, or the crawler exited with an error), so no rule plans it again; run it by hand to retry"
    assert doc["skipped"] == [{"entry": TARGET, "why": why}]
    assert [c["key"] for c in doc["candidates"]] == ["scout/naabu/top1000/juice-shop.lab.test"]
    # A failed job of another lane, which a knight-plan/2 plan now records, changes nothing web-1 plans.
    others = [failure(failures=9), failure(lane="scout", tool="nmap", failures=9, inputs={"port_profile": "top100"})]
    assert plan.compute(recorded(others), "web-1") == plan.compute(recorded([]), "web-1")
    # The stand-in caps its fuzz job and leaves web-1's crawl note as web-1 writes it.
    register_stand_in(monkeypatch)
    assert {"entry": TARGET, "why": why} in plan.compute(recorded([crawl]), STAND_IN)["skipped"]


def test_web_1_stops_a_crawl_the_target_floods_with_secrets():
    # A pin of web-1's skip-note wording for a secrets_capped flood, not of the counting. recorded([crawl]) hands the
    # graph's failed list straight to plan.compute with failures already 2, so this test does not exercise graph.build,
    # where an uncounted cause would be dropped; it would pass whether or not secrets_capped is counted. That
    # secrets_capped is a counted cause is pinned by test_a_crawl_the_target_floods_with_secrets_is_counted (graph) and
    # test_the_cap_counts_the_causes_the_graph_counts. web-1 is frozen, so its skip note names the cause by its bare word
    # (the fallback a frozen rule set uses); a prose phrase for it belongs in the next web rule set version.
    crawl = failure(lane="web", tool="scrapling", failures=2, causes=("secrets_capped",), inputs={"max_pages": 50, "port": 3000, "scheme": "http"})
    doc = plan.compute(recorded([crawl]), "web-1")
    why = "the crawl of http port 3000 failed 2 times (secrets_capped), so no rule plans it again; run it by hand to retry"
    assert doc["skipped"] == [{"entry": TARGET, "why": why}]
    assert [c["key"] for c in doc["candidates"]] == ["scout/naabu/top1000/juice-shop.lab.test"]


@pytest.mark.parametrize(("cap", "key"), [(2, None), (None, by_lane_tool_target), (0, by_lane_tool_target), (True, by_lane_tool_target), ("2", by_lane_tool_target)])
def test_a_cap_needs_a_whole_number_and_a_key(monkeypatch, cap, key):
    monkeypatch.setattr(rules, "RULE_SETS", dict(rules.RULE_SETS))
    bad = dataclasses.replace(rules.get("web-1"), id=STAND_IN, failure_cap=cap, cap_key=key)
    with pytest.raises(rules.RuleSetError, match="^rule set 'stand-in-1' needs both a failure cap of at least 1 and a cap key, or neither$"):
        rules.register(bad)
    assert STAND_IN not in rules.RULE_SETS


def test_a_capped_set_takes_its_cap_number_from_its_own_module(monkeypatch):
    monkeypatch.setattr(rules, "RULE_SETS", dict(rules.RULE_SETS))
    own = dataclasses.replace(rules.get("web-1"), id=STAND_IN, modules=stand_in_modules(), jobs=fuzz_jobs, failure_cap=3, cap_key=by_lane_tool_target)
    with pytest.raises(rules.RuleSetError, match=rf"^rule set 'stand-in-1' caps failures at 3 and FAILURE_CAP in its own module {__name__} is 2$"):
        rules.register(own)
    assert STAND_IN not in rules.RULE_SETS
    rules.register(own_entry(monkeypatch, dataclasses.replace(own, failure_cap=FAILURE_CAP)))
    assert rules.get(STAND_IN).failure_cap == 2


def test_a_cap_number_that_is_not_a_whole_number_in_its_own_module_is_refused(monkeypatch):
    # 2.0 equals 2, so only the type check refuses it.
    monkeypatch.setattr(rules, "RULE_SETS", dict(rules.RULE_SETS))
    monkeypatch.setitem(globals(), "FAILURE_CAP", 2.0)
    own = dataclasses.replace(rules.get("web-1"), id=STAND_IN, modules=stand_in_modules(), jobs=fuzz_jobs, failure_cap=2, cap_key=by_lane_tool_target)
    with pytest.raises(rules.RuleSetError, match=rf"^rule set 'stand-in-1' caps failures at 2 and FAILURE_CAP in its own module {__name__} is 2\.0$"):
        rules.register(own)
    assert STAND_IN not in rules.RULE_SETS


def proposal(target=TARGET, inputs=None, n=1):
    return {"n": n, "lane": "re", "tool": "fuzzer-x", "profile": None, "ref": "target#1", "target": target, "inputs": inputs if inputs is not None else {"depth": 7}, "cost_key": FUZZ, "why": "the advisor asks for a deeper fuzz"}


def test_an_advisor_proposal_is_not_planned_past_the_failure_cap(monkeypatch):
    register_stand_in(monkeypatch)
    two = [failure(inputs={"depth": 3}), failure(inputs={"depth": 5}, causes=("parser",))]
    rec = recorded(two) | {"advisor_proposals": [proposal()]}
    doc = plan.compute(rec, STAND_IN)
    assert fuzz_keys(doc) == []
    why = "re/fuzzer-x/deep failed 2 times (parser, tool_exit), at the cap of 2 this rule set sets, so no rule plans it again; run it by hand to retry"
    assert doc["skipped"] == [{"entry": TARGET, "why": f"advisor proposal 1: {why}"}, {"entry": TARGET, "why": why}]
    # The ranks run from 1 with no gap, and the selected key is the first candidate's.
    assert [c["rank"] for c in doc["candidates"]] == list(range(1, len(doc["candidates"]) + 1))
    assert doc["selected"] == doc["candidates"][0]["key"]
    assert doc["candidates"] == plan.compute(recorded(two), STAND_IN)["candidates"]
    # Below the cap the proposal is planned, and web-1, which sets no cap, plans it whatever has failed.
    below = plan.compute(recorded([failure()]) | {"advisor_proposals": [proposal()]}, STAND_IN)
    assert sorted(c["origin"] for c in below["candidates"] if c["lane"] == "re") == ["advisor", "rule"]
    assert [c["origin"] for c in plan.compute(rec, "web-1")["candidates"] if c["lane"] == "re"] == ["advisor"]


def test_the_cap_notes_come_after_the_rules_own_notes(monkeypatch):
    # plan.compute sorts the skipped list, so the stand-in's capped job rule is called directly to pin the order it gives.
    stand_in = register_stand_in(monkeypatch)
    rec = recorded([])
    crawl = failure(lane="web", tool="scrapling", failures=2, inputs={"max_pages": 50, "port": 3000, "scheme": "http"})
    jobs, notes = stand_in.jobs(TARGET, rec["done"], rec["graph"]["nodes"], [crawl, failure(failures=2)])
    assert not [j for j in jobs if j["lane"] in ("re", "web")]
    assert notes == [
        {"entry": TARGET, "why": "the crawl of http port 3000 failed 2 times (the crawler exited with an error), so no rule plans it again; run it by hand to retry"},
        {"entry": TARGET, "why": "re/fuzzer-x/deep failed 2 times (tool_exit), at the cap of 2 this rule set sets, so no rule plans it again; run it by hand to retry"},
    ]


def test_an_edit_to_the_registry_package_cannot_lift_a_cap(monkeypatch):
    # A capped set applies its cap in its own module, which the plan's rules_sha256 covers: its job rule and its advisor
    # filter read the cap number there. The registry holds the cap as data and runs none of it, so an edit there, to a
    # registered set's cap or to RuleSet's code, plans the same.
    stand_in = register_stand_in(monkeypatch)
    two = [failure(inputs={"depth": 3}), failure(inputs={"depth": 5}, causes=("parser",))]
    rec = recorded(two) | {"advisor_proposals": [proposal()]}
    capped = plan.compute(rec, STAND_IN)
    assert fuzz_keys(capped) == [] and len(capped["skipped"]) == 2
    monkeypatch.setitem(rules.RULE_SETS, STAND_IN, dataclasses.replace(stand_in, failure_cap=99))
    monkeypatch.setattr(rules.RuleSet, "job_rule", lambda self: self.jobs, raising=False)
    assert plan.compute(rec, STAND_IN) == capped
    # Neither the registry nor the planner, which no plan hashes, imports or names the code that applies a cap. A
    # local called `capped` (plan._advisor_replay holds one) is not that code, so a bare `capped` counts only when
    # imported or read as an attribute. Every part of a dotted import counts, so `import knight.rules.caps as _k`
    # names caps, and a star import counts its module's parts.
    for path in (SRC / "rules" / "__init__.py", SRC / "plan.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        names = {n.attr if isinstance(n, ast.Attribute) else n.id for n in ast.walk(tree) if isinstance(n, (ast.Attribute, ast.Name))}
        attrs = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
        imported: set[str | None] = set()
        for n in ast.walk(tree):
            if isinstance(n, (ast.Import, ast.ImportFrom)):
                for a in n.names:
                    imported.update((*a.name.split("."), a.asname))
                    if a.name == "*":
                        imported.update((getattr(n, "module", None) or "").split("."))
        assert names & {"caps", "capped_advisor", "capping"} == set(), path
        assert (imported | attrs) & {"caps", "capped", "capped_advisor", "capping"} == set(), path


def test_capped_advisor_numbers_the_ranks_again_and_selects_the_first_candidate_left():
    # The lab plan ranks no advisor candidate first, so capped_advisor is called directly: the first candidate, an
    # advisor proposal at the cap, is dropped, and the rule candidate behind it becomes rank 1 and the selected key.
    adv = {"rank": 1, "origin": "advisor", "proposal": 1, "lane": "re", "tool": "fuzzer-x", "profile": None, "key": f"{FUZZ}/{TARGET}/a", "target": TARGET, "inputs": {"depth": 7}}
    rule = {"rank": 2, "origin": "rule", "lane": "web", "tool": "scrapling", "profile": "fetch", "key": f"web/scrapling/http/{TARGET}/b", "target": TARGET, "inputs": {}}
    ranked = {"candidates": [adv, rule], "skipped": [], "selected": adv["key"]}
    out = caps.capped_advisor(ranked, [failure(failures=2)], 2, by_lane_tool_target)
    assert out["candidates"] == [{**rule, "rank": 1}]
    assert out["selected"] == rule["key"]
    why = "re/fuzzer-x/deep failed 2 times (tool_exit), at the cap of 2 this rule set sets, so no rule plans it again; run it by hand to retry"
    assert out["skipped"] == [{"entry": TARGET, "why": f"advisor proposal 1: {why}"}]
    # With every candidate dropped, nothing is selected.
    alone = caps.capped_advisor({"candidates": [adv], "skipped": [], "selected": adv["key"]}, [failure(failures=2)], 2, by_lane_tool_target)
    assert (alone["candidates"], alone["selected"]) == ([], None)
