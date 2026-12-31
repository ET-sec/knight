"""The knowledge base in a plan's inputs (decision D3-A of milestone M7's pull request 3): read once, recorded by file and
by row, and named by file when it moved."""

import copy
import io
import shutil
import tokenize
from pathlib import Path

import pytest

from knight import decision, kb, plan

ROOT = Path(__file__).resolve().parents[1]
A = "a" * 64
SCOPE = {"engagement": "lab-001", "autonomy": {"level": "ask"}, "halted": False, "excluded": [], "flagged_decoys": [], "artifacts": [{"id": "x", "sha256": A}]}


def recorded(rules="re-2", **more):
    held = {"scope": SCOPE, "scope_signature": None, "graph": {"nodes": [], "edges": []}, "done": [], "failed": [], "chain_head": None,
            "weights": plan.load_weights(None, rules), "advisor_proposals": [], "exec_sha256": {}}
    return {**held, **({"knowledge_base": plan._kb_read()} if rules == "re-2" else {}), **more}


@pytest.fixture
def moved_kb(tmp_path, monkeypatch):
    """A copy of config/kb/ this test may change, in place of the checkout's."""
    shutil.copytree(ROOT / "config/kb", tmp_path / "kb")
    monkeypatch.setattr(kb, "folder", lambda root=None: tmp_path / "kb")
    return tmp_path / "kb"


def test_a_plan_under_re_2_records_each_kb_file_by_hash_and_every_other_plan_none():
    doc = plan._assemble("lab-001", recorded(), "re-2")
    held = doc["inputs"]["knowledge_base"]
    assert sorted(held["kb_files"]) == ["cwe-125.yaml", "cwe-134.yaml", "cwe-190.yaml", "cwe-416.yaml", "cwe-787.yaml"]
    assert held["kb_rows_read"] == len(kb.by_sink(kb.load())) and len(held["kb_tree_sha256"]) == 64 and held["intel_rows_read"] is None
    other = plan._assemble("lab-001", recorded("re-1"), "re-1")
    assert other["inputs"]["knowledge_base"] == {"kb_tree_sha256": None, "kb_rows_read": None, "intel_snapshot_sha256": None, "intel_rows_read": None} and "places" not in other


@pytest.mark.parametrize("rules, change", [("re-1", {"knowledge_base": {"files": {}, "rows": {}}}), ("web-1", {"knowledge_base": {"files": {}, "rows": {}}})])
def test_a_set_that_reads_no_kb_refuses_a_plan_that_holds_one(rules, change):
    with pytest.raises(plan.PlanError, match="plans from the knowledge base and no other set reads it"):
        plan._assemble("lab-001", recorded(rules, **change), rules)


def test_re_2_refuses_a_plan_with_no_kb_or_one_that_holds_neither_files_nor_rows():
    bare = recorded()
    del bare["knowledge_base"]
    with pytest.raises(plan.PlanError, match="needs it"):
        plan._assemble("lab-001", bare, "re-2")
    for wrong in (None, {}, {"files": [], "rows": {}}, {"files": {"cwe-125.yaml": 5}, "rows": {}}, {"files": {}}):
        with pytest.raises(plan.PlanError, match="no files by hash and no rows"):
            plan._assemble("lab-001", recorded(knowledge_base=wrong), "re-2")


def test_plan_check_names_the_kb_file_that_moved(moved_kb):
    held = recorded()
    assert plan._kb_problems(held) == []
    entry = moved_kb / "cwe-787.yaml"
    entry.write_text(entry.read_text(encoding="utf-8") + "# one more line\n", encoding="utf-8")
    [said] = plan._kb_problems(held)
    assert "knowledge base file 'cwe-787.yaml' changed since this plan was made" in said and "make a new plan" in said
    (moved_kb / "cwe-134.yaml").unlink()
    assert ["'cwe-134.yaml' was read for this plan and is not in this checkout" in line for line in plan._kb_problems(held)] == [True, False]
    entry.write_text("no: entry\n", encoding="utf-8")
    [said] = plan._kb_problems(held)
    assert said.startswith("the knowledge base cannot be read: config/kb/cwe-787.yaml: ")


def test_rows_that_are_not_the_ones_the_files_give_are_named():
    held = copy.deepcopy(recorded())
    held["knowledge_base"]["rows"]["memcpy"] = ["kb-cwe-134"]
    assert plan._kb_problems(held) == ["the recorded knowledge base rows are not the ones its files give"]


def test_check_says_the_places_and_the_kb_file_that_moved(moved_kb, monkeypatch):
    # check's own road, with the scope's signature taken as good: that half has tests of its own.
    monkeypatch.setattr(plan, "_scope_signature_problem", lambda recorded, pub, history: None)
    nodes = [{"id": f"artifact:{A}", "kind": "artifact", "sha256": A, "entered": "added", "author": "tester"}, {"id": f"sinks:{A}", "kind": "sink_stage", "artifact": A, "kept": 1, "capped": 0, "functions_dropped": 0, "names_dropped": 0, "functions": 1, "callers_dropped": 0, "analysis": "finished", "error_marks": 0},
             {"id": "sink:1", "kind": "sink_candidate", "artifact": A, "segment": 0, "address": "0x1", "kb_ids": ["kb-cwe-787"], "calls": 2, "rank": 1}]
    jobs = [{"lane": "re", "tool": tool, "profile": prof, "artifact": A, "inputs": {"artifact": A}} for tool, prof in (("re-identify", "identify"), ("ghidra", "export"))]
    doc = plan._assemble("lab-001", recorded(graph={"nodes": nodes, "edges": []}, done=jobs), "re-2")
    assert [p["address"] for p in doc["places"]] == ["0x1"]
    own = [line for line in plan.check(doc, Path("unused")) if "scope schema" not in line]
    assert own == []
    forged = copy.deepcopy(doc)
    forged["places"][0]["address"] = "0x2"
    assert "places differs when recomputed" in plan.check(forged, Path("unused"))
    entry = moved_kb / "cwe-125.yaml"
    entry.write_text(entry.read_text(encoding="utf-8") + "#\n", encoding="utf-8")
    assert [line for line in plan.check(doc, Path("unused")) if "cwe-125.yaml" in line]


def test_the_plans_chain_entry_holds_the_places_and_no_other_sets_entry_does(monkeypatch):
    wrote = []
    monkeypatch.setattr(decision.audit, "append", lambda engagement, kind, data, check=None: wrote.append(data) or {"seq": 1})
    nodes = [{"id": f"artifact:{A}", "kind": "artifact", "sha256": A, "entered": "added", "author": "tester"},
             {"id": f"sinks:{A}", "kind": "sink_stage", "artifact": A, "kept": 1, "capped": 0, "functions_dropped": 0, "names_dropped": 0, "functions": 1, "callers_dropped": 0, "analysis": "finished", "error_marks": 0},
             {"id": "sink:1", "kind": "sink_candidate", "artifact": A, "segment": 1, "address": "0x1", "kb_ids": ["kb-cwe-787"], "calls": 2, "rank": 1}]
    doc = plan._assemble("lab-001", recorded(graph={"nodes": nodes, "edges": []}), "re-2")
    decision.record_plan(doc, "x.json")
    decision.record_plan(plan._assemble("lab-001", recorded("re-1"), "re-1"), "y.json")
    # The six keys, spelled out: a report (knight.report's _places) refuses a place in any other form.
    assert wrote[0]["places"] == [{"artifact": A, "rank": 1, "segment": 1, "address": "0x1", "kb_ids": ["kb-cwe-787"], "calls": 2}] and "places" not in wrote[1]


def test_no_f_string_of_the_command_needs_python_3_12():
    """An f-string inside an f-string with the same quotes is a syntax error on Python 3.11, which Knight
    promises, and the tests here run on 3.12. ast can not tell, since feature_version checks no quotes; the tokens can."""
    outer, found = [], []
    source = (ROOT / "src" / "knight" / "cli.py").read_text(encoding="utf-8")
    if not hasattr(tokenize, "FSTRING_START"):
        return  # an older Python: importing the module is the check
    for token in tokenize.generate_tokens(io.StringIO(source).readline):
        if token.type == tokenize.FSTRING_START:
            quote = token.string.lstrip("rRfFbBuU")
            found += [token.start[0]] if quote in outer else []
            outer.append(quote)
        elif token.type == tokenize.FSTRING_END:
            outer.pop()
        elif token.type == tokenize.STRING and outer and token.string.lstrip("rRbBuU")[0] in {q[0] for q in outer if len(q) == 1}:
            found.append(token.start[0])
    assert found == []


def test_the_graph_is_built_from_the_rows_the_plan_records(monkeypatch):
    # make and against_chain hand graph.build the rows and nothing else of the knowledge base; under every other set nothing.
    held = recorded()
    assert plan._kb_rows(held) == {"kb": held["knowledge_base"]["rows"]} and plan._kb_rows(recorded("re-1")) == {}
    source = (ROOT / "src" / "knight" / "plan.py").read_text(encoding="utf-8")
    assert source.count("graph.build(") == source.count("**_kb_rows(") == 3


def test_kb_read_gives_loads_entries_and_the_hash_of_each_file():
    import hashlib

    entries, files = kb.read()
    assert entries == kb.load() and files == {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (ROOT / "config/kb").glob("*.yaml")}


@pytest.mark.parametrize("rules, tool, done", [("re-1", "re-identify", []), ("re-2", "ghidra", [{"lane": "re", "tool": "re-identify", "profile": "identify", "artifact": A, "inputs": {"artifact": A}}])])
def test_a_planned_job_on_a_binary_is_recorded_and_claimed_by_that_binary_alone(monkeypatch, rules, tool, done):
    """record_plan asked every candidate for a target, a binary's job has none, and no plan for one could be
    written into the chain. From the plan to its entry to the claim, and a call that names another binary is refused."""
    other = "b" * 64
    scope = {**SCOPE, "artifacts": [{"id": "x", "sha256": A}, {"id": "y", "sha256": other}]}
    node = {"id": f"artifact:{A}", "kind": "artifact", "sha256": A, "entered": "added", "author": "tester"}
    doc = plan._assemble("lab-001", recorded(rules, scope=scope, graph={"nodes": [node], "edges": []}, done=done), rules)
    wrote = []
    monkeypatch.setattr(decision.audit, "append", lambda engagement, kind, data, check=None: wrote.append(data) or {"seq": 0})
    decision.record_plan(doc, "x.json")
    [kept] = wrote[0]["candidates"]
    assert (kept["tool"], kept["subject_kind"], kept["artifact"], kept["inputs"]) == (tool, "artifact", A, {"artifact": A}) and "target" not in kept

    entries = [{"seq": 0, "hash": "0" * 64, "engagement": "lab-001", "kind": decision.PLAN, "data": wrote[0]}]
    [call] = plan.calls(doc, "r1")
    ref = decision.plan_ref(call)
    assert "target" not in call and (call["subject_kind"], call["artifact"]) == ("artifact", A)
    refused, claim = decision.claim_check(entries, call, ref, scope)
    assert refused is None and claim["artifact"] == A and claim["plan_entry"] == 0 and "target" not in claim
    for change in ({"artifact": other}, {"artifact": other, "inputs": {"artifact": other}}, {"inputs": {"artifact": other}}, {"subject_kind": "host"}):
        why, claim = decision.claim_check(entries, {**call, **change}, ref, scope)
        assert why is not None and claim["plan_entry"] is None, change
