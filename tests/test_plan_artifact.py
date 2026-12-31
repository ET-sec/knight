"""A binary can be planned: rule set re-1 from the signed scope's artifacts to a plan,
its entry in the chain, its claim and the call itself.

Nothing here reaches a VM or a daemon: tests/test_artifact.py's stand-in for knight-re answers. The profile and the
catalog are the shipped ones, with one word of the catalog changed, since the identify tool is proposed. Every test
failed before.
"""
import importlib
import json

import pytest
import yaml

import sealed
from knight import (artifacts, audit, batch, binding, cli, confine, decision, estimate, failure, graph, joust, notes, plan, profile, records, rules, run, tools)
from opabin import needs_opa
from test_artifact import (BINARY, CHILD, ENGAGEMENT, GRANDCHILD, ROW, SHA256, binary, chain_of, identified, lab, said, signed_scope, vm)  # noqa: F401 - fixtures
from test_scope import EXAMPLE


class _Late:
    """A module of the rules, imported when a test first reads it, so this file loads where the rule set is not there yet
    and each test fails by itself."""

    def __init__(self, name):
        self.name = name

    def __getattr__(self, field):
        return getattr(importlib.import_module(f"knight.rules.{self.name}"), field)


re_1, re_1_set = _Late("re_1"), _Late("re_1_set")
# What Knight ships, taken before a fixture stands in: test_artifact's `vm` gives every call of the lane a stand-in's profile.
SHIPPED_CATALOG, SHIPPED_PROFILE = binding.read_catalog, profile.read


@pytest.fixture
def current(monkeypatch):
    """The identify tool as Knight ships it, current in the catalog (the maintainer's decision of 2026-12-31), and a
    record of a memory kill ruled."""
    changed = SHIPPED_CATALOG()
    assert tools.parse_catalog(changed)["re-identify"]["status"] == "current"
    monkeypatch.setattr(binding, "read_catalog", lambda root=None: changed)
    # A plan hashes what a call runs from the catalog parsed, and the run from its bytes: one file, so one change for both.
    monkeypatch.setattr(tools, "catalog", lambda root=None: tools.parse_catalog(changed))
    monkeypatch.setattr(profile, "read", SHIPPED_PROFILE)
    monkeypatch.setattr(confine, "MEMORY_RECORD", "exit_137")


KEY = f"re/re-identify/identify/{SHA256}"
WEIGHTS = {"cost": {"re/re-identify/identify": 1}}


@needs_opa
def test_a_one_artifact_scope_emits_re_identify_on_a_fixture_catalog_and_plan_check_reproduces(lab, binary, current):
    artifacts.add(binary, lab[2])
    doc = plan.make(ENGAGEMENT, lab[0], lab[1], rules="re-1")
    (candidate,) = doc["candidates"]
    assert doc["rules"] == "re-1" and doc["selected"] == KEY and doc["skipped"] == []
    HASH = binding.exec_sha256("re", "re-identify", "identify", {"artifact": SHA256})
    assert (candidate["key"], candidate["rule"], candidate["exec_sha256"]) == (KEY, "re.identify", HASH)
    assert (candidate["subject_kind"], candidate["artifact"], candidate["inputs"]) == ("artifact", SHA256, {"artifact": SHA256})
    # A target and an artifact never sit on one candidate: the gate refuses an artifact call that carries a target.
    assert "target" not in candidate
    assert plan.check(doc, lab[1]) == []
    # The record keeps what was planned, and a call that names another artifact is not the planned one.
    written, _ = plan.write(doc)
    decision.record_plan(doc, written.name)
    against = plan.against_chain(doc)
    assert against is not None and (against["problems"], against["behind"]) == ([], 0)
    (recorded,) = decision.plan_entry(audit.entries(ENGAGEMENT), doc["sha256"])["data"]["candidates"]
    assert recorded["artifact"] == SHA256 and recorded["subject_kind"] == "artifact" and "target" not in recorded
    (call,) = plan.calls(doc, "r9")
    assert call["artifact"] == SHA256 and "target" not in call
    assert decision._differs(recorded, {**call, "exec_sha256": HASH}) == []
    assert decision._differs(recorded, {**call, "exec_sha256": HASH, "artifact": CHILD}) == ["artifact"]
    assert decision._differs(recorded, {**call, "exec_sha256": HASH, "target": "juice-shop.lab.test"}) == ["target"]
    with pytest.raises(estimate.EstimateError, match=f"^rank 1 {KEY} reads an artifact and sends nothing to a target, so there is nothing to estimate$"):
        estimate.summarize(doc, advisor_config={})


@needs_opa
def test_the_printed_plan_says_the_order_in_place_of_a_score(lab, binary, current, capsys):
    artifacts.add(binary, lab[2])
    assert cli.main(["plan", ENGAGEMENT, "--scope", str(lab[0]), "--pub", str(lab[1]), "--rules", "re-1"]) == 0
    out = capsys.readouterr().out
    assert KEY in out and f"{re_1.ORDER}; re.identify: the signed scope lists this artifact" in out


def test_with_the_identify_tool_set_back_to_proposed_no_plan_is_made_and_the_gate_says_why(lab, binary, monkeypatch):
    # The shipped catalog with the identify tool set back to proposed, as it stood before the maintainer's decision of
    # 2026-12-31: the gate refuses it, so no plan is made.
    shipped = SHIPPED_CATALOG()
    entry = b"    re-identify:\n      lanes: [re]\n      class: analyze\n      status: current\n"
    assert shipped.count(entry) == 1
    held = shipped.replace(entry, entry.replace(b"status: current", b"status: proposed"))
    monkeypatch.setattr(binding, "read_catalog", lambda root=None: held)
    monkeypatch.setattr(tools, "catalog", lambda root=None: tools.parse_catalog(held))
    monkeypatch.setattr(profile, "read", SHIPPED_PROFILE)
    monkeypatch.setattr(confine, "MEMORY_RECORD", "exit_137")
    artifacts.add(binary, lab[2])
    with pytest.raises(plan.PlanError, match=f"^the gate refuses candidate {KEY}"):
        plan.make(ENGAGEMENT, lab[0], lab[1], rules="re-1")
    assert not [entry for entry in audit.read(ENGAGEMENT) if entry["kind"] == decision.PLAN]


def ranked(rows: list[dict], nodes: list[dict] = (), done: list[dict] = (), failed: list[dict] = (), proposals: list = ()) -> dict:
    sc = {"targets": ["juice-shop.lab.test"], "excluded": [], "flagged_decoys": [], **({"artifacts": rows} if rows else {})}
    return re_1._rank(sc, list(done), WEIGHTS, list(nodes), list(proposals), list(failed), {KEY: "e" * 64}, jobs=re_1._rule_jobs, score=re_1._score)


def node(sha256: str = SHA256, author: str = "tester") -> dict:
    return {"id": f"artifact:{sha256}", "kind": "artifact", "sha256": sha256, "entered": "added", "author": author, "evidence": [sha256]}


def made(sha256: str, parent: str | None, author: str = "tool") -> dict:
    return {**node(sha256, author), "entered": "derived", "parent": parent}


def job(sha256: str = SHA256, **more: object) -> dict:
    return {"lane": "re", "tool": "re-identify", "profile": "identify", "artifact": sha256, "inputs": {"artifact": sha256}, **more}


NOTES = {
    "not brought in": ([ROW], [], [], [], "the scope lists it and it is not in the engagement yet; run knight artifact add on its file, then plan again"),
    "analyze left out": ([{**ROW, "classes_allowed": ["recon"]}], [node()], [], [], "its classes_allowed leaves out analyze, the class of every identify call"),
    "classes no list": ([{**ROW, "classes_allowed": "analyze"}], [node()], [], [], "its classes_allowed leaves out analyze, the class of every identify call"),
    "a model's by the scope": ([{**ROW, "author": "model"}], [node()], [], [], "a model wrote it, so a call on it needs a signature that no approval can give yet"),
    "a model's by the chain": ([ROW], [node(author="model")], [], [], "a model wrote it, so a call on it needs a signature that no approval can give yet"),
    "finished": ([ROW], [node()], [job()], [], "identify has finished on it, so no rule plans it again"),
    # Each of these was planned, and the gate refuses it by its line of parents, which stopped
    # the plan for every other artifact.
    "from a model's file": ([ROW, {**ROW, "sha256": CHILD}], [made(SHA256, CHILD), node(CHILD, "model")], [], [],
                            f"it was made from artifact {CHILD}, and of that one: a model wrote it, so a call on it needs a signature that no approval can give yet"),
    "from a model's file two back": ([ROW, {**ROW, "sha256": GRANDCHILD}], [made(SHA256, CHILD), made(CHILD, GRANDCHILD), node(GRANDCHILD, "model")], [], [],
                                     f"it was made from artifact {GRANDCHILD}, and of that one: a model wrote it, so a call on it needs a signature that no approval can give yet"),
    "from a file the scope says a model wrote": ([ROW, {**ROW, "sha256": CHILD, "author": "model"}], [made(SHA256, CHILD), node(CHILD)], [], [],
                                                 f"it was made from artifact {CHILD}, and of that one: a model wrote it, so a call on it needs a signature that no approval can give yet"),
    "from one that leaves out analyze": ([ROW, {**ROW, "sha256": CHILD, "classes_allowed": ["recon"]}], [made(SHA256, CHILD), node(CHILD)], [], [],
                                         f"it was made from artifact {CHILD}, and of that one: its classes_allowed leaves out analyze, the class of every identify call"),
    "from one the scope does not list": ([ROW], [made(SHA256, CHILD), node(CHILD)], [], [],
                                         f"it was made from artifact {CHILD}, which the scope does not list, so nothing says what may be done with it"),
    "from one nobody added": ([ROW], [made(SHA256, CHILD)], [], [], f"it was made from artifact {CHILD}, which is not in the engagement"),
    "from two parents": ([ROW], [made(SHA256, None)], [], [], "its entries name no one artifact it was made from"),
    "from itself": ([ROW], [made(SHA256, CHILD), made(CHILD, SHA256)], [], [], "it was made from itself, by its entries"),
    "failed twice": ([ROW], [node()], [], [job(failures=1, causes=["parser"]), job(failures=1, causes=["tool_exit"])],
                     "identify failed on it 2 times (the parser refused its output, or the tool exited with an error), so no rule plans it again; run it by hand to retry"),
}


@pytest.mark.parametrize("case", NOTES)
def test_re_1_notes_each_artifact_it_does_not_plan(case):
    rows, nodes, done, failed, why = NOTES[case]
    found = ranked(rows, nodes, done, failed)
    assert [s for s in found["skipped"] if s["entry"] == SHA256] == [{"entry": SHA256, "why": why}]
    assert SHA256 not in [c["artifact"] for c in found["candidates"]]
    if len(rows) == 1:
        assert found == {"candidates": [], "skipped": [{"entry": SHA256, "why": why}], "selected": None}


def test_a_derived_artifact_is_planned_beside_its_root_and_one_the_gate_refuses_stops_neither():
    # The parent here is not listed itself, and its root is: the gate asks for a listed root alone.
    rows = [ROW, {**ROW, "sha256": CHILD}, {**ROW, "sha256": "c3" * 32}]
    nodes = [node(), made(GRANDCHILD, SHA256), made(CHILD, GRANDCHILD), made("c3" * 32, "c4" * 32), node("c4" * 32, "model")]
    found = ranked(rows, nodes)
    assert [c["artifact"] for c in found["candidates"]] == sorted([SHA256, CHILD])
    assert [s["entry"] for s in found["skipped"]] == ["c3" * 32]
    with pytest.raises(plan.PlanError, match=f"^the signed scope lists artifact {SHA256} 2 times"):
        ranked([ROW, ROW, {**ROW, "sha256": CHILD}], nodes)


@needs_opa
def test_a_derived_artifact_the_gate_refuses_is_a_note_and_the_added_one_is_planned(tmp_path, binary, current):
    # Through the real gate and the chain. Before the fold plan.make raised on the derived one and made no plan at all.
    path, public, verified = signed_scope(tmp_path, [ROW, {**ROW, "sha256": CHILD}])
    artifacts.add(binary, verified)
    chain_of(("artifact_added", said(GRANDCHILD, "model")), ("artifact_derived", said(CHILD, "tool", parent=GRANDCHILD)))
    doc = plan.make(ENGAGEMENT, path, public, rules="re-1")
    assert [c["artifact"] for c in doc["candidates"]] == [SHA256]
    assert doc["skipped"] == [{"entry": CHILD, "why": f"it was made from artifact {GRANDCHILD}, and of that one: a model wrote it, so a call on it needs a signature that no approval can give yet"}]


@needs_opa
def test_the_claim_of_an_artifact_call_names_its_artifact(lab, binary, current):
    # claim_check read the call's target, so an artifact call raised KeyError at its claim.
    artifacts.add(binary, lab[2])
    doc = plan.make(ENGAGEMENT, lab[0], lab[1], rules="re-1")
    written, _ = plan.write(doc)
    decision.record_plan(doc, written.name)
    (call,) = plan.calls(doc, "r9")
    HASH = doc["candidates"][0]["exec_sha256"]
    ref, entries = {"sha256": doc["sha256"], "rank": 1}, audit.entries(ENGAGEMENT)
    reason, claim = decision.claim_check(entries, {**call, "exec_sha256": HASH}, ref, lab[2])
    assert reason is None and claim["artifact"] == SHA256 and "target" not in claim
    assert claim["plan_entry"] == decision.plan_entry(entries, doc["sha256"])["seq"]
    reason, claim = decision.claim_check(entries, {**call, "exec_sha256": HASH, "artifact": CHILD}, ref, lab[2])
    assert reason == f"the call differs from plan {doc['sha256'][:12]} rank 1 in artifact" and claim["plan_entry"] is None
    # A target added to it is what the claim names and what the candidate does not hold.
    reason, claim = decision.claim_check(entries, {**call, "exec_sha256": HASH, "target": "juice-shop.lab.test"}, ref, lab[2])
    assert reason == f"the call differs from plan {doc['sha256'][:12]} rank 1 in target" and claim["target"] == "juice-shop.lab.test"


@pytest.mark.parametrize("rules_id", ["web-1", "ai-1", "ai-2", "mcp-1"])
def test_another_set_plans_the_same_beside_a_finished_and_a_failed_artifact_job(rules_id):
    # The graph's jobs of lane re name no target, and every other set reads the same lists.
    recorded = {"scope": yaml.safe_load(EXAMPLE.read_text())["scope"], "done": [], "failed": [], "weights": plan.load_weights(None, rules_id),
                "graph": {"nodes": [], "edges": []}, "advisor_proposals": [], "exec_sha256": {}}
    without = plan.compute(recorded, rules_id)
    beside = {**recorded, "done": [job()], "failed": [job(CHILD, failures=2, causes=["parser"])], "graph": {"nodes": [node()], "edges": []}}
    assert plan.compute(beside, rules_id) == without
    assert without["candidates"] or without["skipped"]


def test_re_1_plans_each_artifact_in_the_order_of_its_hash_and_nothing_for_a_target():
    rows = [ROW, {**ROW, "sha256": CHILD, "classes_allowed": ["analyze", "verify"]}]
    # Another artifact's finished job, one failure, and a job of another tool or profile stop nothing.
    found = ranked(rows, [node(), node(CHILD), node(GRANDCHILD)], [job(GRANDCHILD), job(tool="ghidra"), job(profile="other")], [job(failures=1, causes=["parser"])])
    assert [c["artifact"] for c in found["candidates"]] == sorted([SHA256, CHILD]) and [c["rank"] for c in found["candidates"]] == [1, 2]
    assert all("target" not in c and c["priority"] == found["candidates"][0]["priority"] for c in found["candidates"])
    assert ranked([])["skipped"] == [{"entry": "artifacts", "why": "the signed scope lists no artifact, and this rule set plans nothing else"}]


def test_re_1_refuses_an_advisor_proposal_a_doubled_entry_and_a_planted_scope_node():
    with pytest.raises(plan.PlanError, match="^rule set re-1 takes no advisor proposal"):
        ranked([ROW], [node()], proposals=[{"n": 1}])
    with pytest.raises(plan.PlanError, match="2 times, so its classes and author cannot be told"):
        ranked([ROW, ROW], [node()])
    with pytest.raises(plan.PlanError, match="^the graph holds a scope_artifact node"):
        ranked([ROW], [{**ROW, "kind": "scope_artifact"}])


def test_re_1s_weights_are_its_costs_alone_and_its_words_are_the_harness_s():
    assert plan.load_weights(None, "re-1") == WEIGHTS == re_1_set.weights(WEIGHTS)
    for bad, why in (({"cost": {"identify": 1}}, "keys must read lane/tool/profile"), ({**WEIGHTS, "tiers": {}}, "must hold exactly"), (None, "have no")):
        with pytest.raises(plan.PlanError, match=why):
            re_1_set.weights(bad)
    assert rules.get("re-1").rank is re_1._rank
    assert (re_1.LANE, re_1.SUBJECT_KIND, re_1.MODEL) == (profile.ARTIFACT_LANE, profile.ARTIFACT_SUBJECT, artifacts.MODEL)


def test_the_graph_holds_a_node_for_each_artifact_brought_in_and_no_word_of_the_file(lab, binary):
    artifacts.add(binary, lab[2])
    chain_of(("artifact_derived", said(CHILD, "tool", parent=SHA256)), ("artifact_added", said(CHILD, "model")))
    built = graph.build(ENGAGEMENT)
    assert built["nodes"] == sorted([node(), made(CHILD, SHA256, "model")], key=lambda n: n["sha256"]) and built["edges"] == []
    assert "heap-overflow" not in json.dumps(built)


@pytest.mark.parametrize("order", [(0, 1), (1, 0)])
def test_the_graph_joins_an_artifacts_parents_as_its_proof_does(lab, order):
    # The node and the gate's proof read one chain by one rule: a derived entry wins, and two parents leave none.
    sealed.key(ENGAGEMENT, lab[2])
    entries = [("artifact_derived", said(CHILD, "tool", parent=SHA256)), ("artifact_added", said(CHILD))]
    chain_of(("artifact_added", said(SHA256)), *(entries[n] for n in order))

    def seen() -> tuple:
        (n,) = [n for n in graph.build(ENGAGEMENT)["nodes"] if n["sha256"] == CHILD]
        return n["entered"], n["parent"], n["author"]

    def proven() -> tuple:
        p = artifacts.proofs(ENGAGEMENT, CHILD)[CHILD]
        return p["kind"], p["parent"], p["author"]

    assert seen() == proven() and seen()[:2] == ("derived", SHA256)
    chain_of(("artifact_derived", said(CHILD, "tool", parent=GRANDCHILD)))
    assert seen() == proven() == ("derived", None, "tool")
    # A third entry that names the first parent again brings no parent back in the graph.
    chain_of(("artifact_derived", said(CHILD, "tool", parent=SHA256)))
    assert seen()[1] is None


@pytest.mark.parametrize("data", [{"sha256": "x", "author": "tester"}, {"sha256": SHA256}, {"sha256": SHA256, "author": "someone"}])
def test_the_graph_refuses_an_artifact_entry_it_cannot_read(lab, data):
    sealed.key(ENGAGEMENT, lab[2])
    chain_of(("artifact_added", data))
    with pytest.raises(graph.GraphError, match="^audit chain entry [0-9]+ names no a"):
        graph.build(ENGAGEMENT)


def test_a_candidate_with_a_target_is_recorded_as_it_was_before_artifacts():
    held = {**{k: k for k in decision.CANDIDATE_FIELDS}, "factors": {}, "why": "dropped"}
    assert set(decision.recorded_candidate(held)) == {*decision.CANDIDATE_FIELDS, "factors"}


# --- The whole road, and what a person may sign ------------------------------------------------------------------


def _planned(lab):  # noqa: F811 - a fixture's value
    doc = plan.make(ENGAGEMENT, lab[0], lab[1], rules="re-1")
    written, _ = plan.write(doc)
    decision.record_plan(doc, written.name, notes.for_plan(doc))
    return doc


@needs_opa
def test_a_binary_is_planned_recorded_claimed_and_read_and_the_next_plan_says_so(vm, lab, current, tmp_path):  # noqa: F811
    """knight plan stopped with KeyError 'target' on the first binary, whatever the rule set. The road whole:
    the plan, its chain entry, the claim at the call's commit, the tool's answer, and a plan that knows it."""
    vm.fake.answers = {"re-identify.identify": lambda call: identified()}
    doc = _planned(lab)
    [call] = plan.calls(doc, "r9")
    result = vm.go(call)
    assert result.status == "done", (result.reasons, result.detail)
    assert result.re_identities[0]["artifact"] == SHA256
    [start] = [e["data"] for e in audit.read(ENGAGEMENT) if e["kind"] == audit.CALL_STARTED]
    [claim] = list(decision.claims(audit.entries(ENGAGEMENT)))
    assert start["artifact"] == SHA256 and claim["data"]["artifact"] == SHA256 and claim["data"]["plan_sha256"] == doc["sha256"] and "target" not in claim["data"]
    again = vm.go({**call, "run_id": "r10"})
    assert again.status == "refused" and "was already claimed" in again.reasons[0]
    after = plan.make(ENGAGEMENT, lab[0], lab[1], rules="re-1")
    assert after["candidates"] == [] and after["skipped"] == [{"entry": SHA256, "why": "identify has finished on it, so no rule plans it again"}]


@needs_opa
def test_a_planned_call_that_names_another_listed_binary_is_refused_before_its_tool(vm, tmp_path, current):  # noqa: F811
    other = b"\x7fELF another binary"
    from hashlib import sha256

    twin = sha256(other).hexdigest()
    path, public, signed = signed_scope(tmp_path, [ROW, {**ROW, "sha256": twin, "name": "twin"}], "two.yaml")
    (tmp_path / "twin.bin").write_bytes(other)
    artifacts.add(tmp_path / "twin.bin", signed)
    vm.fake.answers = {"re-identify.identify": lambda call: identified()}
    doc = _planned((path, public, signed))
    [mine] = [c for c in plan.calls(doc, "r9") if c["artifact"] == SHA256]
    result = run.execute({**mine, "artifact": twin, "inputs": {"artifact": twin}}, signed, public, reader=records.open(ENGAGEMENT).unlock())
    assert result.status == "refused" and result.failure_class == failure.POLICY and " in inputs, artifact" in result.reasons[0], result.reasons
    assert vm.fake.tools == [] and not list(decision.claims(audit.entries(ENGAGEMENT)))


@needs_opa
def test_no_batch_signs_a_rank_on_a_binary_since_no_item_names_one(lab, binary, current, tmp_path):  # noqa: F811
    # Signing took an item with no target and no artifact, and its words for the person who signs stopped with KeyError.
    artifacts.add(binary, lab[2])
    doc = _planned(lab)
    assert doc["recorded"]["gate_preflight"]["needs_signature"] == [] and "artifact" not in batch.BOUND
    with pytest.raises(batch.BatchError, match="^rank 1: it reads an artifact, and a batch item names none"):
        batch.sign(doc, lab[2], lab[1], tmp_path / "op.key", "r9", [1])


@needs_opa
def test_a_plan_for_a_binary_is_checked_and_listed_like_any_other(lab, binary, current, capsys):  # noqa: F811
    artifacts.add(binary, lab[2])
    assert cli.main(["plan", ENGAGEMENT, "--scope", str(lab[0]), "--pub", str(lab[1]), "--rules", "re-1"]) == 0
    assert "Traceback" not in capsys.readouterr().err
    [entry] = [e for e in audit.read(ENGAGEMENT) if e["kind"] == decision.PLAN]
    [kept] = entry["data"]["candidates"]
    assert kept["artifact"] == SHA256 and "target" not in kept and entry["data"]["notes"] == {}


@pytest.mark.parametrize("cause, said", [("knight_timeout", "Knight ended it at its time limit"), ("output_cap", "its output was over the cap"), ("output_manifest", "what it wrote is not what its profile declares")])
def test_each_cause_that_counts_against_a_binary_is_said_in_words(cause, said):  # noqa: F811
    found = ranked([ROW], [node()], [], [job(failures=2, causes=[cause])])
    assert found["candidates"] == [] and f"identify failed on it 2 times ({said})" in found["skipped"][0]["why"]


def test_a_sets_own_ranking_is_held_like_its_job_rule_and_a_set_without_one_ranks_with_common(monkeypatch):
    import dataclasses

    from knight.rules import common

    held, web = rules.get("re-1"), rules.get("web-1")
    assert held.rank is re_1._rank and all(rules.get(name).rank is None for name in ("web-1", "ai-1", "ai-2", "mcp-1", "verify-ai-1"))
    monkeypatch.setattr(rules, "RULE_SETS", {k: v for k, v in rules.RULE_SETS.items() if k not in ("re-1", "web-1")})
    # A ranking that no declared module holds, and one its entry does not name, are code no plan would hash.
    with pytest.raises(rules.RuleSetError):
        rules.register(dataclasses.replace(held, rank=lambda *a, **k: {}))
    with pytest.raises(rules.RuleSetError, match="differs from the entry SET"):
        rules.register(dataclasses.replace(web, rank=common._rank))
    rules.register(web)


def test_a_call_with_another_file_and_the_same_inputs_is_not_the_planned_one():
    # The inputs name the file as well, so with both changed no test saw that the file itself is compared.
    planned = {"lane": "re", "tool": "re-identify", "profile": "identify", "artifact": SHA256, "inputs": {"artifact": SHA256}}
    assert "artifact" in decision.CHOSEN and not decision._differs(planned, dict(planned), decision.CHOSEN)
    assert decision._differs(planned, {**planned, "artifact": "e" * 64}, decision.CHOSEN)
    assert decision._differs(planned, {**planned, "target": "juice-shop.lab.test"}, decision.CHOSEN)


# --- a call on a binary has a name on the screen --------------------------------------------------
TWIN = "e" * 64


def _calls_on_two(tmp_path):
    path = tmp_path / "calls.json"
    path.write_text(json.dumps([{"engagement": ENGAGEMENT, "run_id": f"r{n}", "lane": "re", "tool": "re-identify", "profile": "identify", "artifact": sha256, "inputs": {"artifact": sha256}}
                                for n, sha256 in enumerate((SHA256, TWIN))]), encoding="utf-8")
    return path


def test_each_line_of_a_batch_names_its_binary_and_so_does_its_dry_run(lab, binary, tmp_path, monkeypatch, capsys):  # noqa: F811
    argv = ["run", "--scope", str(lab[0]), "--pub", str(lab[1]), "--calls", str(_calls_on_two(tmp_path))]
    cli.main([*argv, "--dry-run"])
    dry = capsys.readouterr().out
    assert all(f"re/re-identify/identify on binary {sha256[:12]}\n" in dry for sha256 in (SHA256, TWIN)), dry
    # knight run reads the engagement's chain before the first call, so the binary is added first, as an operator adds it.
    artifacts.add(binary, lab[2])
    monkeypatch.setattr(run, "execute", lambda c, *a, **k: run.Result("done", dict(c)))
    assert cli.main(argv) == 0
    out = capsys.readouterr().out
    assert all(f" re-identify binary {sha256[:12]} " in out for sha256 in (SHA256, TWIN)) and "re-identify ?" not in out, out


def test_the_chains_listings_name_the_binary_and_a_host_as_before(lab, capsys):  # noqa: F811
    row = {"status": "done", "lane": "re", "tool": "re-identify", "profile": "identify", "run_id": "r1", "reasons": []}
    audit.append(ENGAGEMENT, "call", {**row, "artifact": SHA256})
    audit.append(ENGAGEMENT, "call", {**row, "lane": "scout", "tool": "nmap", "target": "juice-shop.lab.test"})
    audit.append(ENGAGEMENT, audit.CALL_STARTED, {"lane": "re", "tool": "re-identify", "profile": "identify", "run_id": "r2", "call_id": "0" * 32, "artifact": TWIN})
    for listing in ("attempts", "show"):
        assert cli.main(["audit", listing, ENGAGEMENT]) == 0
        out = capsys.readouterr().out
        assert f"re-identify binary {SHA256[:12]}" in out and "nmap juice-shop.lab.test" in out, out
    assert cli.main(["audit", "attempts", ENGAGEMENT]) == 0
    assert f"re-identify binary {TWIN[:12]}" in capsys.readouterr().out


def test_the_calls_the_joust_does_not_judge_name_their_binary_and_a_host_as_before(lab, capsys):  # noqa: F811
    # A finished call on a binary has no address, so it is always listed here; one that only began is too.
    row = {"lane": "re", "tool": "re-identify", "profile": "identify", "run_id": "r1", "call_id": "0" * 32}
    start = audit.append(ENGAGEMENT, audit.CALL_STARTED, {**row, "artifact": SHA256})
    audit.append(ENGAGEMENT, "call", {**row, "status": "done", "reasons": [], "start_entry": start["seq"], "artifact": SHA256})
    audit.append(ENGAGEMENT, audit.CALL_STARTED, {**row, "run_id": "r2", "call_id": "1" * 32, "artifact": TWIN})
    audit.append(ENGAGEMENT, "call", {**row, "lane": "scout", "tool": "nmap", "run_id": "r3", "status": "refused", "reasons": ["x"], "target": "juice-shop.lab.test"})
    assert cli.main(["joust", "show", ENGAGEMENT]) == 0
    out = capsys.readouterr().out
    assert "not judged: 3\n" in out, out
    for line in (f"run r1 binary {SHA256[:12]}: {joust.NO_ADDRESS}\n", f"run r2 binary {TWIN[:12]}: {joust.NO_OUTCOME}\n", f"run r3 juice-shop.lab.test: {joust.NOT_COMMITTED}\n"):
        assert line in out, out
    # As data: the whole hash for a binary, and a host's row with the fields it always had.
    assert cli.main(["joust", "show", ENGAGEMENT, "--json"]) == 0
    rows = {r["run_id"]: r for r in json.loads(capsys.readouterr().out)["not_judged"]}
    assert (rows["r1"]["artifact"], rows["r2"]["artifact"]) == (SHA256, TWIN) and set(rows["r3"]) == {*joust.UNJUDGED_FIELDS, "reason"}


@pytest.mark.parametrize("call, said", [({"target": "a.lab.test"}, "a.lab.test"), ({"target": None}, None), ({}, None), ({"artifact": SHA256}, f"binary {SHA256[:12]}"),
                                        ({"artifact": 7}, None), ({"artifact": SHA256, "target": "a.lab.test"}, "a.lab.test")])
def test_what_a_line_calls_the_thing_a_call_is_about(call, said):
    assert cli._about(call) == said and cli._about({}, "?") == "?"
