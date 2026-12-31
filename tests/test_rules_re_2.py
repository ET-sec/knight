"""Rule set re-2 (src/knight/rules/re_2.py): re-1 whole, the export after identify, and the ranked places of a binary.

Every test hands the set nodes in the graph's form and nothing else, as plan.compute does. The set is looked up inside
each test, so on code without it each test fails by itself."""

import copy
import dataclasses
import json
import random

import pytest

from knight import plan, rules
from knight.rules import hashing

A, B, C = "a" * 64, "b" * 64, "c" * 64
SCOPE = {"engagement": "lab-001", "autonomy": {"level": "ask"}, "halted": False, "excluded": [], "flagged_decoys": []}


def scoped(*rows):
    return {**SCOPE, "artifacts": [{"id": f"x{n}", "sha256": row} if isinstance(row, str) else row for n, row in enumerate(rows)]}


def brought(sha256, author="tester", **more):
    return {"id": f"artifact:{sha256}", "kind": "artifact", "sha256": sha256, "entered": "added", "author": author, **more}


def job(sha256, tool="re-identify", prof="identify", **more):
    return {"lane": "re", "tool": tool, "profile": prof, "artifact": sha256, "inputs": {"artifact": sha256}, **more}


def exported(sha256, **more):
    return job(sha256, "ghidra", "export", **more)


def place(address, ids=("kb-cwe-787",), calls=1, artifact=A, **more):
    return {"id": f"sink:{address}", "kind": "sink_candidate", "artifact": artifact, "segment": 0, "address": address, "kb_ids": list(ids) if ids is not None else None, "calls": calls, "rank": 1, "evidence": [C], **more}


def stage(kept, capped=0, artifact=A, functions=0, names=0, analysis="finished", marks=0):
    return {"id": f"sinks:{artifact}", "kind": "sink_stage", "artifact": artifact, "kept": kept, "capped": capped, "functions_dropped": functions, "names_dropped": names, "functions": kept + capped + 1, "callers_dropped": 0, "analysis": analysis, "code_bytes": 4096, "code_unread": 0, "error_marks": marks, "import_lines": 14, "evidence": [C]}


def ranked(sc, nodes, done=(), failed=()):
    """The set's ranking as plan.compute runs it, with the weights the shipped file gives it."""
    found = rules.get("re-2")
    weights = plan.load_weights(None, "re-2")
    before = copy.deepcopy([sc, nodes, list(done), list(failed)])
    out = found.rank(sc, list(done), weights, nodes, [], list(failed), {}, jobs=found.jobs, score=found.score)
    assert [sc, nodes, list(done), list(failed)] == before, "a rule changed what it was handed"
    return found.advisor_filter(out, list(failed))


def keys(out):
    return [c["key"] for c in out["candidates"]]


def why(out, entry):
    return [s["why"] for s in out["skipped"] if s["entry"] == entry]


# --- the export ----------------------------------------------------------------------------------------------------


def test_before_identify_has_finished_re_2_plans_what_re_1_plans():
    one, two = rules.get("re-1"), rules.get("re-2")
    nodes, weights = [brought(A), brought(B, author="model")], {"cost": {"re/re-identify/identify": 1}}
    first = one.rank(scoped(A, B, C), [], weights, nodes, [], [], {}, jobs=one.jobs, score=one.score)
    second = two.rank(scoped(A, B, C), [], weights, nodes, [], [], {}, jobs=two.jobs, score=two.score)
    assert second == {**first, "places": []} and keys(second) == [f"re/re-identify/identify/{A}"]


def test_once_identify_has_finished_the_export_is_planned_for_that_artifact_alone():
    out = ranked(scoped(A, B), [brought(A), brought(B)], done=[job(A)])
    assert keys(out) == [f"re/re-identify/identify/{B}", f"re/ghidra/export/{A}"]
    [export] = [c for c in out["candidates"] if c["tool"] == "ghidra"]
    assert (export["lane"], export["profile"], export["rule"], export["subject_kind"], export["artifact"], export["inputs"]) == ("re", "export", "re.export", "artifact", A, {"artifact": A})
    assert "target" not in export and export["cost"] == 5


@pytest.mark.parametrize("sc, node", [
    ({"sha256": A, "id": "x", "classes_allowed": ["run"]}, brought(A)),
    ({"sha256": A, "id": "x", "author": "model"}, brought(A)),
    (A, brought(A, author="model")),
    (A, brought(A, entered="derived", parent=B)),
    (A, brought(A, entered="derived", parent=None)),
], ids=["class left out", "a model by the scope", "a model by its node", "its parent is not here", "no one parent"])
def test_an_artifact_re_1_would_not_read_is_not_exported_whatever_ran_on_it(sc, node):
    out = ranked(scoped(sc), [node], done=[job(A)])
    fresh = ranked(scoped(sc), [node])
    assert out["candidates"] == [] and out["skipped"] == fresh["skipped"] and len(why(out, A)) == 1


def test_an_export_that_finished_or_failed_twice_is_not_planned_again():
    nodes = [brought(A)]
    assert "the export has finished on it" in why(ranked(scoped(A), nodes, [job(A), exported(A)]), A)[-1]
    once = [exported(A, failures=1, causes=["parser"])]
    assert keys(ranked(scoped(A), nodes, [job(A)], once)) == [f"re/ghidra/export/{A}"]
    twice = ranked(scoped(A), nodes, [job(A)], [exported(A, failures=2, causes=["parser", "tool_exit"])])
    assert twice["candidates"] == [] and "the export failed on it 2 times (the parser refused its output, or the tool exited with an error)" in why(twice, A)[-1]
    # Another artifact's export, and another profile of the tool, say nothing of this one.
    assert keys(ranked(scoped(A), nodes, [job(A), exported(B), job(A, "ghidra", "other")])) == [f"re/ghidra/export/{A}"]


# --- the places ----------------------------------------------------------------------------------------------------


def places(out):
    return [(p["rank"], p["address"]) for p in out["places"]]


def test_places_are_ranked_by_kb_ids_then_call_sites_then_address_and_propose_no_call():
    nodes = [brought(A), stage(5), place("0x9", calls=9), place("0x10", calls=9), place("0xa", ["kb-cwe-125", "kb-cwe-787"], 1), place("0x2", calls=1), place("0x3", ["kb-cwe-134"], 1)]
    out = ranked(scoped(A), nodes, [job(A), exported(A)])
    assert places(out) == [(1, "0xa"), (2, "0x9"), (3, "0x10"), (4, "0x2"), (5, "0x3")] and out["candidates"] == [] and out["selected"] is None
    assert out["places"][0] == {"artifact": A, "rank": 1, "segment": 0, "address": "0xa", "kb_ids": ["kb-cwe-125", "kb-cwe-787"], "calls": 1}


def test_a_candidate_with_no_kb_id_is_refused():
    out = ranked(scoped(A), [brought(A), stage(3), place("0x1", []), place("0x2", None), place("0x3")], [job(A), exported(A)])
    assert places(out) == [(1, "0x3")] and why(out, f"{A}@0x1") == why(out, f"{A}@0x2") == ["no KB id"]


def test_the_order_does_not_depend_on_the_order_of_the_nodes_or_on_the_rank_a_node_claims():
    nodes = [place(hex(n), ["kb-cwe-787", "kb-cwe-125"][: 1 + n % 2], 1 + n % 5) for n in range(1, 40)]
    first = ranked(scoped(A), [brought(A), stage(39), *nodes], [job(A), exported(A)])
    random.Random(7).shuffle(nodes)
    again = ranked(scoped(A), [*({**n, "rank": 64} for n in nodes), stage(39), brought(A)], [job(A), exported(A)])
    assert first["places"] == again["places"] and len(first["places"]) == 39


def test_two_binaries_are_ranked_apart_and_one_the_scope_does_not_list_not_at_all():
    nodes = [brought(A), brought(B), stage(1), stage(2, artifact=B), stage(1, artifact=C), place("0x1"), place("0x1", artifact=B, calls=3), place("0x2", artifact=B), place("0x7", artifact=C)]
    out = ranked(scoped(A, B), nodes, [job(A), job(B), exported(A), exported(B)])
    assert [(p["artifact"], p["rank"], p["address"]) for p in out["places"]] == [(A, 1, "0x1"), (B, 1, "0x1"), (B, 2, "0x2")]
    assert why(out, C) == ["the signed scope does not list it, so its 1 places are not ranked"]


def test_what_the_graph_left_out_and_a_binary_with_no_place_are_said():
    out = ranked(scoped(A, B), [brought(A), brought(B), stage(1, 36), stage(0, artifact=B), place("0x1")], [job(A), job(B), exported(A), exported(B)])
    assert "36 more places call an import the knowledge base lists and are not listed: the graph keeps the first 1" in why(out, A)
    [none] = [w for w in why(out, B) if "no place to rank" in w]
    assert "no word on a weakness the knowledge base does not list" in none


def test_no_plan_calls_a_binary_clean_or_looked_at_whole():
    """The export counts what it left out past its caps, and can miss a function without counting it."""
    whole = "this list never says that the binary was looked at whole"
    for node, places_ in ((stage(1), [place("0x1")]), (stage(0), []), (stage(1, functions=2, names=5), [place("0x1")]), (stage(0, names=1), [])):
        out = ranked(scoped(A), [brought(A), node, *places_], [job(A), exported(A)])
        assert len([w for w in why(out, A) if whole in w]) == 1
        said = [w for w in why(out, A) if "the list is incomplete" in w]
        assert bool(said) == bool(node["functions_dropped"] or node["names_dropped"])
        assert not any(word in json.dumps(out).lower() for word in ("clean", "no weakness", "nothing found", "safe"))
    out = ranked(scoped(A), [brought(A), stage(1, functions=2, names=5), place("0x1")], [job(A), exported(A)])
    assert "the export left out 2 functions and 5 import names, so places can be missing" in " ".join(why(out, A))


def test_one_odd_binary_stops_no_plan():
    """Two functions at one offset in two address spaces of binary A stopped the plan of binary B too."""
    nodes = [brought(A), brought(B), stage(2), place("0x10"), place("0x10", segment=1), stage(1, artifact=B), place("0x40", artifact=B)]
    out = ranked(scoped(A, B, C), [*nodes, brought(C)], [job(A), exported(A), job(B), exported(B)])
    assert [(p["artifact"], p["segment"], p["address"]) for p in out["places"]] == [(A, 0, "0x10"), (A, 1, "0x10"), (B, 0, "0x40")]
    assert keys(out) == [f"re/re-identify/identify/{C}"]


def test_every_value_the_parser_lets_through_plans():
    """The outermost values of parse.ghidra_json_v1: a segment below 2**16, an offset below 2**64, a count below 2**32, 64
    imports of a function. What a binary can write is never an error here, so no file decides whether an engagement plans."""
    top = 2**32 - 1
    nodes = [place("0xffffffffffffffff", ["kb-cwe-787"], 64 * top, segment=2**16 - 1), place("0x0", ["kb-cwe-99999"], 1), place("0x0", ["kb-cwe-0"], 1, segment=2**16 - 1)]
    out = ranked(scoped(A), [brought(A), stage(3, 50_000 - 3, functions=top, names=50_000 * top), *nodes], [job(A), exported(A)])
    assert [(p["segment"], p["address"]) for p in out["places"]] == [(2**16 - 1, "0xffffffffffffffff"), (0, "0x0"), (2**16 - 1, "0x0")]


def test_a_cut_export_is_never_read_as_nothing_found():
    """900 functions and 4,000 names left out and no place found read as a binary with nothing in it."""
    cut = "the list is incomplete: the export left out 900 functions and 4000 import names, so places can be missing"
    none = ranked(scoped(A), [brought(A), stage(0, functions=900, names=4000)], [job(A), exported(A)])
    one = ranked(scoped(A), [brought(A), stage(1, functions=900, names=4000), place("0x1")], [job(A), exported(A)])
    assert cut in why(none, A) and cut in why(one, A) and len(one["places"]) == 1
    assert "nor on a function Ghidra did not find" in " ".join(why(none, A))
    for bare in ({k: v for k, v in stage(0).items() if k != gone} for gone in ("functions_dropped", "names_dropped", "functions", "callers_dropped", "analysis", "error_marks")):
        with pytest.raises(plan.PlanError, match="sink_stage"):
            ranked(scoped(A), [brought(A), bare], [job(A), exported(A)])


def test_a_binary_analysed_in_part_is_said_aloud_with_a_place_and_without_one():
    """Ghidra's record says `in_part` when an analyzer failed, the import logged an error or code was not laid out. The
    ranked places come from that list, and the plan said nothing of it."""
    said = "Ghidra analysed the binary in part, so the export does not hold every function and places can be missing; it marked 3 places it could not read"
    for kept, places_ in ((1, [place("0x1")]), (0, [])):
        out = ranked(scoped(A, B), [brought(A), brought(B), stage(kept, analysis="in_part", marks=3), *places_, stage(0, artifact=B, marks=3)], [job(A), exported(A), job(B), exported(B)])
        assert why(out, A).count(said) == 1 and len(out["places"]) == kept
        # Nobody has counted the marks of an honest program, so they say nothing beside a look that finished.
        assert not any("in part" in w or "marked" in w for w in why(out, B))
    for odd in ("", "whole", None, 1, ["finished"]):
        with pytest.raises(plan.PlanError, match="sink_stage"):
            ranked(scoped(A), [brought(A), stage(0, analysis=odd)], [job(A), exported(A)])


def test_an_export_the_graph_says_nothing_of_is_said():
    out = ranked(scoped(A, B), [brought(A), brought(B), stage(0, artifact=B)], [job(A), exported(A), job(B), exported(B), exported(C)])
    assert [w for w in why(out, A) if "they could not be read" in w] and not [w for w in why(out, B) if "could not be read" in w] and why(out, C) == []


def test_one_address_in_two_segments_is_two_places():
    nodes = [brought(A), stage(4), place("0x10", segment=1), place("0x10"), place("0x8", segment=1), place("0x20", [], segment=2)]
    out = ranked(scoped(A), nodes, [job(A), exported(A)])
    assert [(p["segment"], p["address"]) for p in out["places"]] == [(0, "0x10"), (1, "0x8"), (1, "0x10")]
    assert why(out, f"{A}@2:0x20") == ["no KB id"]


def test_the_nodes_are_read_in_the_form_the_graph_gives_them():
    # The fields of graph._sinks' two nodes, spelled out. When graph.py has them, its own
    # tests give these sets, so a field it renames is red on one side.
    assert set(place("0x1")) == {"id", "kind", "artifact", "segment", "address", "kb_ids", "calls", "rank", "evidence"}
    assert set(stage(1)) == {"id", "kind", "artifact", "kept", "capped", "functions", "functions_dropped", "names_dropped", "callers_dropped", "analysis", "code_bytes", "code_unread", "error_marks", "import_lines", "evidence"}


SPELLED = "\u202ecopy\x1b[2J http://x.invalid/a"


def test_no_text_of_a_binary_reaches_a_plan():
    # The graph gives no such field; a node that held one would still not carry it into the plan.
    out = ranked(scoped(A), [brought(A), stage(1), place("0x1", name=SPELLED, imports=[SPELLED], title=SPELLED)], [job(A), exported(A)])
    assert places(out) == [(1, "0x1")] and "copy" not in json.dumps(out) and "x.invalid" not in json.dumps(out)


@pytest.mark.parametrize("nodes", [
    [stage(1), place("401000")], [stage(1), place("0xAB")], [stage(1), place("0x" + "1" * 17)], [stage(1), place(16)],
    [stage(1), place("0x1", calls=0)], [stage(1), place("0x1", calls=True)], [stage(1), place("0x1", calls="3")],
    [stage(1), place("0x1", [SPELLED])], [stage(1), place("0x1", ["kb-cwe-787 "])], [stage(1), place("0x1", ["KB-CWE-787"])], [stage(1), place("0x1", ["kb-cwe-787"] * 2)], [stage(1), place("0x1", ["kb-cwe-787", 5])],
    [stage(1), place("0x1", artifact="A" * 64)], [stage(1), place("0x1", artifact=None)],
    [stage(2), place("0x1"), place("0x1")], [stage(2), place("0x1")], [place("0x1")], [stage(1), stage(1), place("0x1")], [stage(True), place("0x1")], [stage(-1)],
    [stage(1), place("0x1", segment=None)], [stage(1), place("0x1", segment=-1)], [stage(1), place("0x1", segment=True)], [stage(1, functions=None), place("0x1")], [stage(1, names="2"), place("0x1")],
], ids=range(25))
def test_a_node_off_its_form_is_an_error_and_never_a_place_left_out(nodes):
    with pytest.raises(plan.PlanError, match="sink_candidate|sink_stage|the graph (says it kept|holds two)"):
        ranked(scoped(A), [brought(A), *nodes], [job(A), exported(A)])


def test_the_kb_poison_twin_moves_rank_only_through_exact_ids():
    """A copy of the knowledge base with twenty more sink names and a long title in one entry changes a node only through
    its knowledge base (KB) ids, so the order moves for the places whose ids moved and for no other, and no call moves at all."""
    imports = {"0x1": ["memcpy"], "0x2": ["strcpy", "printf"], "0x3": ["own_copy"], "0x4": ["memcpy"], "0x5": ["free"]}
    clean = {"memcpy": ["kb-cwe-787"], "strcpy": ["kb-cwe-787"], "printf": ["kb-cwe-134"], "free": ["kb-cwe-416"], "own_copy": ["kb-cwe-190"]}
    poisoned = {**clean, "own_copy": ["kb-cwe-190", "kb-cwe-787"], **{f"more_{n}": ["kb-cwe-787"] for n in range(20)}}

    def made(rows):
        nodes = [place(a, sorted({i for name in names for i in rows[name]}), len(names)) for a, names in imports.items()]
        return ranked(scoped(A, B), [brought(A), brought(B), stage(5), *nodes], [job(A), exported(A)])

    before, after = made(clean), made(poisoned)
    ids = [{p["address"]: p["kb_ids"] for p in out["places"]} for out in (before, after)]
    moved = {a for a in imports if ids[0][a] != ids[1][a]}
    assert moved == {"0x3"} and before["candidates"] == after["candidates"] and before["skipped"] == after["skipped"]
    assert [a for _, a in places(before) if a not in moved] == [a for _, a in places(after) if a not in moved] and places(before) != places(after)


# --- the set in the registry ---------------------------------------------------------------------------------------


def test_re_2_is_registered_once_and_re_1_is_untouched():
    one, two = rules.get("re-1"), rules.get("re-2")
    assert two.modules[2:] == ("knight.rules.re_1_set", "knight.rules.re_1", "knight.rules.common", "knight.naming", "knight.addresses")
    assert {name: two.frozen[name] for name in one.frozen} == one.frozen and set(two.frozen) == set(two.modules)
    assert hashing.module_hashes(two) == two.frozen and hashing.closure(two.modules[:1]) == set(two.modules)
    with pytest.raises(rules.RuleSetError, match="rule set 're-2' is already registered"):
        rules.register(dataclasses.replace(two))


@pytest.mark.parametrize("table, said", [({}, "must hold exactly"), ({"cost": {}, "tiers": {}}, "must hold exactly"), ({"cost": {"no key": 1}}, "keys must read lane/tool/profile"), ({"cost": {"re/ghidra/export": -1}}, "cost.re/ghidra/export"), (None, "weights have no")])
def test_the_weights_table_holds_a_cost_and_nothing_else(table, said):
    with pytest.raises(plan.PlanError, match=said):
        rules.get("re-2").weights(table)


def test_an_advisors_proposal_is_refused():
    found = rules.get("re-2")
    with pytest.raises(plan.PlanError, match="rule set re-2 takes no advisor proposal"):
        found.rank(scoped(A), [], {"cost": {}}, [], [{"n": 1}], [], {}, jobs=found.jobs, score=found.score)
