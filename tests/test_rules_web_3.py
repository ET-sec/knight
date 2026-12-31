"""Rule set web-3: from each signed-in map that ended on its marker, the same flow run again with
one step left out, for each step before the last that changed something at the target.

Each test failed before this commit: no set of that id was registered, and no job of playwright's workflow or variant
profile named its account (graph.ACCOUNT_JOBS). The plan inputs are the recorded lab fixture with a map's nodes and its
finished job written in, in the shape knight.graph builds them; tests/test_web3_chain.py builds them from real records.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
import yaml

from knight import graph, parse, plan, rules, scope
from knight.rules import common, common_v2, hashing, web_1, web_3
from knight.verify import workflow as judge

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "plan" / "web-1-lab-v1.json"
LAB = "juice-shop.lab.test"
MARKER = "knight-lab-order-confirmed"
STEPS = [{"type": "sign_in"}, {"type": "open", "path": "/shop/weak/cart"}, {"type": "click", "role": "button", "name": "Add to cart"},
         {"type": "open", "path": "/shop/weak/pay"}, {"type": "click", "role": "button", "name": "Pay"},
         {"type": "open", "path": "/shop/weak/confirm"}, {"type": "click", "role": "button", "name": "Confirm order"}]


def a_map(changed=(3, 5, 7), account="owner", steps=STEPS, target=LAB, scheme="http", port=3000, marker=MARKER, seen=True, ran=None,
          address="172.18.0.2") -> tuple[list[dict], dict]:
    """A map's nodes and the finished job it names, as knight.graph builds them."""
    job = {"lane": "web", "tool": "playwright", "profile": "workflow", "target": target,
           "inputs": {"marker": marker, "port": port, "scheme": scheme, "steps": copy.deepcopy(steps)}, "account": account}
    where = {"host": f"host:{target}", "address": address, "port": port, "scheme": scheme, "account": account, "evidence": []}
    at = f"{target}@{address}:{port}/{scheme}"
    map_id = f"workflow:{at}#{common._hash([account, job['inputs']])[:32]}"
    node = {"id": map_id, "kind": "workflow_map", **where, "job_sha256": common._hash(job), "marker_seen": seen, "requests_unmapped": 0,
            "requests_not_kept": 0, "steps": [{"step": n, "type": s["type"], "ran": n <= (ran or len(steps)), "reached": True}
                                              for n, s in enumerate(steps, 1)]}
    made = [{"id": f"workflow-step:{at}#{account}{common._hash([map_id, n, method])[:24]}", "kind": "workflow_step", "workflow": map_id, **where, "step": n,
             "step_type": steps[n - 1]["type"], "method": method, "path_template": f"/shop/{n}", "state_changing": method == "POST",
             "statuses": [200], "bodies": ["none"], "relay_answered": False, "api_endpoint": None}
            for n, method in [*((n, "POST") for n in changed), (2, "GET"), (4, "GET")] if n <= len(steps)]
    return [node, *made], job


def recorded(*maps, targets=(LAB,), done=(), failed=()) -> dict:
    rec = copy.deepcopy(json.loads(FIXTURE.read_text(encoding="utf-8"))["recorded"])
    rec["scope"]["targets"] = list(targets)
    rec["graph"]["nodes"] = [*rec["graph"]["nodes"], *({"id": f"host:{t}", "kind": "host", "target": t, "addresses": [], "evidence": []}
                                                       for t in targets if t != LAB), *(n for nodes, _ in maps for n in nodes)]
    rec["done"] = [*rec["done"], *(job for _, job in maps), *done]
    rec["failed"] = [*rec["failed"], *failed]
    rec["weights"]["cost"] |= {"web/playwright/http": 6}
    return rec


def ranked(*maps, **more) -> dict:
    return plan.compute(recorded(*maps, **more), rules="web-3")


def skips(got: dict) -> list[tuple]:
    return sorted((c["account"], c["inputs"]["skip"]) for c in got["candidates"])


def notes(got: dict) -> str:
    return "\n".join(s["why"] for s in got["skipped"])


def variant_job(skip=5, account="owner", steps=STEPS, marker=MARKER, **more) -> dict:
    return {"lane": "web", "tool": "playwright", "profile": "variant", "target": LAB, "account": account,
            "inputs": {"marker": marker, "port": 3000, "scheme": "http", "skip": skip, "steps": copy.deepcopy(steps)}, **more}


def test_web_3_is_registered_after_the_sets_it_reads_with_common_v2s_ranking_and_a_frozen_table():
    web = rules.get("web-3")
    # After web-1 and web-2, whose rules, score and ranking path it reads. The order ranks nothing: plan asks a set by
    # its id, so a set registered after web-3, such as re-1, changes nothing of web-3's plan.
    order = list(rules.RULE_SETS)
    assert order.index("web-1") < order.index("web-2") < order.index("web-3")
    assert [name for name in rules.RULE_SETS if name.startswith("web-")][-1] == "web-3"
    assert web.modules == ("knight.rules.web_3_set", "knight.rules.web_3", "knight.rules.common_v2", "knight.rules.web_1_set",
                           "knight.rules.web_1", "knight.rules.common", "knight.naming", "knight.addresses")
    assert web.jobs is web_3._rule_jobs and web.rank is common_v2._rank and web.score is web_1._score
    assert hashing.frozen_problems(web) == [] and hashing.closure(web.modules[:1]) == set(web.modules)


def test_its_copies_of_other_modules_words_are_those_modules_own():
    assert (web_3.LAB_SUFFIX, web_3.FIRST_SKIP, web_3.VARIANT_MAX_FAILURES) == (scope.LAB_SUFFIX, parse.FIRST_SKIP, web_1.CRAWL_MAX_FAILURES)
    assert web_3.READS == judge.READS
    # The hash a map node names is graph's, over the same job.
    _, job = a_map()
    assert common._hash(job) == graph._hash(job)
    assert {web_3.MAP_JOB, web_3.VARIANT_JOB} < set(graph.ACCOUNT_JOBS)


def test_each_step_before_the_last_that_changed_something_is_one_candidate_and_nothing_else_is_planned():
    got = ranked(a_map())
    assert skips(got) == [("owner", 3), ("owner", 5)] and len(got["candidates"]) == 2
    one = next(c for c in got["candidates"] if c["inputs"]["skip"] == 5)
    assert (one["lane"], one["tool"], one["profile"], one["target"], one["rule"], one["origin"]) == ("web", "playwright", "variant", LAB, "web.step-skip", "rule")
    assert one["inputs"] == {"scheme": "http", "port": 3000, "steps": STEPS, "marker": MARKER, "skip": 5} and one["cost"] == 6
    assert "owner_account" not in one and one["key"].startswith(f"web/playwright/http/{LAB}/variant/3000/owner/") and one["key"].endswith("/5")
    # No crawl of web-1's: an engagement plans that first.
    assert not [c for c in got["candidates"] if c["tool"] != "playwright"]


def tracked(mapped, template="/track", steps=range(2, 8)):
    """A map whose steps each sent a POST of the page's own as well, as a script that counts page views does."""
    (node, *made), job = mapped
    one = made[0]
    return [node, *made, *({**one, "id": f"{one['id']}t{n}", "step": n, "method": "POST", "path_template": template, "state_changing": True} for n in steps)], job


def test_a_pages_own_post_is_no_steps_change():
    """Failed before: every step was planned, the opens among them, and a flow that ends by reading was too."""
    assert skips(ranked(tracked(a_map()))) == [("owner", 3), ("owner", 5)]
    got = ranked(tracked(a_map(changed=(3, 5))))
    assert skips(got) == [] and "its last step changed nothing at the target" in notes(got)
    # Forms that share a path are each a change, since no page a person only opens sends there. Failed before.
    assert skips(ranked(tracked(a_map(), "/checkout", (3, 5, 7)))) == skips(ranked(tracked(a_map(changed=()), "/checkout", (3, 5, 7)))) == [("owner", 3), ("owner", 5)]
    # A step that only opens a page changes nothing by what its page sends, even where no other page sends it.
    assert skips(ranked(tracked(a_map(), "/pay/seen", (4,)))) == [("owner", 3), ("owner", 5)]
    reading = [*STEPS[:6], {"type": "open", "path": "/shop/orders/latest"}]
    got = ranked(tracked(a_map(changed=(3, 5), steps=reading), "/orders/seen", (7,)))
    assert skips(got) == [] and "its last step changed nothing at the target" in notes(got)


@pytest.mark.parametrize("name", ["weak", "held", "script", "kept"])
def test_the_answer_keys_flows_give_the_skips_the_key_lists(name):
    key = yaml.safe_load((ROOT / "lab" / "answers" / "workflow.yaml").read_text(encoding="utf-8"))
    (flow,) = [f for f in key["flows"] if f["name"] == name]
    got = ranked(a_map(changed=flow["state_changing"], steps=flow["steps"], marker=key["marker"]))
    assert [n for _, n in skips(got)] == [s["skip"] for s in flow["skips"]]


def test_a_target_with_no_map_gives_a_note_and_no_job():
    got = ranked()
    assert got["candidates"] == [] and "holds no signed-in workflow map" in notes(got)


@pytest.mark.parametrize("change, why", [
    ({"seen": False}, "did not hold the marker"), ({"seen": None}, "did not hold the marker"),
    ({"ran": 6}, "did not run whole"), ({"changed": (3, 5)}, "its last step changed nothing"),
    ({"changed": (7,)}, "none to leave out"), ({"changed": ()}, "its last step changed nothing"),
    # The sign-in and the open after it are never left out, whatever they changed.
    ({"changed": (1, 2, 7)}, "none to leave out"),
])
def test_a_map_that_can_show_nothing_gives_a_note_and_no_job(change, why):
    got = ranked(a_map(**change))
    assert got["candidates"] == [] and why in notes(got)


def test_a_map_off_the_lab_or_over_https_gives_a_note_and_no_job():
    off = "shop.example.test"
    for each, targets in ((a_map(target=off), (LAB, off)), (a_map(scheme="https"), (LAB,))):
        got = ranked(each, targets=targets)
        assert got["candidates"] == [] and "over http on the lab alone" in notes(got)


def test_at_most_eight_are_planned_for_one_map_and_a_note_names_the_rest():
    steps = [*STEPS[:2], *({"type": "click", "role": "button", "name": f"Next {n}"} for n in range(12))]
    got = ranked(a_map(changed=tuple(range(3, 15)), steps=steps))
    assert [n for _, n in skips(got)] == list(range(3, 11))
    assert "has 11 steps to leave out, and 8 are planned for one map; not planned: 11, 12, 13" in notes(got)


def test_a_finished_variant_is_not_planned_again_for_that_account_alone():
    got = ranked(a_map(), a_map(account="other"), done=[variant_job()])
    assert skips(got) == [("other", 3), ("other", 5), ("owner", 3)]
    assert "as owner, run without step 5, has finished" in notes(got)
    # Another list, marker or step finished stops nothing.
    others = [variant_job(steps=STEPS[:-1]), variant_job(marker="another-marker-1"), variant_job(4)]
    assert skips(ranked(a_map(), done=others)) == [("owner", 3), ("owner", 5)]


def test_a_variant_that_failed_twice_is_not_planned_again_for_that_account_alone():
    twice = [variant_job(failures=1, causes=["tool_exit"]), variant_job(failures=1, causes=["parser"])]
    got = ranked(a_map(), a_map(account="other"), failed=twice)
    assert skips(got) == [("other", 3), ("other", 5), ("owner", 3)]
    assert "run without step 5, failed 2 times (the parser refused its output, or the browser tool exited with an error)" in notes(got)
    assert skips(ranked(a_map(), failed=twice[:1])) == [("owner", 3), ("owner", 5)]


def test_two_accounts_maps_of_one_flow_are_two_candidates_a_step_each_with_its_own_account():
    got = ranked(a_map(), a_map(account="other"))
    assert skips(got) == [("other", 3), ("other", 5), ("owner", 3), ("owner", 5)]
    assert len({c["key"] for c in got["candidates"]}) == 4
    assert all(f"/{c['account']}/" in c["key"] for c in got["candidates"])


def test_one_flow_mapped_at_two_addresses_is_one_candidate_a_step():
    # The name's address changed between two maps: the call names no address, so a second row would share the first's key.
    first, second = a_map(), a_map(address="172.18.0.9")
    assert first[1] == second[1]
    got = plan.compute({**recorded(first), "graph": {**recorded(first)["graph"], "nodes": [*recorded(first)["graph"]["nodes"], *second[0]]}}, rules="web-3")
    assert skips(got) == [("owner", 3), ("owner", 5)]


def test_one_flow_mapped_under_two_markers_is_two_candidates_a_step():
    got = ranked(a_map(), a_map(marker="knight-lab-order-placed"))
    assert skips(got) == [("owner", 3), ("owner", 3), ("owner", 5), ("owner", 5)]


@pytest.mark.parametrize("change", [
    lambda job: None, lambda job: {**job, "account": "other"}, lambda job: {**job, "target": "other.lab.test"},
    lambda job: {**job, "profile": "variant"}, lambda job: {**job, "inputs": {**job["inputs"], "steps": STEPS[:-1]}},
], ids=["no-job", "another-account", "another-target", "another-profile", "other-steps"])
def test_a_map_node_that_names_no_finished_map_job_stops_the_plan(change):
    nodes, job = a_map()
    rec = recorded((nodes, job))
    rec["done"] = [j for j in rec["done"] if j != job] + [j for j in [change(job)] if j]
    with pytest.raises(plan.PlanError, match="names a job that is not a finished map in the plan's done list"):
        plan.compute(rec, rules="web-3")


def test_a_map_nodes_own_account_must_be_its_jobs():
    # By hand: the node names a real finished job and another account beside it.
    nodes, job = a_map()
    with pytest.raises(plan.PlanError, match="so its steps are no operator's"):
        ranked(([{**nodes[0], "account": "other"}, *nodes[1:]], job))


@pytest.mark.parametrize("change", [{"method": None}, {"path_template": None}, {"statuses": []}, {"statuses": [409]}, {"statuses": [500]}],
                         ids=["no-method", "no-path", "no-answer", "refused", "a-fault"])
def test_a_step_the_judge_would_not_count_is_not_left_out(change):
    """Failed before: the rule asked only that a request may change something, and the judge that it is named
    and was taken, so such a call changed the target twice and could only end inconclusive."""
    nodes, job = a_map()
    bent = [{**n, **change} if n.get("step") == 5 and n.get("kind") == "workflow_step" else n for n in nodes]
    assert skips(ranked((bent, job))) == [("owner", 3)]
    last = [{**n, **change} if n.get("step") == 7 and n.get("kind") == "workflow_step" else n for n in nodes]
    got = ranked((last, job))
    assert got["candidates"] == [] and "its last step changed nothing" in notes(got)


def test_a_map_the_graph_could_not_keep_whole_says_so():
    # Failed before: a changing step past the graph's cap was missed with no word of it.
    nodes, job = a_map()
    got = ranked(([{**nodes[0], "requests_not_kept": 7}, *nodes[1:]], job))
    assert skips(got) == [("owner", 3), ("owner", 5)]
    assert "7 of its requests were past what the graph keeps, so a step that changed something may be missing here" in notes(got)
    assert "past what the graph keeps" not in notes(ranked(a_map()))


def test_no_other_set_plans_a_variant():
    rec = recorded(a_map())
    for name in ("web-1", "web-2"):
        rec["weights"]["cost"] |= {"web/signin/http": 2, "web/signin/https": 2}
        assert not [c for c in plan.compute(rec, rules=name)["candidates"] if c["tool"] == "playwright"]


def test_its_weights_table_refuses_a_key_it_does_not_read():
    shipped = plan.load_weights(None, "web-3")
    assert shipped["cost"]["web/playwright/http"] == 6
    with pytest.raises(plan.PlanError):
        plan.validate_weights({"rules": {"web-3": {"planner": {**shipped, "step_skip_cap": 9}}}}, "web-3")


def test_knight_approve_names_the_step_left_out_and_the_marker(capsys):
    from knight import cli

    call = {"lane": "web", "tool": "playwright", "profile": "variant", "inputs": variant_job()["inputs"]}
    assert cli._flow_lines(call, "  ") == ["  runs the steps twice, the second time without step 5: click Pay", f"  marker {MARKER}"]
    assert cli._flow_lines({**call, "inputs": {**call["inputs"], "skip": 4}}, "")[0].endswith("without step 4: open /shop/weak/pay")
    mapped = {**call, "profile": "workflow", "inputs": {k: v for k, v in call["inputs"].items() if k != "skip"}}
    assert cli._flow_lines(mapped, "  ") == [f"  marker {MARKER}"]
    for other in (None, {}, {**call, "inputs": None}, {**call, "profile": "browse"}, {**call, "tool": "signin"}, {**call, "lane": ["web"]}):
        assert cli._flow_lines(other, "  ") == [], other
