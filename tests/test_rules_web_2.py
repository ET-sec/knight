"""Rule set web-2: web-1's rules, then a two-account read for each object the signed scope's access_control lists.

web_2._rank is web-2's ranking: it hands the job rule one more node, a
copy of the signed scope's access_control list, and ranks with common_v2, so each swap candidate carries its account
and owner_account. Only web-2 reads the node: no frozen set's job rule sees it. A swap is planned only for an item whose
web app the graph has seen (the target, port and scheme of a web_app node), and over http only where the target is the
lab's (a name under .lab.test); a finished swap of the same item is not planned again.
"""

import copy
import json
from pathlib import Path

import pytest

from knight import plan, rules
from knight.rules import common, hashing, web_1, web_2

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "plan" / "web-1-lab-v1.json"
LAB = "juice-shop.lab.test"
SHOP = "shop.example.test"
STEP = {"kind": "json", "path": "/api/login", "username_field": "name", "password_field": "password",
        "session": {"kind": "bearer", "name": "token"}, "check_path": "/api/session", "port": 3000, "scheme": "http"}
NOTE = {"target": LAB, "scheme": "http", "port": 3000, "path": "/api/notes/1", "account": "other", "owner_account": "owner",
        "marker": "knight-lab-note-of-owner"}
ORDER = dict(NOTE, path="/api/orders/1", marker="knight-lab-order-of-owner")


def app(target: str, port: int, scheme: str) -> dict:
    return {"id": f"web:{target}@172.18.0.2:{port}/{scheme}", "kind": "web_app", "host": f"host:{target}", "address": "172.18.0.2",
            "port": port, "scheme": scheme, "pages_not_kept": 0, "evidence": []}


LAB_APP = app(LAB, 3000, "http")


def recorded(*items, apps=(LAB_APP,), targets=(LAB,), done=None) -> dict:
    rec = copy.deepcopy(json.loads(FIXTURE.read_text(encoding="utf-8"))["recorded"])
    sc = rec["scope"]
    sc["targets"] = list(targets)
    sc["knowledge"] = {"level": "gray_box"}
    sc["accounts"] = [{"id": i, "target": t, "role": i, "credential_ref": f"{i}-{n}", "signin": dict(STEP)}
                      for n, t in enumerate(targets) for i in ("owner", "other")]
    sc["access_control"] = [copy.deepcopy(i) for i in items]
    rec["graph"]["nodes"] = [*rec["graph"]["nodes"], *({"id": f"host:{t}", "kind": "host", "target": t, "addresses": [], "evidence": []}
                                                       for t in targets if t != LAB), *copy.deepcopy(list(apps))]
    rec["weights"]["cost"] |= {"web/signin/http": 2, "web/signin/https": 2}
    if done is not None:
        rec["done"] = done
    return rec


def swaps(ranked: dict) -> list[dict]:
    return [c for c in ranked["candidates"] if c["tool"] == "signin"]


def test_web_2_is_registered_with_its_own_ranking_and_frozen_table():
    web = rules.get("web-2")
    assert web.modules == ("knight.rules.web_2_set", "knight.rules.web_2", "knight.rules.common_v2", "knight.rules.web_1_set",
                           "knight.rules.web_1", "knight.rules.common", "knight.naming", "knight.addresses")
    assert web.rank is web_2._rank and web.jobs is web_2._rule_jobs and web.score is web_1._score
    assert hashing.frozen_problems(web) == []
    assert hashing.closure(web.modules[:1]) == set(web.modules)


def test_each_listed_object_on_a_seen_web_app_is_one_swap_with_its_accounts():
    ranked = plan.compute(recorded(NOTE, ORDER), rules="web-2")
    found = {c["inputs"]["object"]: c for c in swaps(ranked)}
    assert sorted(found) == ["/api/notes/1", "/api/orders/1"]
    note = found["/api/notes/1"]
    assert (note["lane"], note["tool"], note["profile"], note["target"], note["origin"], note["rule"]) == ("web", "signin", "swap", LAB, "rule", web_2.SWAP_RULE)
    assert note["inputs"] == {"scheme": "http", "port": 3000, "method": "GET", "object": "/api/notes/1", "marker": "knight-lab-note-of-owner"}
    assert (note["account"], note["owner_account"]) == ("other", "owner")
    assert note["key"].startswith(f"web/signin/http/{LAB}/swap/") and note["cost"] == 2


def unranked(candidates: list[dict]) -> list[dict]:
    return [{k: v for k, v in c.items() if k != "rank"} for c in candidates]


def test_web_1s_candidates_stand_as_web_1_plans_them():
    # The swaps take ranks among them, so the rows are compared without their rank, in order.
    rec = recorded(NOTE)
    web = plan.compute(rec, rules="web-2")
    assert unranked([c for c in web["candidates"] if c["tool"] != "signin"]) == unranked(plan.compute(rec, rules="web-1")["candidates"])


def test_no_frozen_sets_job_rule_sees_the_access_control_node(monkeypatch):
    # Every web, ai, mcp and verify set but web-2, web-3 and all-1, which share its ranking, names none, so each ranks with
    # common._rank, which hands its job rule the nodes compute gives it; web-1 is asked here, the others' job rules read
    # the same nodes. No access_control node among them. Each re set ranks the scope's artifacts with a ranking of its
    # own rule module (re_1._rank, which the later re sets call whole), which never calls common._rank.
    own = {id: s.rank for id, s in rules.RULE_SETS.items() if s.rank is not None}
    assert sorted(id for id in own if id.startswith(("all-", "web-"))) == ["all-1", "web-2", "web-3"]
    assert {id for id in rules.RULE_SETS if id.startswith("re-")} == {id for id in own if id.startswith("re-")}
    assert all(own[id].__module__.startswith("knight.rules.re_") for id in own if id.startswith("re-"))
    seen = []
    real = common._rank
    monkeypatch.setattr(common, "_rank", lambda sc, done, w, nodes, *a, **k: seen.append([n.get("kind") for n in nodes]) or real(sc, done, w, nodes, *a, **k))
    plan.compute(recorded(NOTE), rules="web-1")
    assert seen and all(web_2.ACCESS_NODE not in kinds for kinds in seen)
    # web-2's ranking adds it, through common_v2, which calls common._rank too.
    seen.clear()
    plan.compute(recorded(NOTE), rules="web-2")
    assert seen and all(web_2.ACCESS_NODE in kinds for kinds in seen)


@pytest.mark.parametrize(("apps", "why"), [((), "no web app"), ((app(LAB, 3001, "http"),), "no web app"), ((app(LAB, 3000, "https"),), "no web app")],
                         ids=["none", "other-port", "other-scheme"])
def test_an_object_whose_web_app_the_graph_has_not_seen_is_a_note_not_a_swap(apps, why):
    ranked = plan.compute(recorded(NOTE, apps=apps), rules="web-2")
    assert swaps(ranked) == []
    assert any(s["entry"] == LAB and why in s["why"] for s in ranked["skipped"]), ranked["skipped"]


def test_an_http_object_off_the_lab_is_a_note_and_https_is_planned():
    http = dict(NOTE, target=SHOP)
    https = dict(NOTE, target=SHOP, scheme="https", path="/api/notes/2")
    rec = recorded(http, https, apps=(app(SHOP, 3000, "http"), app(SHOP, 3000, "https")), targets=(LAB, SHOP))
    ranked = plan.compute(rec, rules="web-2")
    assert [(c["target"], c["inputs"]["scheme"]) for c in swaps(ranked)] == [(SHOP, "https")]
    assert any(s["entry"] == SHOP and "over http only on the lab" in s["why"] for s in ranked["skipped"]), ranked["skipped"]


def test_a_finished_swap_of_the_same_object_is_not_planned_again():
    finished = {"lane": "web", "tool": "signin", "target": LAB, "account": "other", "owner_account": "owner",
                "inputs": {"scheme": "http", "port": 3000, "method": "GET", "object": "/api/notes/1", "marker": "knight-lab-note-of-owner"}}
    rec = recorded(NOTE, ORDER, done=[*json.loads(FIXTURE.read_text(encoding="utf-8"))["recorded"]["done"], finished])
    assert [c["inputs"]["object"] for c in swaps(plan.compute(rec, rules="web-2"))] == ["/api/orders/1"]


def test_a_scope_with_no_access_control_plans_what_web_1_plans():
    rec = recorded()
    del rec["scope"]["access_control"]
    assert unranked(plan.compute(rec, rules="web-2")["candidates"]) == unranked(plan.compute(rec, rules="web-1")["candidates"])


def test_two_objects_with_the_same_path_and_other_accounts_are_two_swaps():
    swapped = dict(NOTE, account="owner", owner_account="other")
    keys = [c["key"] for c in swaps(plan.compute(recorded(NOTE, swapped), rules="web-2"))]
    assert len(keys) == 2 and len(set(keys)) == 2


# --- The failure cap and the one node --------------------------------------------------

NOTE_INPUTS = {"scheme": "http", "port": 3000, "method": "GET", "object": "/api/notes/1", "marker": "knight-lab-note-of-owner"}


def failing(n: int, inputs: dict = NOTE_INPUTS) -> dict:
    return {"lane": "web", "tool": "signin", "target": LAB, "inputs": dict(inputs), "account": "other", "owner_account": "owner",
            "failures": n, "causes": ["tool_exit"]}


def test_a_swap_that_failed_as_often_as_web_1_caps_a_crawl_is_not_planned_again():
    assert web_2.SWAP_MAX_FAILURES == web_1.CRAWL_MAX_FAILURES
    rec = recorded(NOTE, ORDER)
    rec["failed"] = [failing(web_1.CRAWL_MAX_FAILURES)]
    ranked = plan.compute(rec, rules="web-2")
    assert [c["inputs"]["object"] for c in swaps(ranked)] == ["/api/orders/1"]
    assert any(s["entry"] == LAB and f"failed {web_1.CRAWL_MAX_FAILURES} times" in s["why"] for s in ranked["skipped"]), ranked["skipped"]


def test_failures_below_the_cap_or_of_another_object_leave_the_swap_planned():
    rec = recorded(NOTE)
    rec["failed"] = [failing(web_1.CRAWL_MAX_FAILURES - 1), failing(9, dict(NOTE_INPUTS, object="/api/notes/9"))]
    assert [c["inputs"]["object"] for c in swaps(plan.compute(rec, rules="web-2"))] == ["/api/notes/1"]


def test_failures_of_one_swap_add_up_across_entries():
    rec = recorded(NOTE)
    rec["failed"] = [failing(1), failing(web_1.CRAWL_MAX_FAILURES - 1)]
    assert swaps(plan.compute(rec, rules="web-2")) == []


def test_the_job_rule_refuses_more_than_one_access_control_node():
    node = {"kind": web_2.ACCESS_NODE, "items": [dict(NOTE)]}
    with pytest.raises(common.PlanError, match=r"^the web-2 job rule was handed more than one access_control node"):
        web_2._rule_jobs(LAB, [], [node, dict(node)])


def test_a_graph_node_of_the_access_control_kind_stops_the_plan():
    # Only the node web_2._rank adds counts: a graph that holds one of that kind would be a second.
    rec = recorded(NOTE)
    rec["graph"]["nodes"].append({"kind": web_2.ACCESS_NODE, "items": [dict(NOTE, path="/api/forged")]})
    with pytest.raises(common.PlanError, match=r"^the web-2 job rule was handed more than one access_control node"):
        plan.compute(rec, rules="web-2")


# --- gaps mutation testing found ----------------------------------------------------------------


def test_the_cap_note_names_the_causes_in_the_sign_in_tools_words():
    rec = recorded(NOTE)
    rec["failed"] = [failing(1), dict(failing(1), causes=["parser"])]
    (note,) = [s for s in plan.compute(rec, rules="web-2")["skipped"] if "failed 2 times" in s["why"]]
    assert "(the parser refused its output, or the sign-in tool exited with an error)" in note["why"]


@pytest.mark.parametrize("change", [{"tool": "scrapling"}, {"lane": "scout"}, {"target": SHOP}], ids=["other-tool", "other-lane", "other-target"])
def test_a_finished_call_that_is_not_this_swap_does_not_count_as_done(change):
    finished = dict({"lane": "web", "tool": "signin", "target": LAB, "inputs": dict(NOTE_INPUTS), "account": "other",
                     "owner_account": "owner"}, **change)
    rec = recorded(NOTE, done=[*json.loads(FIXTURE.read_text(encoding="utf-8"))["recorded"]["done"], finished])
    assert [c["inputs"]["object"] for c in swaps(plan.compute(rec, rules="web-2"))] == ["/api/notes/1"]


def test_an_item_is_planned_on_its_own_target_alone():
    # Both targets have a seen web app on the item's port and scheme; the item names the lab target only.
    rec = recorded(NOTE, apps=(LAB_APP, app(SHOP, 3000, "http")), targets=(LAB, SHOP))
    assert [c["target"] for c in swaps(plan.compute(rec, rules="web-2"))] == [LAB]


def test_an_https_item_off_the_lab_is_not_planned_on_the_lab_target():
    # An https item passes both targets' scheme rule, so only the target check keeps it on its own target.
    item = dict(NOTE, target=SHOP, scheme="https")
    rec = recorded(item, apps=(app(LAB, 3000, "https"), app(SHOP, 3000, "https")), targets=(LAB, SHOP))
    assert [c["target"] for c in swaps(plan.compute(rec, rules="web-2"))] == [SHOP]


# --- that change: two readers of one listed object ------------------------------------
# Each test below failed before its fix: a finished or failed swap job named no account, so web-2 compared inputs
# alone, and one reader's finished or capped swap silently stopped the other's, with no note.

LOW = dict(NOTE, account="low")
OTHER = dict(NOTE)  # account other, owner owner: the same object and marker as LOW's


def swap_job(account: str, owner: str = "owner", **more) -> dict:
    return {"lane": "web", "tool": "signin", "profile": "swap", "target": LAB, "inputs": dict(NOTE_INPUTS),
            "account": account, "owner_account": owner, **more}


def accounts_of(ranked: dict) -> list[tuple[str, str]]:
    return [(c["account"], c["owner_account"]) for c in swaps(ranked)]


def test_a_finished_swap_by_one_reader_leaves_the_other_readers_swap_planned_and_says_so():
    rec = recorded(LOW, OTHER, done=[*json.loads(FIXTURE.read_text(encoding="utf-8"))["recorded"]["done"], swap_job("low")])
    ranked = plan.compute(rec, rules="web-2")
    assert accounts_of(ranked) == [("other", "owner")]
    notes = [s["why"] for s in ranked["skipped"] if s["entry"] == LAB and "finished" in s["why"]]
    assert notes == ["the swap of an object on http port 3000 as low, owned by owner, has finished, so no rule plans it "
                     "again; run it by hand to read it again"]


def test_a_swap_finished_with_the_owner_and_reader_the_other_way_round_is_another_swap():
    rec = recorded(OTHER, done=[*json.loads(FIXTURE.read_text(encoding="utf-8"))["recorded"]["done"],
                                swap_job("owner", "other")])
    assert accounts_of(plan.compute(rec, rules="web-2")) == [("other", "owner")]


def test_one_readers_failures_cap_that_reader_alone():
    rec = recorded(LOW, OTHER)
    rec["failed"] = [swap_job("low", failures=web_1.CRAWL_MAX_FAILURES, causes=["tool_exit"])]
    ranked = plan.compute(rec, rules="web-2")
    assert accounts_of(ranked) == [("other", "owner")]
    assert any("as low, owned by owner, failed 2 times" in s["why"] for s in ranked["skipped"]), ranked["skipped"]


def test_the_two_readers_swaps_are_two_jobs_each_with_its_accounts():
    assert sorted(accounts_of(plan.compute(recorded(LOW, OTHER), rules="web-2"))) == [("low", "owner"), ("other", "owner")]


SWAP_CALL = {"lane": "web", "tool": "signin", "profile": "swap", "target": LAB, "inputs": dict(NOTE_INPUTS),
             "account": "low", "owner_account": "owner"}


def test_a_swap_calls_job_carries_its_two_accounts_and_every_other_job_keeps_its_shape():
    from knight import graph

    assert graph._done_job(dict(SWAP_CALL), "r.json", "swap") == {
        "lane": "web", "tool": "signin", "profile": "swap", "target": LAB, "inputs": dict(sorted(NOTE_INPUTS.items())),
        "account": "low", "owner_account": "owner"}
    # A sign-in call of another profile names an account too, and keeps the job shape plans recorded before (plan.py's
    # --check compares the jobs done it rebuilds with those a plan recorded).
    account = dict(SWAP_CALL, profile="account", inputs={"scheme": "http", "port": 3000})
    del account["owner_account"]
    assert "account" not in graph._done_job(account, "r.json", "account")


@pytest.mark.parametrize("bad", [{"account": "Low One"}, {"owner_account": 7}, {"account": "a" * 65}])
def test_a_swap_calls_account_that_is_not_a_plain_id_stops_the_build(bad):
    from knight import graph

    with pytest.raises(graph.GraphError, match="names an account that is not a plain id"):
        graph._done_job(dict(SWAP_CALL, **bad), "r.json", "swap")
