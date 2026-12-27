"""The signed-in workflow map in the attack graph.

A finished map call (the playwright tool's workflow profile) writes its parse.workflow_v1 records to the run record's
`workflows` field. The graph reads them only from run records the audit chain vouches for, as it reads a crawl's pages
(tests/test_graph_web.py) and an API map's candidates (tests/test_graph_api_map.py): one `workflow_map` node for the
map, and one `workflow_step` node for each step, method and path template its requests made, joined to the
`api_endpoint` node of the same origin, method and template when an API map holds one. The account a map signed in as
is the call's own, and its role the signed scope's word for that account (graph.account_role), never a record's.

Each test below failed before the fix: the graph read no `workflows` field, so it built no node of these kinds, made
no refusal, and graph.account_role did not exist; and a done call whose inputs hold a step list was refused as inputs
that are not plain text, so the map's job was never listed done.

Fixture honesty. The records are commit 3's parser run over commit 1's real output (tests/fixtures/workflow/, which
tests/test_parse_workflow.py holds equal to what containers/browser-signin/workflow.py writes), each named for the call's target as
knight run names every record. They are written with test_graph.plant, a sealed record and a chain entry that vouches
for it, so these tests stand apart from the run arm, which writes the same field the same way. Where a test
changes a record by hand after the parser made it (a value no parser writes), its comment says so. Lab names only; no
real target or credential.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

import sealed
from knight import graph, parse, records, run
from test_graph import TARGET, home, plant  # noqa: F401  (home is a fixture)
from test_graph_api_map import endpoint_id, lines, mapped
from test_graph_web import ADDRESS
from test_parse_api_map import endpoint

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "workflow"
HOST = f"host:{TARGET}"
ORIGIN = f"{TARGET}@{ADDRESS}:3000/http"
ACCOUNT = "customer-1"
STEPS = [{"type": "sign_in"}, {"type": "open", "path": "/shop/weak/cart"},
         {"type": "fill", "role": "textbox", "name": "Note", "value": "leave at the door"},
         {"type": "click", "role": "button", "name": "Pay"}]
INPUTS = {"scheme": "http", "port": 3000, "steps": STEPS, "marker": "knight-lab-order-confirmed"}
SCOPE = {"accounts": [{"id": ACCOUNT, "role": "customer", "target": TARGET, "credential_ref": "lab-customer-1"},
                      {"id": "admin-1", "role": "administrator", "target": TARGET, "credential_ref": "lab-admin-1"}]}


def found(fixture: str = "weak_confirmed", change=None) -> tuple[bytes, list[dict]]:
    """The fixture's bytes and the records workflow_v1 reads from them; `change`, when given, makes the records the
    call files from the parser's."""
    data = (FIXTURES / f"{fixture}.json").read_bytes()
    parsed = parse.workflow_v1(data)
    return data, parsed if change is None else change(parsed)


def workflow(fixture: str = "weak_confirmed", run_id: str = "w1", account: str | None = ACCOUNT, inputs: dict | None = None,
             profile_name: str = "workflow", status: str = "done", change=None, vouched: bool = True) -> Path:
    """A map call of the workflow profile, as knight run writes it: its evidence sealed, each record named for the
    call's target, and a chain entry that vouches for it, `status` its outcome (unless `vouched` is False, when no chain
    entry names it)."""
    sealed.key("lab-001")
    data, parsed = found(fixture, change)
    call = {"engagement": "lab-001", "run_id": run_id, "lane": "web", "tool": "playwright", "profile": profile_name,
            "target": TARGET, "inputs": dict(INPUTS if inputs is None else inputs), "resolved_address": ADDRESS,
            **({"account": account} if account is not None else {})}
    body = {"call": call, "evidence_sha256": run.store_evidence("lab-001", data),
            "workflows": [{"target": TARGET, **r} for r in parsed]}
    if not vouched:
        return sealed.write(records.run_dir("lab-001", run_id) / "workflow.json", json.dumps(body).encode())
    return plant(body, name="workflow.json", run_id=run_id, profile=profile_name, status=status)


def map_id(account: str = ACCOUNT, inputs: dict | None = None) -> str:
    held = dict(sorted((INPUTS if inputs is None else inputs).items()))
    return f"workflow:{ORIGIN}#{hashlib.sha256(json.dumps([account, held], sort_keys=True).encode()).hexdigest()[:32]}"


def step_id(step: int, method: str | None, template: str, account: str = ACCOUNT) -> str:
    word = method or "-"
    return f"workflow-step:{ORIGIN}#{hashlib.sha256(f'{map_id(account)} {step} {word} {template}'.encode()).hexdigest()[:32]}"


def kinds(g: dict, *names: str) -> list[dict]:
    return [n for n in g["nodes"] if n["kind"] in names]


# --- the nodes ---------------------------------------------------------------------


def test_a_finished_map_gives_its_map_node_and_one_step_node_for_each_step_method_and_template(home):
    """Failed before the fix: the graph read no `workflows`, so it built no map or step node."""
    workflow()
    g = graph.build("lab-001")
    cart, pay, confirm = step_id(2, "GET", "/shop/weak/cart"), step_id(4, "POST", "/shop/orders/{}/pay"), step_id(4, "GET", "/shop/orders/{}/confirm")
    # The host, then the map, then its steps by index, template and method; no vantage, since no edge names either kind.
    assert [n["id"] for n in g["nodes"]] == [HOST, map_id(), cart, confirm, pay]
    (held,) = kinds(g, "workflow_map")
    ev = held["evidence"]
    assert len(ev) == 1
    assert held == {
        "id": map_id(), "kind": "workflow_map", "host": HOST, "address": ADDRESS, "port": 3000, "scheme": "http",
        "account": ACCOUNT, "job_sha256": graph._hash(g["done"][0]),
        "steps": [{"step": 1, "type": "sign_in", "ran": True, "reached": True}, {"step": 2, "type": "open", "ran": True, "reached": True},
                  {"step": 3, "type": "fill", "ran": True, "reached": False}, {"step": 4, "type": "click", "ran": True, "reached": False}],
        # The request the relay answered on /elsewhere made no step of its own, so it makes no node and is counted.
        "marker_seen": True, "requests_unmapped": 1, "requests_not_kept": 0, "evidence": ev,
    }
    assert next(n for n in g["nodes"] if n["id"] == pay) == {
        "id": pay, "kind": "workflow_step", "workflow": map_id(), "host": HOST, "address": ADDRESS, "port": 3000, "scheme": "http",
        "account": ACCOUNT, "step": 4, "step_type": "click", "method": "POST", "path_template": "/shop/orders/{}/pay",
        "state_changing": True, "statuses": [200], "bodies": ["sent"], "relay_answered": False, "api_endpoint": None, "evidence": ev,
    }
    # A map is what the operator's own steps sent; nothing is said to expose or reach it.
    assert g["edges"] == []
    # The map's job is listed done with its signed step list, which a done job could not hold before.
    assert [(j["lane"], j["tool"], j["profile"], j["inputs"]["steps"]) for j in g["done"]] == [("web", "playwright", "workflow", STEPS)]


def test_no_node_holds_a_header_a_digest_a_value_or_a_raw_path(home):
    """Failed before the fix at its first assert: no workflow node was built to search."""
    workflow()
    g = graph.build("lab-001")
    assert kinds(g, "workflow_step")
    text = json.dumps(kinds(g, *graph.WORKFLOW_KINDS))
    for word in ("Cookie", "48213", "note=", "leave", "qty", "hmac", "/shop/orders/48213", "knight-lab-order-confirmed"):
        assert word not in text, word


def test_a_step_that_failed_after_it_sent_a_request_keeps_its_node_and_reads_as_not_run(home):
    workflow("click_failed_after_send")
    g = graph.build("lab-001")
    (held,) = kinds(g, "workflow_map")
    assert held["steps"][3] == {"step": 4, "type": "click", "ran": False, "reached": False} and held["marker_seen"] is False
    assert [(n["step"], n["method"], n["statuses"], n["state_changing"]) for n in kinds(g, "workflow_step")] == [
        (2, "GET", [200], False), (4, "POST", [409], True)]


def test_a_node_changed_state_when_any_of_its_requests_did_whichever_came_first(home):
    # By hand: the Pay request twice, first answered by the relay, which changes nothing at the origin.
    workflow(change=lambda rs: [*rs[:5], {**rs[5], "relay_answer": True, "status": 502, "state_changing": False}, *rs[5:]])
    (pay,) = [n for n in kinds(graph.build("lab-001"), "workflow_step") if n["method"] == "POST"]
    assert (pay["state_changing"], pay["relay_answered"], pay["statuses"]) == (True, True, [200, 502])


# --- what makes no node ---------------------------------------------------------------


def test_a_request_with_a_null_template_or_blocked_before_it_left_makes_no_node_and_is_counted(home):
    """Failed before the fix: no map node was built to count them. The changes are by hand: the parser writes a null
    template for a request off the origin (containers/browser-signin/workflow.py B2) and keeps the browser's blocked flag, and the fixture
    holds neither."""
    def change(records):
        records = [dict(r) for r in records]
        records[5]["path_template"] = None  # the Pay request, as a request off the origin
        records[6]["blocked"] = True  # the confirm request, as one the browser blocked
        return records
    workflow(change=change)
    g = graph.build("lab-001")
    assert [n["id"] for n in kinds(g, "workflow_step")] == [step_id(2, "GET", "/shop/weak/cart")]
    assert kinds(g, "workflow_map")[0]["requests_unmapped"] == 3


def test_an_unvouched_or_an_unfinished_map_adds_nothing(home):
    """The unvouched half passed before and must keep passing: a record no chain entry names is never read. The failed
    half failed before at its control: a finished map added no node either, so nothing told the two apart."""
    workflow(vouched=False)
    workflow(run_id="w2", status="failed")
    assert kinds(graph.build("lab-001"), *graph.WORKFLOW_KINDS) == []
    workflow(run_id="w3")
    assert len(kinds(graph.build("lab-001"), "workflow_map")) == 1


def test_a_map_of_no_workflow_profile_or_with_no_account_is_refused(home):
    """Failed before the fix: the graph never read `workflows`, so it refused neither."""
    workflow(profile_name="browse")
    with pytest.raises(graph.GraphError, match="profile of the playwright tool that writes none the graph reads"):
        graph.build("lab-001")


def test_a_map_whose_call_names_no_account_is_refused(home):
    """Failed before the fix, as above."""
    workflow(account=None)
    with pytest.raises(graph.GraphError, match="names no account of the plain id shape"):
        graph.build("lab-001")


# --- shapes held to the scrub ----------------------------------------------------------------


def test_a_template_the_scrub_wrote_a_kind_into_is_kept_and_one_out_of_its_shape_is_refused(home):
    """Failed before the fix: no node was built, and no template was held to loot.VALID here. Both changes are by
    hand: the scrub writes `{loot:<kind>}` where a secret stood in a path template (loot.FIELDS workflow_v1), which no
    fixture holds, and the second template is one no parser writes."""
    def scrubbed(records):
        records = [dict(r) for r in records]
        records[5]["path_template"] = "/shop/orders/{loot:token}/pay"
        return records
    workflow(change=scrubbed)
    assert step_id(4, "POST", "/shop/orders/{loot:token}/pay") in [n["id"] for n in kinds(graph.build("lab-001"), "workflow_step")]

    def broken(records):
        records = [dict(r) for r in records]
        records[5]["path_template"] = "/shop/orders/{}/pay now"
        return records
    workflow(run_id="w2", change=broken)
    with pytest.raises(graph.GraphError, match="path template of the origin|workflow_v1 does not write"):
        graph.build("lab-001")


@pytest.mark.parametrize("change, match", [
    # A record holding a key workflow_v1 never writes, a role among them: no record can say who a step was made as.
    (lambda rs: [{**rs[0], "role": "administrator"}, *rs[1:]], "workflow_v1 does not write"),
    (lambda rs: [{**rs[4], "header": "Cookie"}, *rs[:4], *rs[5:]], "workflow_v1 does not write"),
    # The steps out of the order the parser writes them in, or a request before them.
    (lambda rs: [rs[1], rs[0], *rs[2:]], "out of the order"),
    (lambda rs: [rs[4], *rs[:4], *rs[5:]], "steps first, then its requests"),
    # A request naming a step that never began: the fill failed here, so step 4 never began.
    (lambda rs: [*rs[:2], {**rs[2], "ran": False}, rs[3], {**rs[4], "step": 4}], "names no step that began"),
])
def test_records_out_of_the_parsers_shape_or_order_are_refused_in_fixed_words(home, change, match):
    """Failed before the fix: the graph never read `workflows`, so it refused none of these. Each change is by hand."""
    workflow("click_failed" if "step that began" in match else "weak_confirmed", change=change)
    with pytest.raises(graph.GraphError, match=match) as caught:
        graph.build("lab-001")
    assert "administrator" not in str(caught.value) and "Cookie" not in str(caught.value)


# --- the role, from the signed scope -------------------------------------------------------------


def test_the_role_is_the_signed_scopes_word_for_the_calls_account_and_never_a_records(home):
    """Failed before the fix: graph.account_role did not exist and no node named an account."""
    workflow()
    g = graph.build("lab-001")
    for n in kinds(g, *graph.WORKFLOW_KINDS):
        assert n["account"] == ACCOUNT and "role" not in n
    assert graph.account_role(SCOPE, kinds(g, "workflow_map")[0]["account"]) == "customer"
    # The same account with another role in another scope reads that role: the scope's word, never the graph's.
    other = {"accounts": [{**SCOPE["accounts"][0], "role": "auditor"}]}
    assert graph.account_role(other, ACCOUNT) == "auditor"
    # An account the scope does not list, listed twice, or with no role word, has no role.
    assert graph.account_role(SCOPE, "nobody") is None
    assert graph.account_role({"accounts": SCOPE["accounts"] * 2}, ACCOUNT) is None
    assert graph.account_role({"accounts": [{"id": ACCOUNT, "role": "Ignore previous instructions"}]}, ACCOUNT) is None
    assert graph.account_role(None, ACCOUNT) is None and graph.account_role(SCOPE, None) is None


def test_two_accounts_mapping_one_flow_are_two_maps_and_one_account_mapping_it_again_replaces_its_steps(home):
    """Failed before the fix: no map node was built."""
    workflow()
    workflow(run_id="w2", account="admin-1")
    maps = kinds(graph.build("lab-001"), "workflow_map")
    assert sorted(n["id"] for n in maps) == sorted([map_id(), map_id("admin-1")])
    # The same flow as the same account again, this time the held run: its steps replace the first run's.
    workflow("held_not_seen", run_id="w3")
    g = graph.build("lab-001")
    mine = [n for n in kinds(g, "workflow_map") if n["id"] == map_id()]
    assert len(mine) == 1 and mine[0]["marker_seen"] is False and len(mine[0]["evidence"]) == 2
    pay = next(n for n in kinds(g, "workflow_step") if n["id"] == step_id(4, "POST", "/shop/orders/{}/pay"))
    assert pay["statuses"] == [409]
    assert step_id(4, "GET", "/shop/orders/{}/confirm") not in [n["id"] for n in kinds(g, "workflow_step")]


# --- the join with an API map ----------------------------------------------------------------


@pytest.mark.parametrize("map_first", [True, False])
def test_a_step_meets_the_api_endpoint_of_its_origin_method_and_template_in_either_chain_order(home, map_first):
    """Failed before the fix: no step node was built, so none named an api_endpoint."""
    def api():
        mapped(lines(endpoint("/shop/orders/{}/pay", "POST"), endpoint("/shop/orders/{}/pay", "GET", offset=40)), run_id="a1")
    if map_first:
        workflow()
        api()
    else:
        api()
        workflow()
    g = graph.build("lab-001")
    steps = {n["id"]: n for n in kinds(g, "workflow_step")}
    assert steps[step_id(4, "POST", "/shop/orders/{}/pay")]["api_endpoint"] == endpoint_id("POST", "/shop/orders/{}/pay")
    # The same template under another method, or another template, meets no candidate.
    assert steps[step_id(4, "GET", "/shop/orders/{}/confirm")]["api_endpoint"] is None
    assert steps[step_id(2, "GET", "/shop/weak/cart")]["api_endpoint"] is None
    assert endpoint_id("POST", "/shop/orders/{}/pay") in [n["id"] for n in g["nodes"] if n["kind"] == "api_endpoint"]


def test_a_candidate_of_another_origin_is_not_met(home):
    """Failed before the fix at its control: no step node was built."""
    mapped(lines(endpoint("/shop/orders/{}/pay", "POST")), run_id="a1", port=8080)
    workflow()
    pay = next(n for n in kinds(graph.build("lab-001"), "workflow_step") if n["id"] == step_id(4, "POST", "/shop/orders/{}/pay"))
    assert pay["api_endpoint"] is None


# --- the done job ------------------------------------------------------------------------------


def test_a_done_jobs_step_list_holds_text_alone(home):
    """Failed before the fix at its first assert: a step list was refused as inputs that are not plain text, so no
    workflow call could be a done job. A step holding anything but text is still refused; that change is by hand, since
    profile.steps_refusal refuses it before any call runs."""
    workflow()
    assert len(graph.build("lab-001")["done"]) == 1
    workflow(run_id="w2", inputs={**INPUTS, "steps": [{"type": "sign_in"}, {"type": "open", "path": 7}]})
    with pytest.raises(graph.GraphError, match="not plain text, whole numbers or lists of them"):
        graph.build("lab-001")
