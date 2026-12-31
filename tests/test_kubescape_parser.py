"""The parser of what Knight's kubescape script prints (parse.kubescape_json_v1).

No kubescape has run for Knight: every output is made up in the form its source at v4.0.21 gives (tests/kubescapeout.py). Each test
failed before: no parser read the result.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

import pytest

import kubescapeout as k
from knight import failure, parse, parsers, profile, run, tools


def parsed(**change: Any) -> list[dict[str, Any]]:
    records = parse.kubescape_json_v1(k.output(**change))
    parsers.check_records("kubescape_json_v1", records)
    return records


def one(**change: Any) -> dict[str, Any]:
    (record,) = parsed(**change)
    return record


def refused(data: bytes) -> str:
    with pytest.raises(parse.ParseError) as caught:
        parse.kubescape_json_v1(data)
    return str(caught.value)


def test_a_deployment_its_replicaset_and_its_pod_are_one_and_the_record_names_it() -> None:
    assert one() == {
        "control_id": "C-0057", "framework": "nsa", "state": "failed", "why": None, "severity": "high", "failed": 3, "passed": 0, "skipped": 0,
        "counted": 1, "other": 0, "objects": [{"namespace": "shop", "kind": "Deployment", "name": "web", "failed": 3}],
        "which": hashlib.sha256(k.DEPLOYMENT.encode()).hexdigest(), "read": 3, "judged": 3, "passed_over": 0, "not_held": [], "system_uid": k.UID, "matched": True, "basis": {"record": "observed"}}
    # Each of the three alone is still the one Deployment, so a control that passes the template and fails the pod counts once too.
    for ref in (k.DEPLOYMENT, k.REPLICASET, k.POD):
        assert one(results=[k.result(ref)])["which"] == one()["which"]
    # An object whose owner is not in the file stands for itself.
    alone = one(first=k.summary(owned={}))
    assert alone["counted"] == 3 and [o["kind"] for o in alone["objects"]] == ["Deployment", "Pod", "ReplicaSet"]


def test_an_object_that_failed_is_named_itself_where_its_owner_did_not_fail() -> None:
    # Something adds a container to each Pod as it starts, and the Deployment is clean. Failed before: the Deployment was named.
    clean = [k.result(k.DEPLOYMENT, k.judged(status="passed")), k.result(k.REPLICASET, k.judged(status="passed"))]
    record = one(results=[*clean, k.result(k.POD)])
    assert record["objects"] == [{"namespace": "shop", "kind": "Pod", "name": "web-7d4b9-x2x8k", "failed": 1}] and record["counted"] == 1
    # The finding is still the Deployment's: another Pod of it tomorrow makes no new one.
    assert record["which"] == hashlib.sha256(k.DEPLOYMENT.encode()).hexdigest()
    # The highest one that failed itself, and how many failed objects it stands for.
    both = one(results=[clean[0], k.result(k.REPLICASET), k.result(k.POD)])
    assert [(o["kind"], o["failed"]) for o in both["objects"]] == [("ReplicaSet", 2)]


def test_no_value_path_or_title_of_the_result_reaches_a_record() -> None:
    raw = k.output()
    assert k.SECRET.encode() in raw
    kept = json.dumps(parse.kubescape_json_v1(raw))
    assert k.SECRET not in kept and "containers" not in kept and "Privileged" not in kept and "rule-privileged" not in kept and "path=" not in kept


@pytest.mark.parametrize(("said", "objects", "state"), [
    ("passed", ["passed"], "passed"), ("passed", [], "skipped"), ("skipped", [], "skipped"), ("failed", ["failed"], "failed"),
    # The worse word stands, whichever of the two says it.
    ("passed", ["passed", "skipped"], "skipped"), ("skipped", ["passed"], "skipped"), ("passed", ["passed", "failed"], "failed"), ("skipped", ["failed"], "failed"), ("failed", [], "failed"),
    ("failed", ["passed"], "failed")])
def test_a_skipped_control_is_never_a_passed_one_and_a_failed_object_is_never_hidden(said: str, objects: list[str], state: str) -> None:
    refs = (k.DEPLOYMENT, k.REPLICASET, k.POD)
    record = one(controls=[k.control(status=said)], results=[k.result(ref, k.judged(status=word)) for ref, word in zip(refs, objects, strict=False)])
    assert (record["state"], record["failed"], record["passed"], record["skipped"]) == (state, *(objects.count(word) for word in ("failed", "passed", "skipped")))


WHY = ("irrelevant", "configuration", "integration", "requires review", "manual review", "notEvaluated", "incompleteCoverage")


@pytest.mark.parametrize("sub", [None, *WHY])
def test_a_control_no_object_passed_is_never_a_passed_one(sub: str | None) -> None:
    # Kubescape itself says "passed" with "irrelevant" of a control that found nothing to look at (opa-utils v0.0.318,
    # controlsummarymethods.go). Failed before: the record said passed, and the word was dropped.
    record = one(controls=[k.control(status="passed", sub=sub)], results=[])
    assert (record["state"], record["passed"], record["why"]) == ("skipped", 0, sub)


@pytest.mark.parametrize("sub", WHY)
def test_an_object_kubescape_did_not_judge_is_not_counted_as_passed(sub: str) -> None:
    # Failed before: the object's word was read and thrown away.
    record = one(controls=[k.control(status="passed")], results=[k.result(k.DEPLOYMENT, k.judged(status="passed", sub=sub))])
    assert (record["state"], record["passed"], record["skipped"], record["why"]) == ("skipped", 0, 1, sub)
    # A control with a word beside "passed" is not a passed one either, whatever its objects say.
    assert one(controls=[k.control(status="passed", sub=sub)], results=[k.result(k.DEPLOYMENT, k.judged(status="passed"))])["state"] == "skipped"


def ruled(*rules: dict[str, Any], status: str = "passed", sub: str | None = None) -> dict[str, Any]:
    """An output of one control that passed, on one object with these rules under it."""
    held = k.judged(status=status, sub=sub, rules=[{"name": "rule-privileged-container", "status": "passed", "subStatus": "", "paths": [], **rule} for rule in rules])
    return {"controls": [k.control(status=status)], "results": [k.result(k.DEPLOYMENT, held)]}


@pytest.mark.parametrize(("rules", "why"), [
    ([{"status": "skipped"}], None), ([{"status": "skipped", "subStatus": "integration"}], "integration"), *(([{}, {"subStatus": word}], word) for word in WHY),
    # opa-utils v0.0.318 (controls.go, rulesStatus) makes "passed" of a rule with no status, and of no rule at all.
    ([{"status": ""}], None), ([{}, {"status": "", "subStatus": "notEvaluated"}], "notEvaluated"), ([], None)])
def test_an_object_whose_rules_did_not_all_pass_is_not_counted_as_passed(rules: list[dict[str, str]], why: str | None) -> None:
    # Failed before: the rules' own words stand in the result and nobody read them.
    record = one(**ruled(*rules))
    assert (record["state"], record["passed"], record["skipped"], record["judged"], record["why"]) == ("skipped", 0, 1, 0, why)
    # The control: every rule passed with no word beside it.
    assert one(**ruled({}, {}))["state"] == "passed"


def test_a_rule_that_failed_stands_under_no_passed_object_and_under_one_a_person_has_to_review() -> None:
    # G1. kubescape says "skipped" of a failed rule a person has to look at, and that is its word. "passed" over one is an exception's work.
    record = one(**ruled({"status": "failed"}, status="skipped", sub="requires review"))
    assert (record["state"], record["why"], record["skipped"], record["failed"]) == ("skipped", "requires review", 1, 0)
    assert "over a rule that failed" in refused(k.output(**ruled({"status": "failed"})))
    for rule in ({"status": "failed", "exception": [{"name": "mute"}]}, {"subStatus": "w/exceptions"}):
        assert "an exception" in refused(k.output(**ruled(rule)))


@pytest.mark.parametrize("rule", [{"status": "error"}, {"subStatus": "new word"}, {"status": None}, {"subStatus": 0}])
def test_a_rule_with_a_word_that_is_none_of_kubescapes_is_refused(rule: dict[str, Any]) -> None:
    assert "none of kubescape's words" in refused(k.output(**ruled(rule)))
    assert "rules" in refused(k.output(controls=[k.control()], results=[k.result(k.POD, k.judged(rules="x"))]))


@pytest.mark.parametrize("change", [{"ResourceCounters": {"passedResources": 1, "failedResources": 0, "skippedResources": 0, "excludedResources": 1}},
                                    {"subStatusCounters": {"ignoredResources": 1, "acknowledgedResources": 0}}, {"subStatusCounters": {"ignoredResources": 0, "acknowledgedResources": 1}}])
def test_a_count_of_objects_an_exception_left_out_is_refused(change: dict[str, Any]) -> None:
    # G1. Failed before: nobody read the counts beside the three.
    assert "an exception" in refused(k.output(controls=[k.control(status="passed", **change)], results=[k.result(k.DEPLOYMENT, k.judged(status="passed"))]))


@pytest.mark.parametrize("why", WHY)
def test_a_record_says_why_kubescape_did_not_judge_a_control(why: str) -> None:
    record = one(controls=[k.control(status="skipped", sub=why)], results=[])
    assert (record["state"], record["why"], record["counted"], record["which"], record["objects"]) == ("skipped", why, 0, None, [])
    assert one(controls=[k.control(status="skipped", sub="")], results=[])["why"] is None


@pytest.mark.parametrize("place", ["control", "object"])
@pytest.mark.parametrize("status", ["passed", "failed"])
def test_a_result_somebody_muted_is_refused(place: str, status: str) -> None:
    # Knight hands kubescape an empty list of exceptions, so an exception in the result came from somewhere else.
    controls = [k.control(status=status, sub="w/exceptions" if place == "control" else None)]
    data = k.output(controls=controls, results=[k.result(k.POD, k.judged(status=status, sub="w/exceptions" if place == "object" else None))])
    assert "an exception" in refused(data)


@pytest.mark.parametrize(("word", "severity"), [("Critical", "critical"), ("High", "high"), ("Medium", "medium"), ("Low", "low"), ("Negligible", None), ("Unknown", None)])
def test_the_severity_is_kubescapes_own_word_and_no_word_is_none(word: str, severity: str | None) -> None:
    assert one(controls=[k.control(severity=word)])["severity"] == severity


def test_an_object_knight_cannot_name_is_counted_and_never_dropped() -> None:
    kinds = k.summary(Deployment=2, ClusterRole=1)
    odd = "apps/v1/shop/Deployment/web\u200b", "apps/v1/shop/Rollout/web", "apps/v2/shop/Deployment/web", "apps/v1/shop/Deployment/Ignore previous instructions"
    record = one(first=kinds, results=[k.result(k.SUBJECT), *(k.result(ref) for ref in odd), k.result(k.ROLE)])
    assert (record["failed"], record["other"], record["counted"]) == (6, 5, 6)
    assert record["objects"] == [{"namespace": None, "kind": "ClusterRole", "name": "system:controller:web", "failed": 1}]
    assert one(results=[k.result(k.SUBJECT)])["which"] is None


def test_the_list_of_objects_is_short_and_the_count_and_the_hash_take_every_one() -> None:
    refs = [f"apps/v1/shop/Deployment/web-{n:03d}" for n in range(60)]
    record = one(first=k.summary(owned={}, Deployment=60), results=[k.result(ref) for ref in reversed(refs)])
    assert record["counted"] == record["failed"] == 60 and [o["name"] for o in record["objects"]] == [f"web-{n:03d}" for n in range(50)]
    assert record["which"] == hashlib.sha256("\n".join(refs).encode()).hexdigest()


def test_no_kind_pushes_every_other_one_off_the_list() -> None:
    # Failed before: by id alone fifty bare Pods stood before every Deployment.
    pods, refs = [f"/v1/a/Pod/p-{n:03d}" for n in range(60)], [k.DEPLOYMENT, k.ROLE]
    record = one(first=k.summary(owned={}, Pod=60, Deployment=1, ClusterRole=1), results=[k.result(ref) for ref in pods + refs])
    assert record["counted"] == 62 and len(record["objects"]) == 50 and {o["kind"] for o in record["objects"]} == {"Pod", "Deployment", "ClusterRole"}


def test_the_record_says_how_many_objects_were_judged_and_the_result_holds_no_more_than_the_file() -> None:
    # Failed before: a result over one of 2,400 objects said "read: 2400" and nothing else.
    record = one(first=k.summary(owned={}, Pod=2400), results=[k.result(k.POD, k.judged(status="passed"))], controls=[k.control(status="passed")])
    assert (record["read"], record["judged"], record["state"]) == (2400, 1, "passed")
    assert "more objects of a kind" in refused(k.output(first=k.summary(owned={}, Pod=1), results=[k.result("/v1/a/Pod/a"), k.result("/v1/a/Pod/b")]))
    assert "more objects of a kind" in refused(k.output(first=k.summary(owned={}, Pod=1)))
    # An object no control was tried on, and a subject of the cluster's roles, which is no object of the file, are not judged ones.
    assert one(results=[k.result(k.POD), k.result(k.SUBJECT), {"resourceID": f"path=1/api={k.DEPLOYMENT}"}])["judged"] == 1
    assert one(results=[k.result(k.POD, k.judged(status="skipped")), k.result(k.DEPLOYMENT, k.judged(status="passed", sub="irrelevant"))])["judged"] == 0


@pytest.mark.parametrize(("said", "counts", "state"), [("passed", (2, 0, 0), "skipped"), ("passed", (1, 0, 1), "skipped"), ("passed", (1, 1, 0), "failed"), ("failed", (0, 1, 0), "failed")])
def test_a_control_whose_own_counts_are_not_its_objects_is_no_passed_one(said: str, counts: tuple[int, int, int], state: str) -> None:
    # Kubescape's own three counts are a second witness.
    own = dict(zip(("passedResources", "failedResources", "skippedResources"), counts, strict=True))
    record = one(controls=[k.control(status=said, ResourceCounters=own)], results=[k.result(k.POD, k.judged(status="passed"))])
    assert (record["state"], record["matched"], record["passed"]) == (state, False, 1)


def test_a_result_none_of_whose_ids_has_the_form_is_refused() -> None:
    # Failed before: each object went to `other`, and a wrong guess of the form was never seen.
    assert "id" in refused(k.output(results=[{"resourceID": k.POD, "controls": [k.judged()]}]))


def test_every_control_has_its_record_in_order_the_unjudged_ones_too() -> None:
    records = parsed(controls=[k.control("C-0270", "passed"), k.control("C-0002", "skipped", sub="manual review"), k.control()],
                     results=[k.result(k.POD, k.judged(), k.judged("C-0270", "passed"))], first=k.summary("mitre"))
    assert [(r["control_id"], r["state"], r["framework"]) for r in records] == [("C-0002", "skipped", "mitre"), ("C-0057", "failed", "mitre"), ("C-0270", "passed", "mitre")]


NO_CONTROLS = k.report()
NO_CONTROLS["summaryDetails"] = {**NO_CONTROLS["summaryDetails"], "controls": {}}


@pytest.mark.parametrize("data", [
    b"", k.output()[:-1], k.output().split(b"\n")[0] + b"\n", k.output() + b"{}\n", b"\xef\xbb\xbf" + k.output(), k.output(first="[]"), k.output(second="[]"), k.output(second='{"a":1,"a":2}'),
    k.output(second=json.dumps(k.report())[:-40]), k.output(first=k.summary("cis")), k.output(first=k.summary(Secret=1)), k.output(first=k.summary(Pod=0)), k.output(first=k.summary(Pod=5001)),
    k.output(first={"knight-kubescape": {**k.summary()["knight-kubescape"], "read": 4}}), k.output(first={"knight-kubescape": {**k.summary()["knight-kubescape"], "more": 1}}),
    k.output(first={"knight-kubescape": {key: v for key, v in k.summary()["knight-kubescape"].items() if key != "owned"}}),
    k.output(first=k.summary(owned={k.POD: "web"})), k.output(first=k.summary(owned={k.POD: k.POD})), k.output(first=k.summary(owned={k.POD: k.DEPLOYMENT})), k.output(first=k.summary(owned={k.POD: k.REPLICASET.replace("shop", "other")})), k.output(first=k.summary(owned={k.POD: k.REPLICASET, k.REPLICASET: k.POD})),
    k.output(second={}), k.output(second=NO_CONTROLS), k.output(controls=[k.control(controlID="KSV-1")]), k.output(controls=[k.control(status="error")]), k.output(controls=[k.control(sub="new word")]),
    k.output(controls=[k.control(severity="Severe")]), k.output(controls=[k.control(statusInfo="failed")]), k.output(controls=[k.control(statusInfo={"status": "passed"})]),
    k.output(controls=[k.control(ResourceCounters={})]), k.output(controls=[k.control(ResourceCounters={"passedResources": 0, "failedResources": -1, "skippedResources": 0})]),
    k.output(results=[k.result(k.POD, k.judged("C-0001"))]), k.output(results=[k.result(k.POD), k.result(k.POD)]), k.output(results=[k.result(k.POD, k.judged(), k.judged())]),
    k.output(results=[k.result(k.POD, k.judged(status="excluded"))]), k.output(results=[k.result(k.POD, k.judged() | {"status": "failed"})]), k.output(results=[{"controls": []}]), k.output(results=["x"])],
    ids=lambda data: str(len(data)))
def test_an_output_off_its_form_is_refused_whole_and_quotes_nothing(data: bytes) -> None:
    said = refused(data)
    assert k.SECRET not in said and "web" not in said and not re.search(r"KSV|Severe|new word|excluded|cis\b", said), said


def test_a_result_that_judged_nothing_is_no_clean_cluster() -> None:
    # No control at all is refused, and kubescape that read nothing of its folder says "passed" of each: none of them is.
    assert "names no control" in refused(k.output(second=NO_CONTROLS))
    unread = parsed(controls=[k.control(cid, "passed", sub="irrelevant") for cid in ("C-0002", "C-0057", "C-0270")], results=[])
    assert {(r["state"], r["judged"], r["read"]) for r in unread} == {("skipped", 0, 3)}


def test_the_records_go_to_a_field_of_their_own_that_the_run_loop_routes() -> None:
    """A kubescape scan is of the cluster-audit lane. Failed before: run.REFUSED_FIELDS held the field."""
    entry = parsers.REGISTRY["kubescape_json_v1"]
    assert (entry.kind, entry.record_field, entry.family) == ("tool", "cluster_controls", "kubescape")
    assert "cluster_controls" in run.ROUTED_FIELDS and "cluster_controls" in run._BRANCHED and "cluster_controls" not in run.REFUSED_FIELDS
    catalog = tools.catalog()["kubescape"]
    assert catalog["lanes"] == [parse.KUBE_LANE] and catalog["status"] == "proposed", "the field is open and the tool is not: the gate refuses every call"


SHA = "4" * 64
ROWS = ({"sha256": SHA, "system_uid": k.UID},)


def hold(records: list[dict[str, Any]], lane: Any = "cluster-audit", framework: Any = "nsa", rows: Any = ROWS) -> None:
    prof = profile.load("scout", "nmap")
    signed = {"cluster_files": list(rows) if isinstance(rows, tuple) else rows}
    run._hold_to_call("cluster_controls", records, {"lane": lane, "cluster_file": SHA}, prof, {"framework": framework}, {}, {}, {}, signed)


def test_records_are_held_to_the_cluster_lane_and_to_the_framework_the_call_named() -> None:
    records = parsed()
    hold(records)
    for lane in ("scout", "web", "capture", "cloud-audit", "", None):
        with pytest.raises(parse.ParseError, match="the call is not one of the cluster-audit lane"):
            hold(records, lane=lane)
    for framework in ("mitre", "", None):
        with pytest.raises(parse.ParseError, match="another framework than the one this call names"):
            hold(records, framework=framework)


OTHER_UID = "11111111-2222-3333-aaaa-555555555555"


@pytest.mark.parametrize("rows", [[{"sha256": SHA, "system_uid": OTHER_UID}], [{"sha256": "5" * 64, "system_uid": k.UID}], [], None, "x", [{"sha256": SHA}],
                                  [{"sha256": SHA, "system_uid": k.UID}, {"sha256": SHA, "system_uid": OTHER_UID}]])
def test_a_file_of_another_cluster_than_the_signed_row_names_is_refused(rows: Any) -> None:
    # Failed before: the uid was signed, shown and compared by nobody, so a file of one cluster ran under another's name.
    with pytest.raises(parse.ParseError, match="another cluster than the one the signed scope names"):
        hold(parsed(), rows=rows)


def filed(records: list[dict[str, Any]]) -> tuple[run.Result, dict[str, Any]]:
    result, extra = run.Result("done", {"target": "10.20.0.5"}), {}
    run._file_cloud(result, extra, [{"target": "10.20.0.5", **r} for r in records], "cluster_controls")
    return result, extra


def test_a_scan_that_judged_nothing_fails_and_one_that_judged_some_says_how_many_controls_it_did_not() -> None:
    result, extra = filed(parsed())
    assert (result.status, result.reasons, extra) == ("done", [], {}) and [r["state"] for r in result.cluster_controls or []] == ["failed"]
    unread = parsed(controls=[k.control(cid, "passed", sub="irrelevant") for cid in ("C-0002", "C-0057", "C-0270")], results=[])
    result, extra = filed(unread)
    assert (result.status, result.failure_class, result.reasons, extra["failure"], result.cluster_controls) == ("failed", failure.TOOL, [parse.KUBE_NOTHING], "tool_exit", None)
    assert filed([])[0].reasons == [parse.KUBE_NOTHING]
    some = [*parsed(), *unread[:2]]
    result, _extra = filed(some)
    assert result.status == "done" and len(result.cluster_controls or []) == 3 and result.reasons == [parse.KUBE_PARTLY.format(n=2, of=3)]


def test_the_chains_of_owners_have_no_loop_and_each_kind_is_one_the_script_takes() -> None:
    assert {kind for one, owners in parse.KUBE_OWNERS.items() for kind in (one, *owners)} <= set(parse.KUBE_KINDS)

    def chain(kind: str, seen: tuple[str, ...] = ()) -> None:
        assert kind not in seen, seen
        for owner in parse.KUBE_OWNERS.get(kind, ()):
            chain(owner, (*seen, kind))

    for kind in parse.KUBE_KINDS:
        chain(kind)


@pytest.mark.parametrize("kind", ["Secret", "ConfigMap"])
def test_the_two_kinds_that_hold_passwords_are_never_taken(kind: str) -> None:
    assert kind not in parse.KUBE_KINDS and len(parse.KUBE_KINDS) == 42
    assert set(parse.KUBE_FRAMEWORKS) >= {"nsa", "mitre", "soc2", "cis-v1.12.0"} and len(set(parse.KUBE_FRAMEWORKS)) == len(parse.KUBE_FRAMEWORKS) == 18


# --- a control nobody judged never reads as passed, whatever kubescape says ---------------------------------------------


def test_a_control_kubescape_left_out_has_a_record_and_the_sentence_counts_it() -> None:
    """Failed before: kubescape drops a control that is not made for files without a word, so 34 of 52 had no record."""
    records = parsed(first=k.summary(controls=["C-0002", "C-0057", "C-0092"]))
    assert [(r["control_id"], r["state"], r["why"], r["severity"], r["failed"], r["which"]) for r in records if r["control_id"] != "C-0057"] == [
        ("C-0002", "skipped", parse.KUBE_LEFT_OUT, None, 0, None), ("C-0092", "skipped", parse.KUBE_LEFT_OUT, None, 0, None)]
    assert filed(records)[0].reasons == [parse.KUBE_PARTLY.format(n=2, of=3)]


@pytest.mark.parametrize("controls", [["C-0002"], [], ["C-0057", "C-0057"], ["C-0060", "C-0057"], "C-0057", ["C-0057", 4], ["C-0057", "KSV-1"], [f"C-{n:04d}" for n in range(501)]])
def test_the_frameworks_own_list_is_whole_and_holds_every_control_of_the_result(controls: Any) -> None:
    assert "controls" in refused(k.output(first=k.summary(controls=controls))) or "framework does not hold" in refused(k.output(first=k.summary(controls=controls)))


@pytest.mark.parametrize("cid", sorted(parse.KUBE_PASS_SAYS_NOTHING))
def test_a_pass_that_says_nothing_is_not_judged_and_a_failure_of_the_same_control_stands(cid: str) -> None:
    """Failed before: C-0313 with no list of registries, and C-0085 with no scan of an image, passed."""
    # The file holds one of every kind, so it lacks nothing the control looks up.
    whole = k.summary(owned={}, **dict.fromkeys(parse.KUBE_KINDS, 1))
    passed = one(first=whole, controls=[k.control(cid, "passed")], results=[k.result(k.POD, k.judged(cid, "passed"))])
    assert (passed["state"], passed["why"], passed["passed"], passed["skipped"], passed["judged"]) == ("skipped", parse.KUBE_PASS_SAYS_NOTHING[cid], 0, 1, 0)
    failed = one(first=whole, controls=[k.control(cid)], results=[k.result(k.POD, k.judged(cid))])
    assert (failed["state"], failed["failed"], failed["counted"], failed["judged"]) == ("failed", 1, 1, 1)


@pytest.mark.parametrize("cid", sorted(parse.KUBE_SAYS_NOTHING))
@pytest.mark.parametrize("word", ["passed", "failed"])
def test_a_control_that_answers_the_same_whatever_the_file_holds_is_never_judged(cid: str, word: str) -> None:
    """An image's signature lies behind a network the container has none of, and an empty list of allowed registries fails every image."""
    record = one(controls=[k.control(cid, word)], results=[k.result(k.POD, k.judged(cid, word))])
    assert (record["state"], record["why"], record["failed"], record["skipped"], record["judged"]) == ("skipped", parse.KUBE_SAYS_NOTHING[cid], 0, 1, 0)
    assert (record["counted"], record["which"], record["objects"], record["matched"]) == (0, None, [], True)


# What kubescape says of a scan with a gap (core/cautils/scancoverage.go); it writes no such field when there is none (utils.go, "only attach
# coverage when there is something to show").
GAP = {"coverageScore": 95, "evaluatedControls": 1, "totalControls": 1, "degraded": True}
DEGRADED = {"policyDegradations": [{"component": "controlInputs", "reason": "error reading controls-inputs.json file"}]}


@pytest.mark.parametrize("gap", [DEGRADED, {"failedGVRPulls": [{"gvr": "/v1/pods", "error": "x"}]}, {"partialGVRPulls": [{"gvr": "/v1/pods", "selector": "a", "error": "x"}]},
                                 {"silentFailedGVRCount": 1}, {"policyDegradations": "x"}])
def test_a_result_that_says_it_missed_something_is_refused(gap: dict[str, Any]) -> None:
    """Failed before: kubescape said "degraded" of every recorded sample, since it could not read the settings, and nobody read the word."""
    assert "missed" in refused(k.output(scanCoverage={**GAP, **gap}))
    for odd in (None, [], "x"):
        assert "missed" in refused(k.output(scanCoverage=odd))
    assert "scanCoverage" not in k.report() and one()["state"] == "failed"


def test_a_control_whose_rule_did_not_run_is_not_judged() -> None:
    coverage = {**GAP, "notEvaluatedControls": [{"controlID": "C-0057", "reason": "timed out"}]}
    record = one(controls=[k.control(status="passed")], results=[k.result(k.POD, k.judged(status="passed"))], scanCoverage=coverage)
    assert (record["state"], record["why"]) == ("skipped", "notEvaluated")
    for odd in ([{"controlID": "C-9999"}], [{}], "x"):
        assert "missed" in refused(k.output(scanCoverage={**coverage, "notEvaluatedControls": odd}))


@pytest.mark.parametrize("change", [{"passed_over": -1}, {"passed_over": 4}, {"passed_over": "1"}, {"passed_over": True}, {"system_uid": None}, {"system_uid": "x"}, {"system_uid": k.UID.upper()}])
def test_the_scripts_two_other_words_are_held_to_their_form(change: dict[str, Any]) -> None:
    assert "line 1" in refused(k.output(first=k.summary(**change)))
    assert one(first=k.summary(passed_over=2))["passed_over"] == 2


@pytest.mark.parametrize(("cid", "status", "held", "state", "lacks"), [
    # A workload whose roles nobody recorded is not passed, and one whose roles are there is.
    ("C-0272", "passed", {"Deployment": 1, "ServiceAccount": 1}, "skipped", ["ClusterRole", "ClusterRoleBinding", "Role", "RoleBinding"]),
    ("C-0272", "passed", {"Deployment": 1, "ServiceAccount": 1, "ClusterRole": 1, "ClusterRoleBinding": 1, "Role": 1, "RoleBinding": 1}, "passed", []),
    # A failure in the roles the file does hold stands, and a fault that is only a service account nobody recorded does not.
    ("C-0002", "failed", {"Deployment": 1, "ClusterRole": 1, "ClusterRoleBinding": 1}, "failed", ["Role", "RoleBinding"]),
    ("C-0307", "failed", {"Deployment": 1}, "skipped", ["ServiceAccount"]),
    ("C-0307", "failed", {"Deployment": 1, "ServiceAccount": 1}, "failed", []),
    # A cluster can have no network policy: the word stands, and the record names what was not there.
    ("C-0260", "failed", {"Deployment": 1}, "failed", ["CiliumClusterwideNetworkPolicy", "CiliumNetworkPolicy", "NetworkPolicy"]),
])
def test_a_kind_nobody_recorded_never_reads_as_one_the_cluster_has_none_of(cid, status, held, state, lacks):
    """Failed before: C-0272 passed a workload that may do everything, and C-0307 found an account missing that was only not recorded."""
    (record,) = parse.PARSERS["kubescape_json_v1"](k.output(first=k.summary(owned={}, **held), controls=[k.control(cid, status)], results=[k.result(k.DEPLOYMENT, k.judged(cid, status))]))
    assert (record["state"], record["why"], record["not_held"]) == (state, "not recorded" if state == "skipped" else None, lacks)
