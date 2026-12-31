"""knightd's admission: a submission is admitted whole or refused whole.

Admission checks, in order and stopping at the first: the request's own shape and size, each call's shape (by its
index), a call that would replay a finding (knightd holds no passphrase), the halt file, the closed marker and the
signed window, the scope's signature, and the engagement's queue cap. The cap is 1,000 unfinished calls per
engagement, which `knight.toml` `[queue] cap` sets up to 10,000; the commit service checks it again inside the
transaction that inserts the rows. After the cap and the evidence key, a submission whose
approved calls cannot start before their approvals expire is refused whole with `approval_infeasible`, naming the wave
that fits. Admission never asks the gate, spends a nonce, takes a claim or looks a name up:
`run.execute` keeps its own checks when the call runs. Each admitted call gets a call id only knightd mints.

The exit clause "a 1,500-call batch refused whole with `queue_cap`" goes over knightd's real socket under a short
home; the other tests hand admission a commit service directly in the test's own home.
"""

from __future__ import annotations

import ast
import hashlib
import inspect
import json
import os
import stat
import sys
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml

import knightd_fixtures as kf
from knight import (admission, approval, audit, batch, cli, commitsvc, dispatch, gate, keystore, osint, passkey, paths, profile,
                    queuestore, records, run, scope, tools)
from knight.commitsvc import CommitService
from knightd_fixtures import short_home  # noqa: F401 - a fixture

pytestmark = pytest.mark.usefixtures("threads_end_with_their_test")

CLIENT = {"kind": "operator", "pid": 4242}


@pytest.fixture(autouse=True)
def _no_time_machine(monkeypatch):
    monkeypatch.setattr(queuestore, "TMUTIL", None)


@pytest.fixture
def service():
    svc = CommitService()
    svc.start()
    try:
        yield svc
    finally:
        svc.stop()


@pytest.fixture
def signed(tmp_path):
    return kf.signed_scope(tmp_path)


def request(signed, calls: list[Any], **more: Any) -> dict[str, Any]:
    return {"scope": str(signed[0]), "pub": str(signed[1]), "calls": calls, **more}


def codes(answer: dict[str, Any]) -> list[str]:
    return [r["reason_code"] for r in answer["refused"]]


def sched(engagement: str = kf.ENGAGEMENT) -> list[dict[str, Any]]:
    if not audit.chain_path(engagement).exists():
        return []
    return [e["data"] for e in audit.entries(engagement) if e["kind"] == commitsvc.SCHED]


def stored(engagement: str = kf.ENGAGEMENT) -> list[queuestore.Row]:
    if not queuestore.queue_path().exists():
        return []
    reader = queuestore.SqliteQueue(queuestore.queue_path())
    try:
        return reader.rows(engagement)
    finally:
        reader.close()


def write_toml(text: str):
    home = paths.private_dir(paths.home())
    (home / "knight.toml").write_text(text, encoding="utf-8")
    return home / "knight.toml"


@pytest.mark.usefixtures("short_home")
def test_a_1500_call_batch_is_refused_whole_with_queue_cap(tmp_path):
    """Exit clause 1: the default cap of 1,000 refuses 1,500 calls whole, in one sched entry, with no row stored."""
    signed = kf.signed_scope(tmp_path)
    batch = kf.calls(1500)
    with kf.running():
        found = kf.ask(kf.submit(signed, batch, kf.operator_token()))
        assert found["admitted"] == [] and len(found["refused"]) == 1
        refusal = found["refused"][0]
        assert refusal["reason_code"] == "queue_cap" and refusal["index"] is None and found["sub_id"] is None
        assert "1000" in refusal["reason"] and "1500" in refusal["reason"]
        reader = queuestore.SqliteQueue(queuestore.queue_path())
        try:
            assert reader.rows() == [] and reader.unfinished_engagements() == []
        finally:
            reader.close()
    entries = [e for e in audit.entries(kf.ENGAGEMENT) if e["kind"] in (commitsvc.SCHED, commitsvc.KNIGHTD_START)]
    assert [e["kind"] for e in entries] == ["knightd_start", "sched"]
    data = entries[1]["data"]
    assert data["op"] == "refuse" and data["reason"] == "queue_cap" and data["count"] == 1500
    assert data["client"] == {"kind": "operator", "pid": data["client"]["pid"]} and type(data["client"]["pid"]) is int
    assert data["payload_sha256"] == hashlib.sha256(json.dumps(batch, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    # No target reached the chain.
    assert "lab.test" not in json.dumps(entries)


def test_a_batch_that_fits_is_admitted_whole_with_one_row_per_call(service, signed):
    batch = kf.calls(20)
    found = admission.submit(request(signed, batch, workers=3, per_target=1), CLIENT, service)
    assert found["refused"] == [] and len(found["admitted"]) == 20 and len(set(found["admitted"])) == 20
    assert all(len(i) == 32 and int(i, 16) >= 0 and i == i.lower() for i in found["admitted"])
    rows = stored()
    assert [r.call_id for r in rows] == found["admitted"]
    assert [r.idx for r in rows] == list(range(20)) and {r.state for r in rows} == {"queued"}
    assert [opened(r) for r in rows] == batch
    assert [r.rank for r in rows] == list(range(1, 21)) and {(r.lane, r.tool, r.run_id) for r in rows} == {("scout", "nmap", "r1")}
    sub = service.submission(found["sub_id"])
    assert sub is not None and sub.scope_path == str(signed[0]) and sub.pub_path == str(signed[1])
    assert (sub.workers, sub.per_target, sub.client_kind, sub.run_ids, sub.batch_path) == (3, 1, "operator", ("r1",), None)
    assert sub.admit_seq is not None
    admits = [d for d in sched() if d["op"] == "admit"]
    assert len(admits) == 1 and admits[0]["count"] == 20 and admits[0]["sub_id"] == found["sub_id"]


class Done:
    status = "done"


def test_the_cap_counts_unfinished_rows_from_earlier_submissions(service, signed):
    write_toml("[queue]\ncap = 10\n")
    first = admission.submit(request(signed, kf.calls(6)), CLIENT, service)
    assert len(first["admitted"]) == 6
    second = admission.submit(request(signed, kf.calls(5)), CLIENT, service)
    assert codes(second) == ["queue_cap"] and second["admitted"] == []
    assert len(stored()) == 6
    # Two of the first six finish; the cap counts only what is unfinished, so five more fit.
    for call_id in first["admitted"][:2]:
        assert service.lease(call_id) and service.finish(call_id, Done())
    third = admission.submit(request(signed, kf.calls(5)), CLIENT, service)
    assert third["refused"] == [] and len(third["admitted"]) == 5
    assert service.counts(kf.ENGAGEMENT)["queued"] == 9
    assert [d["op"] for d in sched()] == ["admit", "refuse", "admit"]


def test_knight_toml_raises_the_cap_to_at_most_10000(service, signed):
    assert admission.QUEUE_CAP == 1000 and admission.QUEUE_CAP_MAX == 10000
    assert admission.queue_cap() == 1000
    write_toml('mode = "solo"\n\n[queue]\n')
    assert admission.queue_cap() == 1000
    write_toml("[queue]\ncap = 10000\n")
    assert admission.queue_cap() == 10000
    found = admission.submit(request(signed, kf.calls(1500)), CLIENT, service)
    assert found["refused"] == [] and len(found["admitted"]) == 1500
    assert service.counts(kf.ENGAGEMENT)["queued"] == 1500


@pytest.mark.parametrize("text", [
    "[queue]\ncaps = 5\n",
    "[queue]\ncap = 5\nburst = 2\n",
    "[queue]\ncap = 0\n",
    "[queue]\ncap = 10001\n",
    '[queue]\ncap = "5000"\n',
    "[queue]\ncap = true\n",
    "[queue]\ncap = 2.5\n",
    "queue = 5000\n",
])
def test_an_unknown_queue_key_or_a_cap_out_of_range_refuses(service, signed, text):
    path = write_toml(text)
    with pytest.raises(admission.AdmissionError, match="knight.toml"):
        admission.queue_cap()
    found = admission.submit(request(signed, kf.calls(3)), CLIENT, service)
    assert codes(found) == ["config_invalid"] and str(path) in found["refused"][0]["reason"]
    assert found["admitted"] == [] and stored() == []


def test_a_knight_toml_that_does_not_parse_refuses_naming_it(service, signed):
    path = write_toml("[queue\ncap = 5\n")
    with pytest.raises(admission.AdmissionError, match="knight.toml"):
        admission.queue_cap()
    # scope.verify reads the same file for its passkey settings, so the scope check refuses first, naming the file.
    found = admission.submit(request(signed, kf.calls(3)), CLIENT, service)
    assert codes(found) == ["scope_invalid"] and str(path) in found["refused"][0]["reason"]
    assert found["admitted"] == [] and stored() == []


def test_a_shape_refusal_names_the_call_by_index(service, signed):
    batch: list[Any] = kf.calls(8)
    del batch[3]["tool"]
    batch[5] = ["not", "a", "call"]
    batch[6]["run_id"] = "../r1"
    found = admission.submit(request(signed, batch), CLIENT, service)
    assert [(r["index"], r["reason_code"]) for r in found["refused"]] == [(3, "shape"), (5, "shape"), (6, "shape")]
    assert "tool" in found["refused"][0]["reason"] and found["admitted"] == []
    # One engagement per submission.
    mixed = kf.calls(3)
    mixed[2]["engagement"] = "lab-002"
    found = admission.submit(request(signed, mixed), CLIENT, service)
    assert [(r["index"], r["reason_code"]) for r in found["refused"]] == [(2, "shape")]
    # A lookup is held to the lookup lane's fields.
    lookup = {"engagement": kf.ENGAGEMENT, "run_id": "r1", "lane": osint.LANE, "tool": "crtsh", "subject_kind": "domain"}
    found = admission.submit(request(signed, [lookup]), CLIENT, service)
    assert codes(found) == ["shape"] and "subject" in found["refused"][0]["reason"]
    # The request's own fields: no calls, an empty list, a bad worker count, an unknown key.
    for bad in (request(signed, []), {"scope": str(signed[0]), "pub": str(signed[1])},
                request(signed, kf.calls(1), workers=dispatch.MAX_WORKERS + 1),
                request(signed, kf.calls(1), workers=2, per_target=3), request(signed, kf.calls(1), extra=1)):
        found = admission.submit(bad, CLIENT, service)
        assert codes(found) == ["bad_request"] and found["refused"][0]["index"] is None, bad
    assert stored() == []


def test_a_halted_or_closed_engagement_refuses_the_submission(service, signed):
    halt = audit.halt_path(kf.ENGAGEMENT)
    paths.private_dir(halt.parent)
    halt.write_text("{}", encoding="utf-8")
    found = admission.submit(request(signed, kf.calls(2)), CLIENT, service)
    assert codes(found) == ["halted"] and found["admitted"] == []
    halt.unlink()
    closed = audit.closed_path(kf.ENGAGEMENT)
    paths.private_dir(closed.parent)
    closed.write_text("", encoding="utf-8")
    found = admission.submit(request(signed, kf.calls(2)), CLIENT, service)
    assert codes(found) == ["closed"] and found["admitted"] == []
    assert stored() == []
    # A halted engagement's refusal is recorded; a closed engagement takes no new entry, a refusal included.
    assert [(d["op"], d["reason"]) for d in sched()] == [("refuse", "halted")]


def test_a_window_that_is_not_open_refuses_the_submission(service, signed):
    for when in (datetime(2026, 10, 12, tzinfo=UTC), datetime(2028, 1, 1, tzinfo=UTC)):
        found = admission.submit(request(signed, kf.calls(2)), CLIENT, service, now=when)
        assert codes(found) == ["window_closed"] and found["admitted"] == []
    assert admission.submit(request(signed, kf.calls(2)), CLIENT, service, now=datetime(2026, 11, 3, tzinfo=UTC))["refused"] == []


def test_a_scope_that_does_not_verify_refuses_the_submission(service, signed, tmp_path):
    (tmp_path / "other").mkdir()
    other = kf.signed_scope(tmp_path / "other")
    found = admission.submit({**request(signed, kf.calls(2)), "pub": str(other[1])}, CLIENT, service)
    assert codes(found) == ["scope_invalid"]
    # A scope for another engagement does not cover these calls.
    found = admission.submit(request(signed, kf.calls(2, engagement="lab-009")), CLIENT, service)
    assert codes(found) == ["scope_invalid"] and "lab-009" in found["refused"][0]["reason"]
    signed[0].write_text(signed[0].read_text(encoding="utf-8").replace("lab-001", "lab-002"), encoding="utf-8")
    found = admission.submit(request(signed, kf.calls(2)), CLIENT, service)
    assert codes(found) == ["scope_invalid"] and found["admitted"] == []
    # The client sends absolute paths; a path relative to its own folder means nothing to knightd.
    found = admission.submit({**request(signed, kf.calls(2)), "scope": "lab.yaml"}, CLIENT, service)
    assert codes(found) == ["path_not_absolute"]
    found = admission.submit({**request(signed, kf.calls(2)), "batch": "plan.json"}, CLIENT, service)
    assert codes(found) == ["path_not_absolute"]
    assert stored() == [] and stored("lab-009") == []
    # Nothing is written to a chain the scope did not verify for.
    assert sched() == [] and sched("lab-009") == []


def test_a_replay_call_is_refused_needs_reader(service, signed):
    batch: list[dict[str, Any]] = kf.calls(3)
    batch.append({"engagement": kf.ENGAGEMENT, "run_id": "v1", "lane": "web", "tool": "replay", "profile": "request",
                  "target": "juice-shop.lab.test", "inputs": {"finding": "0" * 64}})
    found = admission.submit(request(signed, batch), CLIENT, service)
    assert [(r["index"], r["reason_code"]) for r in found["refused"]] == [(3, "needs_reader")]
    assert found["admitted"] == [] and stored() == []


def test_an_api_map_call_is_refused_needs_reader(service, signed):
    """An API map call reads its script or page list from sealed crawl records, which knightd holds no key to open, so
    each of its profiles is refused before it is queued, as a replay is."""
    for name in ("static", "browser"):
        batch: list[dict[str, Any]] = kf.calls(2)
        batch.append({"engagement": kf.ENGAGEMENT, "run_id": "m1", "lane": "web", "tool": "api-map", "profile": name,
                      "target": "juice-shop.lab.test", "inputs": {"scheme": "http", "port": 3000}})
        found = admission.submit(request(signed, batch), CLIENT, service)
        assert [(r["index"], r["reason_code"]) for r in found["refused"]] == [(2, "needs_reader")], name
        assert "maps an origin" in found["refused"][0]["reason"]
        assert found["admitted"] == [] and stored() == []


def admitted_without_a_reader(catalog: dict[str, Any]) -> list[str]:
    """The catalog profiles whose call reads the engagement's sealed evidence through the run's reader (a replay's
    finding, an API map's script or page list, a stored capture), under a tool that is not proposed, that admission
    would admit: knightd holds no key, so the run loop would refuse each one after it was queued."""
    found = []
    for name, entry in sorted(catalog.items()):
        if entry.get("status") == "proposed":
            continue
        for prof in tools.runnable(name, entry):
            call = {"lane": prof.data["lane"], "tool": name, "profile": prof.data.get("catalog_profile")}
            if run.reads_sealed(prof) and not admission.needs_reader(call, {}):
                found.append("/".join(part for part in call.values() if part))
    return found


def test_no_call_that_needs_the_runs_reader_is_admitted():
    """Every profile of a tool past proposed that reads sealed evidence through the run's reader is refused by
    admission, a replay and an API map alike.
    Admission asks what the run loop asks (run.reads_sealed): a replay, an API map and a parse of a stored capture. Failed before:
    knightd queued a Zeek call it could never run."""
    catalog = tools.catalog()
    assert catalog["api-map"]["status"] == "current"
    assert admitted_without_a_reader(catalog) == []
    promoted = {**catalog, "api-map": {**catalog["api-map"], "status": "current"}}
    assert admitted_without_a_reader(promoted) == []
    read = [{"lane": "capture", "tool": "zeek"}, {"lane": "web", "tool": "api-map", "profile": "static"}, {"lane": "web", "tool": "api-map", "profile": "browser"},
            {"lane": "web", "tool": "replay", "profile": "request"}]
    assert all(admission.needs_reader(call, {}) for call in read) and not admission.needs_reader({"lane": "capture", "tool": "tshark"}, {})


def test_allow_rootful_is_refused(service, signed):
    found = admission.submit(request(signed, kf.calls(2), allow_rootful=True), CLIENT, service)
    assert codes(found) == ["rootful_not_allowed"] and stored() == []


def test_a_caller_cannot_choose_a_call_id(service, signed):
    chosen = "a" * 32
    batch = kf.calls(2)
    batch[0] |= {"call_id": chosen, "exec_sha256": "b" * 64, "resolved_address": "192.0.2.7", "planned": True,
                 "replay_of": {"finding": "x"}, "egress_port": 443, "embedded_ipv4": "192.0.2.8",
                 "approval": {"nonce": "n1"}}
    found = admission.submit(request(signed, batch), CLIENT, service)
    assert found["refused"] == [] and chosen not in found["admitted"]
    first = opened(stored()[0])
    # The harness's fields go as run.py drops them; the call's own approval stays for the dispatcher to hand on.
    assert first == {**kf.calls(1)[0], "approval": {"nonce": "n1"}}
    # Sent again, the same document gets new ids, so no caller can name a row.
    again = admission.submit(request(signed, batch), CLIENT, service)
    assert not set(again["admitted"]) & set(found["admitted"]) and chosen not in again["admitted"]


def _call_lanes() -> list[str | None]:
    """Every lane a call may name, each one a tool of the catalog lists (the cloud lane, cloud-audit, among them),
    and a call that names none. run._execute's drop depends on the call's lane (profile.dropped_fields), so the tests
    below read it, and hold it to the queue's, once for each."""
    lanes = sorted({lane for entry in tools.catalog().values() for lane in entry.get("lanes") or []})
    assert profile.ARTIFACT_LANE in lanes and "cloud-audit" in lanes, lanes
    return [*lanes, None]


# What run._execute's drop may ask of a call's own lane, by its source text, with the function the test asks the same.
LANE_DROPS = {"profile.dropped_fields(call.get('lane'))": profile.dropped_fields}


def _execute_drops(lane: str | None) -> list[str]:
    """The fields run._execute drops from a caller's call of `lane`, read from its source: the one dict comprehension
    over call.items() that keeps a key `not in` a tuple of names, run.HARNESS_ONLY, gate.EMBEDDED_FIELDS, run.EXEC_FIELDS
    and what LANE_DROPS gives for the call's own lane, asked here for `lane`. Any other part raises, as before."""
    tree = ast.parse(inspect.getsource(run._execute))
    found = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.DictComp) and ast.unparse(node.generators[0].iter) == "call.items()"):
            continue
        for test in node.generators[0].ifs:
            if isinstance(test, ast.Compare) and isinstance(test.ops[0], ast.NotIn) and isinstance(test.comparators[0], ast.Tuple):
                found.append(test.comparators[0])
    assert len(found) == 1, "run._execute no longer drops a caller's fields with one tuple; read it again"
    named = {"HARNESS_ONLY": run.HARNESS_ONLY, "gate.EMBEDDED_FIELDS": gate.EMBEDDED_FIELDS, "EXEC_FIELDS": run.EXEC_FIELDS}
    dropped = []
    for element in found[0].elts:
        if isinstance(element, ast.Constant) and isinstance(element.value, str):
            dropped.append(element.value)
        elif isinstance(element, ast.Starred) and ast.unparse(element.value) in named:
            dropped.extend(named[ast.unparse(element.value)])
        elif isinstance(element, ast.Starred) and ast.unparse(element.value) in LANE_DROPS:
            dropped.extend(LANE_DROPS[ast.unparse(element.value)](lane))
        else:
            raise AssertionError(f"run._execute drops {ast.unparse(element)}, which this test cannot read")
    return dropped


def _held_to_the_queue(lane: str | None, dropped: list[str]) -> None:
    """run._execute's drop for a call of `lane` is the queue's list for it: the harness's fields (admission.HARNESS_FIELDS),
    the approval, subject_kind and what no call of the lane has (profile.dropped_fields, the one part admission.check_call
    adds by lane). A caller's artifact goes from every call but one of lane re, which names one, so a
    scan's record never names a binary it did not read; that is held here apart from the function both sides ask."""
    assert len(dropped) == len(set(dropped)), lane
    assert sorted((*admission.HARNESS_FIELDS, "approval", "subject_kind", *profile.dropped_fields(lane))) == sorted(dropped), lane
    assert ("artifact" in dropped) is (lane != profile.ARTIFACT_LANE), lane
    # The whole of what a lane drops, by hand: both sides above ask one function, so a field it dropped too much would pass there.
    assert tuple(profile.dropped_fields(lane)) == {profile.ARTIFACT_LANE: ("cluster_file",), profile.CLUSTER_LANE: ("artifact",)}.get(lane, ("artifact", "cluster_file")), lane
    assert ("cluster_file" in dropped) is (lane != profile.CLUSTER_LANE), lane


def test_the_harness_fields_and_approval_are_what_run_execute_drops():
    # The queue keeps a call as run.execute will read it, so the two lists cannot drift apart. The list run._execute
    # drops is read from its own source, so the test holds the code that runs, for a call of every lane.
    for lane in _call_lanes():
        dropped = _execute_drops(lane)
        _held_to_the_queue(lane, dropped)
        assert "mcp_server" in dropped, lane


def test_a_callers_ai_endpoint_is_dropped_from_the_sealed_document_and_the_dedup_key(service, signed):
    # The harness sets ai_endpoint from the signed scope (run._execute), so two calls that differ only in a caller's
    # value are one call, and the sealed document holds neither value.
    base = kf.calls(1)[0]
    batch = [{**base, "ai_endpoint": "endpoint-a"}, {**base, "ai_endpoint": "endpoint-b"}]
    found = admission.submit(request(signed, batch), CLIENT, service)
    assert found["refused"] == [] and len(found["admitted"]) == 2
    rows = stored()
    assert [opened(r) for r in rows] == [base, base]
    assert rows[0].dedup_key is not None and rows[0].dedup_key == rows[1].dedup_key


def test_a_callers_subject_kind_is_dropped_and_a_lookup_keeps_its_own(service, signed):
    # The harness sets subject_kind on a call and drops a caller's (run._execute), so the queue does too. A lookup types
    # its own subject, and one that names none is still refused by name.
    base = kf.calls(1)[0]
    found = admission.submit(request(signed, [{**base, "subject_kind": "artifact"}, {**base, "subject_kind": "host"}]), CLIENT, service)
    assert found["refused"] == [] and len(found["admitted"]) == 2
    rows = stored()
    assert [opened(r) for r in rows] == [base, base]
    assert rows[0].dedup_key is not None and rows[0].dedup_key == rows[1].dedup_key
    kept, why = admission.check_call(0, dict(LOOKUP))
    assert why is None and kept is not None and kept["subject_kind"] == "domain"
    # The queue drops an artifact from a call whose lane reads none, as the run loop does.
    assert admission.check_call(0, {**base, "artifact": "ab" * 32}) == (base, None) == admission.check_call(0, dict(base))
    assert admission.check_call(0, {**LOOKUP, "artifact": "ab" * 32}) == (kept, None)
    # A call of lane re keeps its own, and names no target beside it.
    of_re = {**{k: v for k, v in base.items() if k != "target"}, "lane": "re", "artifact": "ab" * 32}
    assert admission.check_call(0, of_re) == (of_re, None)
    refused = admission.check_call(0, {**base, "lane": "re", "artifact": "ab" * 32})
    assert refused[0] is None and "so it names no target" in refused[1]
    assert admission.check_call(0, {k: v for k, v in LOOKUP.items() if k != "subject_kind"}) == (None, "call 0 is missing subject_kind")


def test_a_callers_mcp_server_is_dropped_from_the_sealed_document_and_the_dedup_key(service, signed):
    # The harness sets mcp_server from the signed scope (run._execute), so two calls that differ only in a caller's
    # value are one call, and the sealed document holds neither value.
    base = kf.calls(1)[0]
    batch = [{**base, "mcp_server": "server-a"}, {**base, "mcp_server": "server-b"}]
    found = admission.submit(request(signed, batch), CLIENT, service)
    assert found["refused"] == [] and len(found["admitted"]) == 2
    rows = stored()
    assert [opened(r) for r in rows] == [base, base]
    assert rows[0].dedup_key is not None and rows[0].dedup_key == rows[1].dedup_key


def test_a_callers_callback_fields_are_what_the_harness_sets():
    # The out-of-band application security testing (OAST) slice: the callback fields callback_address and
    # callback_port, and the listener record oast_listener, oast_port and oast_network, are the harness's to set from the
    # started listener (run._execute), never a caller's, so run._execute drops a caller's value and the queue drops the
    # same fields. This keeps the listener record harness-only, as resolved_address is, so no operator or outside caller
    # can name the address the gate proves the callback against. Failed before the slice: none was in run.HARNESS_ONLY.
    for lane in _call_lanes():
        dropped = _execute_drops(lane)
        for field in ("callback_address", "callback_port", "oast_listener", "oast_port", "oast_network", "metadata_reach"):
            assert field in run.HARNESS_ONLY and field in admission.HARNESS_FIELDS and field in dropped, (lane, field)
        _held_to_the_queue(lane, dropped)


def test_a_callers_callback_address_is_dropped_from_the_sealed_document_and_the_dedup_key(service, signed):
    # A call arriving from the rule set, queue or advisor carrying a callback address does not carry it into the gate's
    # input: the harness sets it from the recorded listener (run._execute), so the sealed document holds neither the
    # address nor the port, and two calls that differ only in them are one call.
    base = kf.calls(1)[0]
    batch = [{**base, "callback_address": "10.20.0.9", "callback_port": 8888},
             {**base, "callback_address": "10.20.0.8", "callback_port": 9999}]
    found = admission.submit(request(signed, batch), CLIENT, service)
    assert found["refused"] == [] and len(found["admitted"]) == 2
    rows = stored()
    assert [opened(r) for r in rows] == [base, base]
    assert rows[0].dedup_key is not None and rows[0].dedup_key == rows[1].dedup_key


def test_a_callers_metadata_reach_is_dropped_from_the_sealed_document_and_the_dedup_key(service, signed):
    # The out-of-band application security testing slice (GA-132): metadata_reach names the cloud metadata
    # address a finding's evidence shows a request reached, which the gate reads to carry never-auto credential_use. It
    # is the harness's to set from the evidence, never a caller's, so run._execute drops a caller's value and the queue
    # drops the same field: the sealed document holds no reach, and two calls that differ only in it are one call.
    base = kf.calls(1)[0]
    batch = [{**base, "metadata_reach": "169.254.169.254"},
             {**base, "metadata_reach": "100.100.100.200"}]
    found = admission.submit(request(signed, batch), CLIENT, service)
    assert found["refused"] == [] and len(found["admitted"]) == 2
    rows = stored()
    assert [opened(r) for r in rows] == [base, base]
    assert rows[0].dedup_key is not None and rows[0].dedup_key == rows[1].dedup_key


def test_a_callers_daemon_is_not_stored(service, signed):
    # The daemon is the harness's to name, as cli.py `_check` and run.py hold, so the queue keeps no caller's claim
    # about where a call runs.
    batch = kf.calls(2)
    batch[0] |= {"daemon": "knight-net"}
    found = admission.submit(request(signed, batch), CLIENT, service)
    assert found["refused"] == []
    assert opened(stored()[0]) == kf.calls(1)[0]


def test_admission_never_asks_the_gate(service, signed, monkeypatch, tmp_path):
    def never(*args, **kwargs):
        raise AssertionError("admission reached the gate, a call, the dispatcher, a signature check or the ledger")

    # Admission reads the expiry, the nonce of a call's own approval for its dedup
    # key, and a batch's plan hash and ranks, and verifies none of them, so it never verifies an approval, expands a
    # batch or opens the nonce ledger.
    for module, name in ((gate, "ask"), (run, "execute"), (osint, "execute"), (dispatch, "execute_many"),
                         (approval, "verify"), (batch, "expand"), (approval, "Ledger")):
        monkeypatch.setattr(module, name, never)
    # An approved batch that fits is admitted with none of them asked.
    plan = "d" * 64
    expires = stamp(datetime.now(UTC), 1800)
    path = batch_file(tmp_path, plan, [1, 2], expires)
    found = admission.submit(request(signed, planned(2, plan), batch=str(path)), CLIENT, service)
    assert found["refused"] == [] and len(found["admitted"]) == 2
    assert [r.approval_expires for r in stored()] == [expires, expires]
    # So is a call carrying its own approval, its expiry stored with its row.
    own = stamp(datetime.now(UTC), 1800)
    found = admission.submit(request(signed, [approved("h5.lab.test", own, "n-own")]), CLIENT, service)
    assert found["refused"] == [] and len(found["admitted"]) == 1
    assert [r.approval_expires for r in stored() if r.call_id in found["admitted"]] == [own]
    found = admission.submit(request(signed, kf.calls(5)), CLIENT, service)
    assert found["refused"] == [] and len(found["admitted"]) == 5
    # A call the gate would refuse (a target outside the scope) is still admitted: run.execute keeps that check.
    outside = kf.calls(1)
    outside[0]["target"] = "www.example.com"
    assert admission.submit(request(signed, outside), CLIENT, service)["refused"] == []


def _pin_and_chain() -> tuple[bytes | None, str | None]:
    pin = passkey.pin_path()
    return (pin.read_bytes() if pin.exists() else None), audit.read_text(kf.ENGAGEMENT)


def test_a_scope_that_would_write_its_pin_is_refused_scope_unrecorded_until_the_foreground_verify(service, tmp_path):
    signed = kf.unpinned_passkey_scope(tmp_path)
    before = _pin_and_chain()
    found = admission.submit(request(signed, kf.calls(3)), CLIENT, service)
    assert codes(found) == ["scope_unrecorded"] and found["admitted"] == [] and stored() == []
    assert f"knight scope verify {signed[0]} --pub {signed[1]}" in found["refused"][0]["reason"]
    # knightd wrote no pin and no chain entry, its refusal's included.
    assert _pin_and_chain() == before and passkey.pinned(kf.ENGAGEMENT) is None
    assert cli.main(["scope", "verify", str(signed[0]), "--pub", str(signed[1])]) == 0
    assert passkey.pinned(kf.ENGAGEMENT) is not None
    # The foreground run that pins the scope makes the evidence key too (run.py); here the test makes it.
    kf.evidence_key(*signed)
    found = admission.submit(request(signed, kf.calls(3)), CLIENT, service)
    assert found["refused"] == [] and len(found["admitted"]) == 3


def test_closed_and_halted_are_checked_before_the_scope_is_verified(service, tmp_path, monkeypatch):
    signed = kf.unpinned_passkey_scope(tmp_path)
    asked: list[dict[str, Any]] = []
    real = scope.verify

    def spy(*args: Any, **kwargs: Any) -> dict[str, Any]:
        asked.append(kwargs)
        return real(*args, **kwargs)

    monkeypatch.setattr(scope, "verify", spy)
    # Halted wins over a scope that would need a write; the scope is still verified, read only, so the refusal may be
    # recorded in the chain it verified for.
    halt = audit.halt_path(kf.ENGAGEMENT)
    paths.private_dir(halt.parent)
    halt.write_text("{}", encoding="utf-8")
    found = admission.submit(request(signed, kf.calls(2)), CLIENT, service)
    assert codes(found) == ["halted"] and asked == [{"read_only": True}]
    halt.unlink()
    # A closed engagement takes no entry, so its scope is not even read.
    asked.clear()
    closed = audit.closed_path(kf.ENGAGEMENT)
    paths.private_dir(closed.parent)
    closed.write_text("", encoding="utf-8")
    found = admission.submit(request(signed, kf.calls(2)), CLIENT, service)
    assert codes(found) == ["closed"] and asked == []
    assert passkey.pinned(kf.ENGAGEMENT) is None and stored() == []


def test_a_batch_key_or_signature_that_is_not_a_regular_file_of_this_user_is_refused_unread(service, signed, tmp_path):
    # A batch path is checked at admission, though only the pump reads it: a FIFO there would hang the pump.
    fifo = tmp_path / "plan.json"
    os.mkfifo(fifo, 0o600)
    found = admission.submit({**request(signed, kf.calls(2)), "batch": str(fifo)}, CLIENT, service)
    assert codes(found) == ["file_refused"] and str(fifo) in found["refused"][0]["reason"]
    # The public key, and the signature verify reads beside the scope, are held to the same rule.
    key = tmp_path / "linked.pub"
    key.symlink_to(signed[1])
    found = admission.submit({**request(signed, kf.calls(2)), "pub": str(key)}, CLIENT, service)
    assert codes(found) == ["file_refused"]
    sig = scope.signature_path(signed[0])
    real = tmp_path / "real.sig"
    sig.rename(real)
    sig.symlink_to(real)
    found = admission.submit(request(signed, kf.calls(2)), CLIENT, service)
    assert codes(found) == ["file_refused"] and str(sig) in found["refused"][0]["reason"]
    assert stored() == [] and sched() == []


@pytest.mark.parametrize("kind", ["fifo", "oversize"])
def test_a_fifo_or_an_oversize_file_at_the_scopes_passkey_signature_path_is_refused_unread(service, signed, kind):
    sig = scope.passkey_path(signed[0])
    if kind == "fifo":
        os.mkfifo(sig, 0o600)
    else:
        sig.write_bytes(b" " * (admission.SCOPE_FILE_MAX + 1))
    # A reader left waiting on the FIFO is let go after a while, so a check that is missing fails and does not hang.
    release = threading.Timer(5, _release, (sig,))
    release.start()
    try:
        began = time.monotonic()
        found = admission.submit(request(signed, kf.calls(2)), CLIENT, service)
        assert codes(found) == ["file_refused"] and str(sig) in found["refused"][0]["reason"]
        assert time.monotonic() - began < 5
    finally:
        release.cancel()
        release.join()
    assert stored() == [] and sched() == []


def _release(fifo: Path) -> None:
    """Open the FIFO for writing and close it, so a reader waiting on it reads an end of file."""
    try:
        os.close(os.open(fifo, os.O_WRONLY | os.O_NONBLOCK))
    except OSError:
        pass


# --- Admission's own cap check, with the commit service's check out of the way ---------------


def test_admissions_cap_check_refuses_on_its_own_before_the_commit_service_is_asked(service, signed, monkeypatch):
    write_toml("[queue]\ncap = 10\n")
    assert len(admission.submit(request(signed, kf.calls(6)), CLIENT, service)["admitted"]) == 6
    asked: list[int] = []

    def admits_anything(sub, rows, cap, client, *, ranks_ignored=0, bound=None):
        asked.append(len(rows))
        return commitsvc.Answer(True, sub.sub_id, len(rows))

    monkeypatch.setattr(service, "admit", admits_anything)
    found = admission.submit(request(signed, kf.calls(5)), CLIENT, service)
    assert codes(found) == ["queue_cap"] and found["admitted"] == []
    assert "6 unfinished calls" in found["refused"][0]["reason"] and "cap of 10" in found["refused"][0]["reason"]
    assert asked == []
    # At the cap exactly, admission lets it through to the commit service.
    assert len(admission.submit(request(signed, kf.calls(4)), CLIENT, service)["admitted"]) == 4
    assert asked == [4]


# --- The folders above a file knightd reads ------------------------------------------------------------
# Each failed before its change: only the last part of the path was looked at, so a folder another user can write,
# anywhere above the scope, the key or the batch, let that user swap the file after the check.


def _moved_under(folder, signed) -> tuple:
    """The signed scope, its signature and its key moved into `folder`; the new scope and key paths."""
    folder.mkdir(parents=True, exist_ok=True)
    moved = []
    for path in (signed[0], scope.signature_path(signed[0]), signed[1]):
        target = folder / path.name
        path.rename(target)
        moved.append(target)
    return moved[0], moved[2]


@pytest.mark.parametrize("mode", [0o777, 0o775, 0o757])
def test_a_scope_under_a_folder_another_user_can_write_is_refused_unread(service, signed, tmp_path, monkeypatch, mode):
    asked: list[Any] = []
    monkeypatch.setattr(scope, "verify", lambda *a, **k: asked.append(a))
    shared = tmp_path / "shared"
    moved = _moved_under(shared / "inner", signed)
    # The folder another user can write is above the one holding the files, which is owner-only.
    (shared / "inner").chmod(0o700)
    shared.chmod(mode)
    try:
        found = admission.submit(request(moved, kf.calls(2)), CLIENT, service)
    finally:
        shared.chmod(0o700)
    assert codes(found) == ["file_refused"] and str(shared) in found["refused"][0]["reason"]
    assert asked == [] and stored() == [] and sched() == []


def test_a_key_or_batch_under_a_folder_another_user_can_write_is_refused(service, signed, tmp_path):
    shared = tmp_path / "shared"
    shared.mkdir()
    key = shared / "op.pub"
    key.write_bytes(signed[1].read_bytes())
    batch = shared / "plan.json"
    batch.write_text("{}", encoding="utf-8")
    shared.chmod(0o777)
    try:
        found = admission.submit({**request(signed, kf.calls(2)), "pub": str(key)}, CLIENT, service)
        assert codes(found) == ["file_refused"] and str(shared) in found["refused"][0]["reason"]
        found = admission.submit({**request(signed, kf.calls(2)), "batch": str(batch)}, CLIENT, service)
        assert codes(found) == ["file_refused"] and str(shared) in found["refused"][0]["reason"]
    finally:
        shared.chmod(0o700)
    assert stored() == []


def test_a_link_to_a_folder_another_user_can_write_is_refused(service, signed, tmp_path):
    shared = tmp_path / "shared"
    _moved_under(shared, signed)
    link = tmp_path / "safe"
    link.symlink_to(shared)
    shared.chmod(0o777)
    try:
        found = admission.submit(request((link / signed[0].name, link / signed[1].name), kf.calls(2)), CLIENT, service)
    finally:
        shared.chmod(0o700)
    assert codes(found) == ["file_refused"]


def test_a_sticky_folder_is_allowed_when_what_it_holds_is_this_users(service, signed, tmp_path):
    sticky = tmp_path / "sticky"
    moved = _moved_under(sticky / "mine", signed)
    sticky.chmod(0o1777)
    try:
        found = admission.submit(request(moved, kf.calls(2)), CLIENT, service)
        assert codes(found) == [] and len(found["admitted"]) == 2
        # The same folder with no sticky bit lets another user rename what it holds.
        sticky.chmod(0o777)
        found = admission.submit(request(moved, kf.calls(2)), CLIENT, service)
        assert codes(found) == ["file_refused"]
    finally:
        sticky.chmod(0o700)


def test_a_sticky_folder_whose_next_part_another_user_owns_is_refused(signed, tmp_path, monkeypatch):
    sticky = tmp_path / "sticky"
    moved = _moved_under(sticky / "theirs", signed)
    sticky.chmod(0o1777)
    real = os.lstat
    other = os.geteuid() + 1

    def lstat(path, *a, **k):
        found = real(path, *a, **k)
        if os.path.basename(os.fspath(path)) == "theirs":
            fields = list(found)
            fields[4] = other
            return os.stat_result(fields)
        return found

    try:
        with monkeypatch.context() as m:
            m.setattr(admission.os, "lstat", lstat)
            why = admission.file_problem(moved[0], admission.SCOPE_FILE_MAX)
    finally:
        sticky.chmod(0o700)
    assert why is not None and str(sticky) in why


# --- Each inner layer of the file check alone, by a path that lstat sees as one thing and is another --


def _seen_as(monkeypatch, path: Path, seen: os.stat_result) -> None:
    """lstat reports `seen` for `path`, as if the file were swapped between knightd's look and its open."""
    real = os.lstat
    named = os.path.abspath(path)
    monkeypatch.setattr(os, "lstat", lambda p, *a, **k: seen if os.path.abspath(p) == named else real(p, *a, **k))


def _as_mode(found: os.stat_result, mode: int) -> os.stat_result:
    fields = list(found)
    fields[0] = mode
    return os.stat_result(fields)


@pytest.mark.parametrize("swap", ["not_regular", "link", "fifo", "other_file"])
def test_a_file_swapped_between_the_look_and_the_open_is_refused_by_its_own_layer(tmp_path, monkeypatch, swap):
    path = tmp_path / "lab.yaml"
    other = tmp_path / "other.yaml"
    other.write_text("other\n", encoding="utf-8")
    if swap == "not_regular":
        # lstat sees a FIFO: refused on what lstat saw.
        path.write_text("scope\n", encoding="utf-8")
        _seen_as(monkeypatch, path, _as_mode(os.lstat(path), stat.S_IFIFO | 0o600))
        expected = "is not a regular file"
    elif swap == "link":
        # lstat sees the regular file a link leads to: O_NOFOLLOW refuses the link at the open.
        path.symlink_to(other)
        _seen_as(monkeypatch, path, os.lstat(other))
        expected = "cannot be opened without following a link"
    elif swap == "fifo":
        # lstat sees a regular file where a FIFO is: O_NONBLOCK opens it at once, and fstat sees it changed.
        os.mkfifo(path, 0o600)
        _seen_as(monkeypatch, path, _as_mode(os.lstat(path), stat.S_IFREG | 0o600))
        expected = "changed while knightd looked at it"
    else:
        # lstat sees another regular file of this user: the device and inode fstat reads differ.
        path.write_text("scope\n", encoding="utf-8")
        _seen_as(monkeypatch, path, os.lstat(other))
        expected = "changed while knightd looked at it"
    release = threading.Timer(5, _release, (path,))
    release.start()
    try:
        began = time.monotonic()
        why = admission.file_problem(path, admission.SCOPE_FILE_MAX)
        took = time.monotonic() - began
    finally:
        release.cancel()
        release.join()
    assert why is not None and expected in why and str(path) in why
    assert took < 5


# --- Each call's priority class and expected seconds, set here and never by a call ---------------

LOOKUP = {"engagement": kf.ENGAGEMENT, "run_id": "r1", "lane": osint.LANE, "tool": "crtsh", "subject_kind": "domain",
          "subject": "example.com"}


def classes(answer: dict[str, Any]) -> list[str]:
    assert answer["refused"] == [], answer
    by_id = {r.call_id: r.priority_class for r in stored()}
    return [by_id[i] for i in answer["admitted"]]


def test_an_unmarked_call_is_p3_an_osint_call_p4_and_a_background_submission_p4(service, signed):
    found = admission.submit(request(signed, [*kf.calls(2), LOOKUP]), CLIENT, service)
    assert classes(found) == ["P3", "P3", "P4"]
    found = admission.submit(request(signed, [*kf.calls(2), LOOKUP], background=True), CLIENT, service)
    assert classes(found) == ["P4", "P4", "P4"]
    # background false is the same as not saying it, and lowering a class needs no operator.
    found = admission.submit(request(signed, kf.calls(1), background=False, interactive=False), CLIENT, service)
    assert classes(found) == ["P3"]
    for kind in ("loop", "viewer"):
        found = admission.submit(request(signed, kf.calls(1), background=True), {"kind": kind, "pid": 4243}, service)
        assert classes(found) == ["P4"]


def test_an_interactive_submission_from_the_operator_is_p2(service, signed):
    found = admission.submit(request(signed, [*kf.calls(3), LOOKUP], interactive=True), CLIENT, service)
    # A lookup stays background whoever sends it.
    assert classes(found) == ["P2", "P2", "P2", "P4"]
    # Both at once, or either as anything but true or false, is a bad request, and nothing is stored.
    before = len(stored())
    for more in ({"interactive": True, "background": True}, {"interactive": "yes"}, {"background": 1},
                 {"interactive": None}):
        found = admission.submit(request(signed, kf.calls(1), **more), CLIENT, service)
        assert codes(found) == ["bad_request"] and found["refused"][0]["index"] is None, more
    assert len(stored()) == before


def test_a_loop_token_cannot_submit_interactive(service, signed):
    # Before any call is checked: the bad call at index 0 is never named.
    batch: list[Any] = [["not", "a", "call"], *kf.calls(2)]
    for kind in ("loop", "viewer"):
        found = admission.submit(request(signed, batch, interactive=True), {"kind": kind, "pid": 4243}, service)
        assert codes(found) == ["class_not_allowed"] and found["refused"][0]["index"] is None, kind
        assert "operator" in found["refused"][0]["reason"]
    assert stored() == []
    # interactive false raises nothing, so a loop may send it.
    found = admission.submit(request(signed, kf.calls(1), interactive=False), {"kind": "loop", "pid": 4243}, service)
    assert classes(found) == ["P3"]


def test_a_rank_a_client_that_is_not_the_operator_sends_is_ignored_and_its_admit_entry_says_how_many(service, signed):
    # Failed before its change, as the loop's ranks were stored and the admit
    # entry named none ignored.
    batch = kf.calls(3)
    del batch[1]["rank"]
    batch[2]["rank"] = 7
    for kind in ("loop", "viewer"):
        found = admission.submit(request(signed, batch), {"kind": kind, "pid": 4243}, service)
        assert found["refused"] == []
        rows = {r.call_id: r for r in stored()}
        assert [rows[i].rank for i in found["admitted"]] == [None, None, None], kind
        # The call document keeps what was sent, which a batch approval matches on; the scheduler reads no rank from
        # it for this client (sched.py).
        assert opened(rows[found["admitted"][0]])["rank"] == 1
        entry = [e for e in sched() if e["op"] == "admit"][-1]
        assert (entry["sub_id"], entry["client"]["kind"], entry["ranks_ignored"]) == (found["sub_id"], kind, 2)
    # The operator's ranks are kept, and its admit entry names no rank ignored.
    found = admission.submit(request(signed, batch), CLIENT, service)
    rows = {r.call_id: r for r in stored()}
    assert [rows[i].rank for i in found["admitted"]] == [1, None, 7]
    entry = [e for e in sched() if e["op"] == "admit"][-1]
    assert entry["sub_id"] == found["sub_id"] and "ranks_ignored" not in entry


@pytest.mark.usefixtures("short_home")
def test_a_loop_token_cannot_submit_interactive_over_the_socket(tmp_path):
    signed = kf.signed_scope(tmp_path)
    with kf.running() as daemon:
        loop = daemon.tokens.issue("loop")
        found = kf.ask(kf.submit(signed, [["not", "a", "call"], *kf.calls(2)], loop, interactive=True))
        assert [r["reason_code"] for r in found["refused"]] == ["class_not_allowed"] and found["admitted"] == []
        assert stored() == []


def test_no_call_document_field_sets_a_class(service, signed):
    batch = kf.calls(6)
    marks: list[dict[str, Any]] = [{"priority_class": "P1"}, {"class": "P2"}, {"interactive": True},
                                   {"background": False, "priority": "P1"}, {"cost": 1}, {"urgent": True}]
    for call, mark in zip(batch, marks, strict=True):
        call.update(mark)
    batch[1]["target"] = "p1.interactive.lab.test"
    found = admission.submit(request(signed, batch), CLIENT, service)
    assert classes(found) == ["P3"] * 6
    by_id = {r.call_id: r.cost for r in stored()}
    assert {by_id[i] for i in found["admitted"]} == {1800}
    # The same marks in a background submission leave every call P4.
    found = admission.submit(request(signed, batch, background=True), CLIENT, service)
    assert classes(found) == ["P4"] * 6


def test_admission_never_sets_p1(service, signed):
    clients = (CLIENT, {"kind": "loop", "pid": 4243}, {"kind": "viewer", "pid": 4244})
    flags: tuple[dict[str, Any], ...] = ({}, {"interactive": True}, {"background": True}, {"interactive": False},
                                         {"background": False})
    seen: set[str] = set()
    for client in clients:
        for more in flags:
            batch: list[Any] = [*kf.calls(2), LOOKUP]
            batch[0]["priority_class"] = "P1"
            found = admission.submit(request(signed, batch, **more), client, service)
            if found["admitted"]:
                seen.update(classes(found))
    assert seen == {"P2", "P3", "P4"}
    assert {r.priority_class for r in stored()} == seen


def test_the_cost_is_the_profile_timeout_and_osint_costs_thirty(service, signed, monkeypatch):
    batch: list[Any] = [
        {**kf.calls(1)[0], "tool": "naabu"},
        kf.calls(1)[0],
        {**kf.calls(1)[0], "lane": "web", "tool": "zap", "profile": "baseline"},
        # No such profile: the default timeout.
        {**kf.calls(1)[0], "tool": "nosuchtool"},
        LOOKUP,
    ]
    monkeypatch.setattr(admission.profile, "DEFAULT_TIMEOUT_SECONDS", 1234)
    found = admission.submit(request(signed, batch), CLIENT, service)
    assert found["refused"] == []
    by_id = {r.call_id: r.cost for r in stored()}
    assert [by_id[i] for i in found["admitted"]] == [900, 1800, 1500, 1234, admission.OSINT_SECONDS]
    assert admission.OSINT_SECONDS == 30
    # The profile's own timeout, as estimate.py reads it for knight plan --estimate.
    assert by_id[found["admitted"][0]] == admission.profile.load("scout", "naabu").timeout_seconds


# --- Each document is sealed under the engagement's payload key ------------------
# Each failed before its change, as admission stored the call document in plaintext and read no card.

CANARY = "c4nary" + "7f3e9a1d"


def opened(row: queuestore.Row, engagement: str = kf.ENGAGEMENT) -> dict[str, Any]:
    """The call document a row holds, opened with the engagement's card as the pump opens it."""
    assert row.payload is not None
    found = json.loads(records.open_payload(records.queue_card(engagement), row.call_id, row.payload))
    assert isinstance(found, dict)
    return found


def keyless_scope(folder: Path) -> tuple[Path, Path]:
    """The lab scope, signed with a throwaway key made in `folder`, for an engagement that has no evidence key yet."""
    path = folder / "lab.yaml"
    path.write_text(kf.EXAMPLE.read_text(encoding="utf-8"), encoding="utf-8")
    private, public = folder / "op.key", folder / "op.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    return path, public


@pytest.mark.usefixtures("short_home")
def test_a_submitted_call_leaves_no_plaintext_under_the_home(tmp_path):
    """Map row 2.3/5. The engagement is paused first, so the call waits in the queue; then no file under the home, the
    queue file with its write-ahead log and shared memory, the scheduler's journal, the run folder and every chain
    among them, holds a byte of the call's target, inputs or subject."""
    signed = kf.signed_scope(tmp_path)
    doc = {**kf.calls(1)[0], "target": f"{CANARY}-target.lab.test", "inputs": {"note": f"{CANARY}-input"},
           "subject": f"{CANARY}-subject"}
    with kf.running() as daemon:
        assert kf.ask({"verb": "pause", "token": kf.operator_token(), "engagement": kf.ENGAGEMENT},
                      kf.control_path())["refused"] == []
        found = kf.ask(kf.submit(signed, [doc], kf.operator_token()))
        assert found["refused"] == [] and len(found["admitted"]) == 1
        assert daemon.commit.counts(kf.ENGAGEMENT)["queued"] == 1
        home = paths.home()
        files = [p for p in home.rglob("*") if p.is_file() and not p.is_symlink()]
        names = {p.relative_to(home).as_posix() for p in files}
        assert "queue/queue.db" in names and "queue/queue.db-wal" in names, sorted(names)
        assert any(n.startswith("audit/") for n in names), sorted(names)
        held = [p.relative_to(home).as_posix() for p in files if CANARY.encode() in p.read_bytes()]
        assert held == [], f"plaintext of the call under the home: {held}"
        (row,) = stored()
    assert opened(row) == doc


def plaintext_under_the_home(canary: bytes) -> tuple[set[str], list[str]]:
    """Every regular file under the home by its path from the home, and those of them whose bytes hold `canary`."""
    home = paths.home()
    files = [p for p in home.rglob("*") if p.is_file() and not p.is_symlink()]
    return ({p.relative_to(home).as_posix() for p in files},
            [p.relative_to(home).as_posix() for p in files if canary in p.read_bytes()])


@pytest.mark.usefixtures("short_home")
def test_a_call_the_pump_runs_leaves_no_plaintext_under_the_home(tmp_path, monkeypatch, capfd):
    """The canary above sees the call only while it waits. Here the engagement is
    continued, the pump opens the call document and hands it to the dispatcher, whose runner (`run.execute`, stubbed
    so no Docker is reached) notes what it was handed and answers done. No file under the home holds a byte of the
    call's target, inputs or subject, neither while knightd still runs with the queue's write-ahead log open nor once
    it is stopped: queue.db and its log, the scheduler's journal, run/knightd.log, every chain and every run folder
    file. Nor does anything knightd writes to its standard output or error. It passed on the code it was written against: it guards the pump's path, which already wrote no plaintext."""
    signed = kf.signed_scope(tmp_path)
    doc = {**kf.calls(1)[0], "target": f"{CANARY}-target.lab.test", "inputs": {"note": f"{CANARY}-input"},
           "subject": f"{CANARY}-subject"}
    handed: list[tuple[dict[str, Any], Any]] = []

    def runner(c: dict[str, Any], *args: Any, **kwargs: Any) -> run.Result:
        handed.append((dict(c), kwargs.get("call_id")))
        return run.Result("done", dict(c))

    monkeypatch.setattr(run, "execute", runner)
    with kf.running() as daemon:
        assert kf.ask({"verb": "pause", "token": kf.operator_token(), "engagement": kf.ENGAGEMENT},
                      kf.control_path())["refused"] == []
        found = kf.ask(kf.submit(signed, [doc], kf.operator_token()))
        assert found["refused"] == [] and len(found["admitted"]) == 1
        assert kf.ask({"verb": "continue", "token": kf.operator_token(), "engagement": kf.ENGAGEMENT,
                       "presence": "terminal"}, kf.control_path())["refused"] == []
        deadline = time.monotonic() + 30
        while daemon.commit.counts(kf.ENGAGEMENT)["done"] != 1:
            assert time.monotonic() < deadline, "waited 30 seconds for the pump to run the call"
            time.sleep(0.01)
        names, held = plaintext_under_the_home(CANARY.encode())
        assert "queue/queue.db" in names and "queue/queue.db-wal" in names, sorted(names)
        assert held == [], f"plaintext of the call under the home while knightd runs: {held}"
    # The dispatcher was handed the call document whole, under the call id admission minted.
    assert [(c["target"], c["inputs"], c["subject"]) for c, _ in handed] == [(doc["target"], doc["inputs"],
                                                                             doc["subject"])]
    assert [call_id for _, call_id in handed] == found["admitted"]
    names, held = plaintext_under_the_home(CANARY.encode())
    # run/knightd.log is scanned when it exists; this run gives it nothing to say, so it may not.
    assert "queue/queue.db" in names and "audit/lab-001.jsonl" in names, sorted(names)
    assert any(n.startswith("queue/sched/") for n in names), sorted(names)
    assert held == [], f"plaintext of the call under the home after knightd stopped: {held}"
    out, err = capfd.readouterr()
    assert CANARY not in out and CANARY not in err, "knightd wrote plaintext of the call to its output"
    (row,) = stored()
    assert (row.call_id, row.state, row.payload) == (found["admitted"][0], "done", None)


def test_an_admitted_row_holds_a_sealed_document_its_alias_and_its_dedup_key(service, signed):
    plan = "a" * 64
    planned = {**kf.calls(1)[0], "plan_sha256": plan, "rank": 3}
    approved = {**kf.calls(1)[0], "target": "h1.lab.test", "approval": {"nonce": "n-approved"}}
    recon = {**kf.calls(1)[0], "target": "H1.lab.test."}
    again = {**recon, "rank": 9}
    batch = [planned, approved, recon, again, LOOKUP]
    found = admission.submit(request(signed, batch), CLIENT, service)
    assert found["refused"] == [] and len(found["admitted"]) == 5
    rows = {r.call_id: r for r in stored()}
    got = [rows[i] for i in found["admitted"]]
    card = records.queue_card(kf.ENGAGEMENT)
    for row, doc in zip(got, batch, strict=True):
        assert row.payload is not None and row.payload.startswith(queuestore.SEALED_PREFIX)
        assert b"lab.test" not in row.payload and b"example.com" not in row.payload
        assert opened(row) == doc
        # The alias is the keyed name of the dispatcher's own slot key.
        assert row.target_alias == records.queue_alias(card, dispatch._key(doc))
    # A sealed document opens only as the call it was sealed for.
    with pytest.raises(records.RecordError, match=got[1].call_id):
        records.open_payload(card, got[1].call_id, got[0].payload or b"")
    # The slot key folds case and a trailing dot, so the three calls on h1 share an alias, and the lookup has its own.
    assert len({got[1].target_alias, got[2].target_alias, got[3].target_alias}) == 1
    assert got[4].target_alias == records.queue_alias(card, f"osint:{LOOKUP['tool']}") != got[0].target_alias

    def content(doc: dict[str, Any]) -> str:
        kept = {k: v for k, v in doc.items() if k not in ("rank", "approval", "run_id")}
        canonical = json.dumps(kept, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()

    assert got[0].dedup_key == records.queue_dedup(card, {"plan": plan, "rank": 3})
    assert got[1].dedup_key == records.queue_dedup(card, {"nonce": "n-approved"})
    assert got[2].dedup_key == records.queue_dedup(card, {"run_id": "r1", "content_sha256": content(recon)})
    # The same recon call in the same run is one call whatever its rank.
    assert got[3].dedup_key == got[2].dedup_key
    assert got[4].dedup_key == records.queue_dedup(card, {"run_id": "r1", "content_sha256": content(LOOKUP)})
    assert all(queuestore.KEYED_NAME.fullmatch(r.dedup_key or "") for r in got)


def test_an_engagement_with_no_evidence_key_is_refused_no_evidence_key(service, tmp_path):
    signed = keyless_scope(tmp_path)
    found = admission.submit(request(signed, kf.calls(2)), CLIENT, service)
    assert codes(found) == ["no_evidence_key"] and found["refused"][0]["index"] is None and stored() == []
    reason = found["refused"][0]["reason"]
    # Under file custody a detached run makes the key first, as a run in the foreground does.
    assert kf.ENGAGEMENT in reason and "knight run --detach" in reason and "knight evidence migrate" not in reason
    assert [d["reason"] for d in sched() if d["op"] == "refuse"] == ["no_evidence_key"]
    write_toml('[evidence]\ncustody = "passphrase"\n')
    found = admission.submit(request(signed, kf.calls(2)), CLIENT, service)
    assert codes(found) == ["no_evidence_key"] and stored() == []
    assert records.migrate_command(kf.ENGAGEMENT) in found["refused"][0]["reason"]
    # knightd never makes a key: the chain names none.
    assert keystore.KEY not in {e["kind"] for e in audit.entries(kf.ENGAGEMENT)}


# --- Approved calls that cannot start before their approvals expire -------------
# Each failed before its change, as admission read no approval's expiry and admitted every such submission. A batch
# approval here is written unsigned: admission reads only its plan, its ranks and its expiry, and verifies nothing,
# which the pump and run.execute do when the call runs.

SLOW = 300


def stamp(now: datetime, seconds: float) -> str:
    return (now + timedelta(seconds=seconds)).strftime(approval.STAMP)


def batch_file(folder: Path, plan: str, ranks: list[int], expires: Any, name: str = "batch.json") -> Path:
    path = folder / name
    path.write_text(json.dumps({"format": batch.FORMAT, "engagement": kf.ENGAGEMENT, "run_id": "r1", "plan_sha256": plan,
                                "plan_entry": 1, "items": [{"rank": r} for r in ranks], "signed_by": "operator",
                                "expires": expires, "nonce": "n-batch"}), encoding="utf-8")
    return path


def planned(count: int, plan: str) -> list[dict[str, Any]]:
    """`count` calls of plan `plan`, ranked 1 to `count`, each on a target of its own (for `count` up to 7), of a tool
    with no profile, which costs the default timeout."""
    return [{**call, "plan_sha256": plan, "tool": "nosuchtool"} for call in kf.calls(count)]


def approved(target: str, expires: Any, nonce: str) -> dict[str, Any]:
    """An unranked call of SLOW seconds carrying its own approval, which expires at `expires`."""
    return {"engagement": kf.ENGAGEMENT, "run_id": "r1", "lane": "scout", "tool": "nosuchtool", "target": target,
            "approval": {"nonce": nonce, "expires": expires}}


def scope_for(folder: Path, engagement: str) -> tuple[Path, Path]:
    """The lab scope rewritten for `engagement`, signed with a throwaway key made in `folder`, with its evidence key."""
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / "lab.yaml"
    path.write_text(kf.EXAMPLE.read_text(encoding="utf-8").replace(kf.ENGAGEMENT, engagement), encoding="utf-8")
    private, public = folder / "op.key", folder / "op.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    kf.evidence_key(path, public)
    return path, public


@pytest.fixture
def slow(monkeypatch):
    monkeypatch.setattr(admission.profile, "DEFAULT_TIMEOUT_SECONDS", SLOW)


@pytest.mark.usefixtures("slow")
def test_approval_infeasible_names_the_wave(service, signed, tmp_path):
    """Map row 2.3/6. A batch approval ends in 10 minutes and one worker runs five ranks on five targets, each of 300
    seconds: rank 1 may start now and rank 2 after 300 seconds, both with more than the 60-second margin left, and
    rank 3 after 600, with none. The submission is refused whole, naming ranks 1 to 2 as the wave to sign now."""
    now = datetime.now(UTC).replace(microsecond=0)
    plan = "b" * 64
    expires = stamp(now, 600)
    path = batch_file(tmp_path, plan, [1, 2, 3, 4, 5], expires)
    calls = planned(5, plan)
    found = admission.submit(request(signed, calls, batch=str(path), workers=1, per_target=1), CLIENT, service, now=now)
    assert codes(found) == ["approval_infeasible"] and found["admitted"] == [] and found["sub_id"] is None
    refusal = found["refused"][0]
    assert refusal["index"] == 2
    reason = refusal["reason"]
    assert f"call 2 (rank 3) may start as late as {expires}" in reason and f"expires at {expires}" in reason
    assert "sign ranks 1 to 2 now with knight approve --plan and --ranks 1,2, and the rest later" in reason
    assert stored() == []
    refuses = [d for d in sched() if d["op"] == "refuse"]
    assert [(d["reason"], d["count"]) for d in refuses] == [("approval_infeasible", 5)] and len(sched()) == 1
    # The wave it named fits.
    wave = batch_file(tmp_path, plan, [1, 2], expires, "wave.json")
    found = admission.submit(request(signed, calls[:2], batch=str(wave), workers=1, per_target=1), CLIENT, service,
                             now=now)
    assert found["refused"] == [] and len(found["admitted"]) == 2
    # With per-call approvals the wave is named by index. Behind the 600 seconds now queued, call 2 may start 1,200
    # seconds from now, when its approval ends.
    own = [approved(f"p{n}.lab.test", stamp(now, 1200), f"n-{n}") for n in range(4)]
    found = admission.submit(request(signed, own, workers=1, per_target=1), CLIENT, service, now=now)
    assert codes(found) == ["approval_infeasible"] and found["refused"][0]["index"] == 2
    assert "submit calls 0 to 1 now, and the rest once their approvals are signed again later" in \
        found["refused"][0]["reason"]
    assert len(stored()) == 2
    assert admission.APPROVAL_MARGIN_SECONDS == 60


@pytest.mark.usefixtures("slow")
def test_a_batch_that_fits_is_admitted_and_each_row_keeps_its_expiry(service, signed, tmp_path):
    now = datetime.now(UTC).replace(microsecond=0)
    plan = "c" * 64
    expires = stamp(now, 1800)
    path = batch_file(tmp_path, plan, [1, 2, 3], expires)
    own = stamp(now, 1500)
    plain = {"engagement": kf.ENGAGEMENT, "run_id": "r1", "lane": "scout", "tool": "nmap", "target": "h6.lab.test"}
    calls = [*planned(3, plan), approved("h5.lab.test", own, "n-own"), plain]
    found = admission.submit(request(signed, calls, batch=str(path), workers=1, per_target=1), CLIENT, service, now=now)
    assert found["refused"] == [] and len(found["admitted"]) == 5
    rows = {r.call_id: r for r in stored()}
    assert [rows[i].approval_expires for i in found["admitted"]] == [expires, expires, expires, own, None]
    assert [opened(rows[i]) for i in found["admitted"]] == calls


@pytest.mark.usefixtures("slow")
def test_the_bound_counts_every_unfinished_row_ahead_and_same_target_rows_by_alias(service, signed, tmp_path):
    """Another engagement's unfinished call is work ahead of every call; only this engagement's calls on the same
    target, by the alias the dispatcher's slot key gives, wait on its target too."""
    now = datetime.now(UTC).replace(microsecond=0)
    other = scope_for(tmp_path / "other", "lab-002")
    theirs = [{**kf.calls(1, engagement="lab-002")[0], "tool": "nosuchtool", "target": "h1.lab.test"}]
    first = admission.submit(request(other, theirs), CLIENT, service, now=now)["admitted"]
    mine = [{**kf.calls(1)[0], "tool": "nosuchtool", "target": "h1.lab.test"}]
    first += admission.submit(request(signed, mine), CLIENT, service, now=now)["admitted"]
    assert len(first) == 2
    # 600 seconds ahead over two workers, and this engagement's 300 on h1 over one slot a target: the call on
    # H1.lab.test. (h1 by its slot key) may start 600 seconds from now, past its approval's 500. Without the same
    # target term it would start at 300 and fit; with the other engagement's call on h1 counted as the same target, at
    # 900.
    found = admission.submit(request(signed, [approved("H1.lab.test.", stamp(now, 500), "n-h1")], workers=2,
                                     per_target=1), CLIENT, service, now=now)
    assert codes(found) == ["approval_infeasible"]
    assert f"may start as late as {stamp(now, 600)}" in found["refused"][0]["reason"]
    # On h5, only the work ahead counts: 300 seconds, then the margin, so an approval ending 359 seconds from now is
    # refused and one ending 360 seconds from now is admitted. Without the other engagement's call it would be 150.
    found = admission.submit(request(signed, [approved("h5.lab.test", stamp(now, 359), "n-h5")], workers=2,
                                     per_target=1), CLIENT, service, now=now)
    assert codes(found) == ["approval_infeasible"]
    assert f"may start as late as {stamp(now, 300)}" in found["refused"][0]["reason"]
    found = admission.submit(request(signed, [approved("h5.lab.test", stamp(now, 360), "n-h5")], workers=2,
                                     per_target=1), CLIENT, service, now=now)
    assert found["refused"] == [] and len(found["admitted"]) == 1
    # A finished call is no longer ahead: with the two first calls done, the call on h1 waits only for the one on h5.
    for call_id in first:
        assert service.lease(call_id) and service.finish(call_id, Done())
    found = admission.submit(request(signed, [approved("h1.lab.test", stamp(now, 500), "n-h1")], workers=2,
                                     per_target=1), CLIENT, service, now=now)
    assert found["refused"] == [] and len(found["admitted"]) == 1


@pytest.mark.usefixtures("slow")
def test_a_call_with_no_approval_is_never_refused_infeasible(service, signed, tmp_path):
    now = datetime.now(UTC).replace(microsecond=0)
    assert len(admission.submit(request(signed, kf.calls(50)), CLIENT, service, now=now)["admitted"]) == 50
    plan = "e" * 64
    path = batch_file(tmp_path, plan, [1], stamp(now, 120))
    # 90,000 seconds of nmap are ahead, and none of these calls has an expiry to miss: no approval, an approval that
    # states none, a rank the batch does not list, and a call of another plan.
    unlisted = planned(2, plan)[1]
    elsewhere = {**planned(1, "f" * 64)[0], "target": "h3.lab.test"}
    bare = {**kf.calls(1)[0], "approval": {"nonce": "n-bare"}}
    calls = [*kf.calls(3), bare, unlisted, elsewhere]
    found = admission.submit(request(signed, calls, batch=str(path), workers=1, per_target=1), CLIENT, service, now=now)
    assert found["refused"] == [] and len(found["admitted"]) == 6
    rows = {r.call_id: r for r in stored()}
    assert {rows[i].approval_expires for i in found["admitted"]} == {None}
    # A batch path with nothing there names no expiry either; the pump refuses it when it reads it.
    found = admission.submit(request(signed, planned(1, plan), batch=str(tmp_path / "gone.json")), CLIENT, service,
                             now=now)
    assert found["refused"] == [] and len(found["admitted"]) == 1
    assert [d["op"] for d in sched()] == ["admit", "admit", "admit"]


@pytest.mark.parametrize("expires", ["soon", "2026-1-05T00:00:00Z", "2026-02-30T00:00:00Z", "2026-11-04 10:00:00Z",
                                     12345, None])
def test_an_approval_whose_expiry_cannot_be_read_is_refused_infeasible(service, signed, tmp_path, expires):
    now = datetime.now(UTC).replace(microsecond=0)
    calls = [kf.calls(1)[0], approved("h5.lab.test", expires, "n-bad")]
    found = admission.submit(request(signed, calls), CLIENT, service, now=now)
    assert codes(found) == ["approval_infeasible"] and found["refused"][0]["index"] == 1
    assert "call 1" in found["refused"][0]["reason"] and "YYYY-MM-DDTHH:MM:SSZ" in found["refused"][0]["reason"]
    # A batch whose expiry does not read refuses the first call that names it.
    plan = "a" * 64
    path = batch_file(tmp_path, plan, [1, 2], expires)
    found = admission.submit(request(signed, [kf.calls(1)[0], *planned(2, plan)], batch=str(path)), CLIENT, service,
                             now=now)
    assert codes(found) == ["approval_infeasible"] and found["refused"][0]["index"] == 1
    assert stored() == []
    assert [(d["op"], d["reason"]) for d in sched()] == [("refuse", "approval_infeasible")] * 2


T0 = datetime(2026, 11, 4, 12, 0, tzinfo=UTC)


@pytest.mark.parametrize(("calls", "queued", "workers", "slots", "per_target", "seconds"), [
    # Nothing ahead: the first call starts now, and each later one waits for those before it.
    ([("a", 300), ("b", 300), ("c", 300)], [], 1, 8, 1, [0, 300, 600]),
    # Two workers share the work before each call.
    ([("a", 300), ("b", 300), ("c", 300)], [], 2, 8, 1, [0, 150, 300]),
    # The configured slots bound the workers.
    ([("a", 300), ("b", 300), ("c", 300)], [], 4, 2, 1, [0, 150, 300]),
    # A call on the same target waits for the earlier ones on it too, over the slots a target has.
    ([("a", 300), ("a", 300), ("a", 300)], [], 2, 8, 1, [0, 450, 900]),
    ([("a", 300), ("a", 300), ("a", 300)], [], 2, 8, 2, [0, 300, 600]),
    # Every unfinished row is ahead; only the engagement's own rows with the alias wait on the target as well.
    ([("a", 100)], [("eng", "a", 600), ("other", "a", 600), ("eng", None, 600), ("eng", "b", 600)], 2, 8, 1, [1800]),
    ([("a", 100), ("b", 100)], [("eng", "b", 1000)], 1, 8, 1, [1000, 2100]),
    ([], [("eng", "a", 600)], 1, 8, 1, []),
])
def test_latest_starts_is_a_pure_bound(calls, queued, workers, slots, per_target, seconds):
    found = admission.latest_starts(T0, calls, queued, "eng", workers, slots, per_target)
    assert found == [T0 + timedelta(seconds=s) for s in seconds]
    # The same question gets the same answer: nothing but its arguments is read.
    assert admission.latest_starts(T0, calls, queued, "eng", workers, slots, per_target) == found


# --- Two submissions admitted at the same time each count the other in the approval bound ----------


@pytest.mark.usefixtures("slow")
def test_two_submissions_at_once_cannot_both_pass_the_approval_bound(service, signed, monkeypatch):
    """Failed before its change: admission read the work ahead, then handed the rows to the commit
    service in a later request, so a second submission admitted between the two was never counted and both were
    admitted. The bound now runs again on the commit thread in the request that inserts the rows. Each submission of
    two 300-second calls, approved for 700 seconds, fits alone on one worker; behind the other's 600 seconds, its second
    call does not."""
    now = datetime.now(UTC).replace(microsecond=0)
    real = service.admit
    checked = threading.Event()
    go = threading.Event()

    def held(*args, **kwargs):
        if threading.current_thread().name == "first":
            checked.set()
            assert go.wait(30)
        return real(*args, **kwargs)

    monkeypatch.setattr(service, "admit", held)

    def pair(name: str) -> dict[str, Any]:
        return request(signed, [approved(f"{name}{n}.lab.test", stamp(now, 700), f"n-{name}-{n}") for n in range(2)],
                       workers=1, per_target=1)

    answers: list[dict[str, Any]] = []
    first = threading.Thread(target=lambda: answers.append(admission.submit(pair("a"), CLIENT, service, now=now)),
                             name="first")
    first.start()
    try:
        # The first has read an empty queue and passed its bound; the second is admitted before its rows go in.
        assert checked.wait(30)
        second = admission.submit(pair("b"), CLIENT, service, now=now)
        assert second["refused"] == [] and len(second["admitted"]) == 2
    finally:
        go.set()
        first.join(30)
    assert len(answers) == 1
    # Behind the second's 600 seconds, call 0 may start at 600 and fits; call 1, at 900, does not.
    assert codes(answers[0]) == ["approval_infeasible"] and answers[0]["refused"][0]["index"] == 1
    assert f"may start as late as {stamp(now, 900)}" in answers[0]["refused"][0]["reason"]
    assert [r.call_id for r in stored()] == second["admitted"]
    assert [(d["op"], d.get("reason")) for d in sched()] == [("admit", None), ("refuse", "approval_infeasible")]


# --- A chain that cannot be read is not an engagement with no evidence key -------------------------


def keystore_reads_chain(monkeypatch, fault: Exception) -> list[int]:
    """Make the chain read keystore makes to match the writer card raise `fault`, and every other read of the chain
    answer as it does; return a list that counts the reads refused."""
    real = audit.entries
    refused: list[int] = []

    def entries(engagement, *args, **kwargs):
        caller = sys._getframe(1)
        if caller.f_globals.get("__name__") == "knight.keystore" and caller.f_code.co_name == "_entries":
            refused.append(1)
            raise fault
        return real(engagement, *args, **kwargs)

    monkeypatch.setattr(audit, "entries", entries)
    return refused


@pytest.mark.parametrize(("fault", "code"), [(audit.LockTimeout("the chain's lock was held past its wait"), "transient"),
                                              (audit.AuditError("entry 3 does not hash to its successor"), "chain_broken")])
def test_a_chain_that_cannot_be_read_at_admission_is_refused_for_what_it_is(service, signed, monkeypatch, fault, code):
    """Failed before its change: records.queue_card turned every fault under the writer card into a
    RecordError, so a chain lock held past its wait, or a chain that does not verify, was refused no_evidence_key and
    named knight run --detach, which makes no key the engagement lacks. The cause is kept now: a lock timeout is
    refused `transient`, to submit again, and a chain that does not verify `chain_broken`, naming knight audit
    repair."""
    refused = keystore_reads_chain(monkeypatch, fault)
    found = admission.submit(request(signed, kf.calls(2)), CLIENT, service)
    assert refused and codes(found) == [code] and found["admitted"] == [] and stored() == []
    reason = found["refused"][0]["reason"]
    assert str(fault) in reason and "knight run --detach" not in reason and "knight evidence migrate" not in reason
    if code == "transient":
        assert "submit again" in reason
    else:
        assert f"knight audit repair {kf.ENGAGEMENT}" in reason


# --- A5: a closed marker that is a link to nowhere ------------------------------------------------------------------
# Failed first: admission's three reads asked closed_path(...).exists(), which follows a link, so a
# marker that is a link to nowhere read as an open engagement.


def test_a_closed_marker_that_is_a_link_to_nowhere_refuses_the_submission_unread_and_unrecorded(service, signed,
                                                                                                monkeypatch):
    marker = audit.closed_path(kf.ENGAGEMENT)
    paths.private_dir(marker.parent)
    asked: list[dict[str, Any]] = []
    lands: list[bool] = []
    real = scope.verify

    def spy(*args: Any, **kwargs: Any) -> dict[str, Any]:
        asked.append(kwargs)
        found = real(*args, **kwargs)
        if lands:
            # The close lands while the scope is verified, after the check that would have left it unread.
            os.symlink(marker.parent / "nowhere", marker)
        return found

    monkeypatch.setattr(scope, "verify", spy)
    handed: list[tuple[Any, ...]] = []
    refuse = service.refuse
    monkeypatch.setattr(service, "refuse", lambda *args: handed.append(args) or refuse(*args))
    os.symlink(marker.parent / "nowhere", marker)
    found = admission.submit(request(signed, kf.calls(2)), CLIENT, service)
    # engagement_refusal: refused closed.
    assert codes(found) == ["closed"] and found["admitted"] == []
    # _verify, through _closed: the scope of a closed engagement is not read.
    assert asked == []
    marker.unlink()
    lands.append(True)
    found = admission.submit(request(signed, kf.calls(2)), CLIENT, service)
    assert asked == [{"read_only": True}] and marker.is_symlink() and codes(found) == ["closed"]
    # recordable: with the scope verified, the refusal of a closed engagement is not handed to the chain.
    assert handed == []
    assert stored() == [] and sched() == []


# --- A5: a halt file that is a link to nowhere ------------------------------------------------------------------------
# T15 of the plan, at admission. Failed first: engagement_refusal asked halt_path(...).exists(), which follows a link,
# so a halt file that is a link to nowhere read as no halt.


def test_a_halt_file_that_is_a_link_to_nowhere_refuses_the_submission_halted(service, signed):
    halt = audit.halt_path(kf.ENGAGEMENT)
    paths.private_dir(halt.parent)
    os.symlink(halt.parent / "nowhere", halt)
    assert halt.is_symlink() and not halt.exists()
    found = admission.submit(request(signed, kf.calls(2)), CLIENT, service)
    assert codes(found) == ["halted"] and found["admitted"] == [] and stored() == []
    # Refused as a halt is: the refusal is recorded, and the link is left as it was.
    assert [(d["op"], d["reason"]) for d in sched()] == [("refuse", "halted")]
    assert halt.is_symlink()


def test_the_field_is_dropped_in_both_hand_kept_lists():
    # egress_proxy is set by the harness alone, for a profile that opts in to the egress proxy,
    # so run._execute drops a caller's value and the queue drops the same field. Failed before 1b.4: it was in neither.
    for lane in _call_lanes():
        dropped = _execute_drops(lane)
        assert "egress_proxy" in run.HARNESS_ONLY and "egress_proxy" in admission.HARNESS_FIELDS and "egress_proxy" in dropped, lane
        _held_to_the_queue(lane, dropped)


# The Caldera server a caldera-import call reads is the harness's to name from the signed
# scope (profile.caldera_server), never a caller's, so run._execute and the queue drop a caller's value as they drop
# mcp_server. Failed before the commit: caldera_server was in neither.
def test_a_callers_caldera_server_is_dropped_as_the_mcp_server_is():
    for lane in _call_lanes():
        dropped = _execute_drops(lane)
        for field in ("mcp_server", "caldera_server"):
            assert field in run.HARNESS_ONLY and field in admission.HARNESS_FIELDS and field in dropped, lane


# A cloud-audit call's queue row keys its per-host slot, its dedup key and the document
# the scheduler reads by the host the scope lists for its subject, never the target its caller made up. Failed before
# admission applied run.cloud_target: each made-up target had a slot of its own, so knightd ran them side by side.
def admit_cloud_subjects(tmp_path, monkeypatch, *listed: str) -> None:
    """An administrator's file listing `listed` under [internal] cloud_subjects, standing in for a root-owned one,
    as tests/test_ranges.py's fixture stands one in."""
    folder = tmp_path / "etc-knight"
    folder.mkdir(mode=0o755, exist_ok=True)
    path = folder / "knight.toml"
    path.write_text("[internal]\ncloud_subjects = [" + ", ".join(f'"{e}"' for e in listed) + "]\n")
    monkeypatch.setattr(passkey, "admin_path", lambda: path)
    monkeypatch.setattr(passkey, "ROOT_UID", os.getuid())


def test_a_cloud_audit_rows_document_alias_and_dedup_name_its_subjects_host(service, tmp_path, monkeypatch):
    admit_cloud_subjects(tmp_path, monkeypatch, "github:example-org")
    doc = yaml.safe_load(kf.EXAMPLE.read_text())
    doc["scope"]["accounts"] = [{"id": "gh-reader", "provider": "github", "role": "reader", "credential_ref": "gh-reader-key",
                                 "credential_kind": "cloud_token"}]
    doc["scope"]["cloud_subjects"] = [{"provider": "github", "id": "example-org", "host": "api.github.com", "account": "gh-reader"}]
    path = tmp_path / "cloud.yaml"
    path.write_text(yaml.safe_dump(doc))
    private, public = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    # The administrator's file makes the passkey settings other than the default, so an ordinary verify records them
    # before knightd's read-only one reads them.
    scope.verify(path, public)
    kf.evidence_key(path, public)
    cloud = {"engagement": kf.ENGAGEMENT, "lane": "cloud-audit", "tool": "prowler", "subject_kind": "cloud_subject", "subject": "example-org"}
    # A cloud-audit call as docs/scope.md writes it, with no target, is admitted too.
    batch = [dict(cloud, run_id="r1", target="made-up-1.example.com"), dict(cloud, run_id="r2", target="made-up-2.example.com"),
             dict(cloud, run_id="r3")]
    found = admission.submit({"scope": str(path), "pub": str(public), "calls": batch}, CLIENT, service)
    assert found["refused"] == [] and len(found["admitted"]) == 3
    rows = {r.call_id: r for r in stored()}
    got = [rows[i] for i in found["admitted"]]
    card = records.queue_card(kf.ENGAGEMENT)
    assert [(opened(row)["target"], opened(row)["cloud_account"]) for row in got] == [("api.github.com", "gh-reader")] * 3
    assert {row.target_alias for row in got} == {records.queue_alias(card, "api.github.com")}
    # The dedup key is that of the call with the subject's host, whatever target its caller made up.
    for row, sent in zip(got, batch, strict=True):
        assert row.dedup_key == records.queue_dedup(card, admission.dedup_identity(dict(sent, target="api.github.com", cloud_account="gh-reader")))
