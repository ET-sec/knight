"""SARIF export: the report model `report.build` makes from the audit chain becomes a SARIF 2.1.0 document that holds
metadata and hashes only.

The engagements are built with the helpers of tests/test_findings.py and tests/test_report.py, the way the run loop and
`knight verify` write records and chain entries, so what each test exercises is the SARIF writer. The writer is
imported inside each test, so a missing module fails each test on its own rather than the collection."""

import ast
import copy
import hashlib
import importlib
import json
import os
import re
from pathlib import Path
from urllib.parse import urlsplit

import pytest
import sealed
import yaml

from knight import audit, findings, loot, parse, report, run, scope
from knight.verify import web
from test_findings import APPROVED, ENGAGEMENT, SCAN, VERIFIER, ZAP_JUICE_SHOP, csp_at_root, last_call, replay, request_of, scan, verdict
from test_report import (EXAMPLE, HOSTILE, NOTES, at_ledgerline, keys, mcp_scan_through_the_run_loop, refused_call,  # noqa: F401 - fixtures
                         scan_session_values, server_words, signed, verified_csp)
from test_run import home, verified  # noqa: F401 - fixtures
from test_verifier import ACTIVE_REPORT
from test_zap import CANARIES

ROOT = Path(__file__).resolve().parents[1]
RULE = re.compile(r"knight/web/zap_baseline/[0-9]+")
COVERAGE_RULE = re.compile(r"knight/coverage/[a-z_]+")
SHA = re.compile(r"[0-9a-f]{64}")
HELD = "{loot:cookie:L-0123456789ab}"
# The official SARIF 2.1.0 schema (errata 01) and its license, vendored unmodified; LICENSE.txt names the source.
SCHEMA = ROOT / "tests" / "fixtures" / "sarif" / "sarif-schema-2.1.0.json"
SCHEMA_LICENSE = ROOT / "tests" / "fixtures" / "sarif" / "LICENSE.txt"
SCHEMA_SHA256 = "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e"


def sarif():
    return importlib.import_module("knight.sarif")


def validator():
    """A JSON Schema draft 4 validator over the vendored schema. jsonschema is a dev requirement; without it the test
    skips, and under CI it fails, so CI can never pass by skipping the check."""
    try:
        import jsonschema
    except ImportError:
        message = "jsonschema is not installed: install the dev requirements, pip install --require-hashes -r requirements-dev.txt"
        if os.environ.get("CI"):
            pytest.fail(message)
        pytest.skip(message)
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    jsonschema.Draft4Validator.check_schema(schema)
    return jsonschema.Draft4Validator(schema, format_checker=jsonschema.Draft4Validator.FORMAT_CHECKER)


def model_of(signed, at=None, engagement=ENGAGEMENT):
    return report.build(engagement, scope.verify(*signed), at, report.load_notes(NOTES))


def document(signed, at=None, engagement=ENGAGEMENT):
    """The SARIF document for the full model at `at` (the head when None)."""
    return sarif().document(model_of(signed, at, engagement), scope.verify(*signed))


def results(doc):
    (one,) = doc["runs"]
    return one["results"]


def finding_results(doc):
    return [r for r in results(doc) if RULE.fullmatch(r["ruleId"])]


def coverage_results(doc):
    return [r for r in results(doc) if COVERAGE_RULE.fullmatch(r["ruleId"])]


def of(doc, finding):
    """The one result whose primary fingerprint is the finding's."""
    primary = sarif().fingerprints(finding)["primary"]
    (r,) = [r for r in results(doc) if r["partialFingerprints"]["knight/primary/v1"] == primary]
    return r


def ftp_finding():
    (ftp,) = [g for g in findings.collect(ENGAGEMENT) if g["standards"]["zap_plugin_id"] == 10038 and g["location"]["path"] == "/ftp"]
    return ftp


def mixed():
    """One verified finding (CSP at /), one candidate an inconclusive verdict left (CSP at /ftp), and one refused call to
    a target the scope does not name, whose reasons carry the approved address, a path and a loot handle."""
    f, rep, v = verified_csp()
    ftp = ftp_finding()
    rep2 = replay(ftp, "mixed.jsonl", run_id="v2")
    v2 = verdict("finding_replay_inconclusive", ftp, rep2)
    refused = refused_call(target="offscope.lab.test", run_id="off",
                           reasons=('target "offscope.lab.test" is not in scope', f"JUICE-SHOP.LAB.TEST at {APPROVED} asked for /rest/user/login with {HELD}"))
    return f, rep, v, ftp, rep2, v2, refused


def hostile_scan():
    """A ZAP baseline whose Cross-Domain Misconfiguration alert at / carries hostile title, evidence and attack text."""
    hostile = json.loads(HOSTILE.read_text())
    raw = ZAP_JUICE_SHOP.read_bytes()
    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, raw)
    alerts = [{"target": SCAN["target"], **a} for a in parse.zap_json_v1(raw)]
    (cors,) = [a for a in alerts if a["plugin_id"] == 10098 and a["path"] == "/"]
    cors.update(hostile)
    run.write_record(run.Result("done", {**SCAN, "resolved_address": APPROVED}, evidence_sha256=ev, alerts=alerts), {"origin": {"scheme": "http", "port": 3000}})
    (f,) = [g for g in findings.collect(ENGAGEMENT) if g["standards"]["zap_plugin_id"] == 10098 and g["location"]["path"] == "/"]
    assert f["title"] == hostile["alert"] and f["evidence_excerpt"] == hostile["evidence"] and f["attack"] == hostile["attack"]
    return f, hostile


def test_a_verified_finding_is_one_fail_result_at_a_level_by_severity(home, signed):
    f, rep, v = verified_csp()
    doc = document(signed)
    fails = [r for r in results(doc) if r["kind"] == "fail"]
    assert len(fails) == 1
    (r,) = fails
    assert r is of(doc, f)
    assert r["ruleId"] == "knight/web/zap_baseline/10038"
    # ZAP's risk for the CSP rule is medium, which SARIF reads as a warning.
    assert f["severity"]["risk"] == "medium" and r["level"] == "warning"
    # Every risk the finding schema allows has a level, and each level is one SARIF defines.
    enum = json.loads((ROOT / "config/schemas" / "finding.schema.json").read_text())["$defs"]["severity_web"]["properties"]["risk"]["enum"]
    assert set(sarif().LEVELS) == set(enum)
    assert set(sarif().LEVELS.values()) <= {"none", "note", "warning", "error"}
    assert sarif().LEVELS["high"] == "error" and sarif().LEVELS["low"] == "note"
    # The properties hold the record and evidence hashes the finding and its verdict rest on, and the verdict result.
    props = r["properties"]
    assert set(props) == {"record_sha256", "evidence_sha256", "verdict_result"}
    assert props["verdict_result"] == "reproduced"
    assert f["sources"][0]["record_sha256"] in props["record_sha256"] and v["data"]["record_sha256"] in props["record_sha256"]
    assert f["sources"][0]["evidence_sha256"] in props["evidence_sha256"] and rep["data"]["evidence_sha256"] in props["evidence_sha256"]
    assert all(SHA.fullmatch(h) for h in props["record_sha256"] + props["evidence_sha256"])
    # The candidates no verdict reached are left out: only the verified finding is a finding result.
    assert finding_results(doc) == [r]


def test_a_finding_that_came_back_refuses_no_document(home, signed, tmp_path):
    # Failed before the fix: the retest's entry was no verdict here, so the whole document was refused, for good.
    from test_findings import by_id, fixed_then_back

    f, _rep, back = fixed_then_back(tmp_path)
    assert by_id(f["id"])["status"] == "verified"
    doc = document(signed)
    # ZAP's active scan reported it, so it is counted beside the baseline's findings, as before it was shown fixed.
    assert finding_results(doc) == [] and [r["kind"] for r in results(doc) if r["ruleId"] == f"knight/coverage/{sarif().OTHER_SOURCE}"] == ["open"]
    # No rule of the baseline reads a body, so none of its findings is shown fixed today. One that were would say the same.
    csp, _replayed, verified_by = verified_csp()
    one = sarif()._finding_result(scope.verify(*signed), csp, "fail", {**verified_by, "kind": back["kind"]})
    assert one["properties"]["verdict_result"] == "reproduced"


def test_a_finding_called_fixed_and_not_shown_fixed_is_an_open_result(home, signed, monkeypatch, tmp_path):
    # A code scanning view closes an alert that is missing from the next file as fixed. SARIF names no rule for a
    # finding of ZAP's active scan, so this one is in the count of those it left out. Failed before: nothing in the file said it.
    from test_report import older_fixed

    older_fixed(monkeypatch, tmp_path)
    (left,) = [r for r in results(document(signed)) if r["ruleId"] == "knight/coverage/other_source"]
    assert left["kind"] == "open" and left["properties"] == {"findings_left_out": 1}


def test_a_verified_finding_whose_replies_settle_nothing_today_says_so_in_its_message(home, signed, monkeypatch, tmp_path):
    # The report said it beside the finding, and a dashboard that reads this file was told it was verified. Failed before.
    from knight import report
    from test_report import old_verdict

    monkeypatch.setattr(sarif(), "exported", lambda f: True)
    old_verdict(monkeypatch, tmp_path, "finding_replayed")
    (got,) = finding_results(document(signed))
    assert got["kind"] == "fail" and got["message"]["text"].endswith("by replaying it with a second tool." + report.DOUBTFUL["verified"])
    twelve = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES), renderer="knight.report/12")
    (was,) = finding_results(sarif().document(twelve, scope.verify(*signed)))
    assert was["message"]["text"].endswith("by replaying it with a second tool.") and {**was, "message": None, "ruleIndex": None} == {**got, "message": None, "ruleIndex": None}


def test_a_finding_a_later_retest_shows_fixed_is_no_open_result(home, signed, monkeypatch, tmp_path):
    # The way out of the mark. Passed before this commit too, when nothing was marked.
    from test_report import older_fixed, retest_again

    retest_again(older_fixed(monkeypatch, tmp_path)[0])
    assert [r for r in results(document(signed)) if r["ruleId"] == "knight/coverage/other_source"] == []


def test_an_exported_finding_not_shown_fixed_keeps_its_own_rule_and_place(home, signed, monkeypatch, tmp_path):
    from test_report import older_fixed

    # As above, with the finding's rule taken for one SARIF names.
    monkeypatch.setattr(sarif(), "exported", lambda f: True)
    f, _e = older_fixed(monkeypatch, tmp_path)
    (got,) = finding_results(document(signed))
    assert (got["kind"], got["level"], got["ruleId"]) == ("open", "none", sarif().rule_id(f))
    assert got["message"]["text"].endswith("A retest called it fixed on replies that do not settle it today, so it is not shown fixed.")
    assert got["properties"]["verdict_result"] == "not_shown_fixed"
    assert got["partialFingerprints"][sarif().PRIMARY] == sarif().fingerprints(f)["primary"]


def test_an_inconclusive_candidate_is_an_open_result(home, signed):
    f, _rep, _v, ftp, rep2, v2, _refused = mixed()
    # A third finding the verifier dropped is left out of SARIF.
    (other,) = [g for g in findings.collect(ENGAGEMENT) if g["standards"]["zap_plugin_id"] == 10098 and g["location"]["path"] == "/"]
    verdict("finding_dropped", other, replay(other, "10098-negative.jsonl", run_id="v3"))
    assert {g["id"]: g["status"] for g in findings.collect(ENGAGEMENT)}[other["id"]] == "dropped"
    assert {g["id"]: g["status"] for g in findings.collect(ENGAGEMENT)}[ftp["id"]] == "candidate"
    doc = document(signed)
    r = of(doc, ftp)
    assert r["kind"] == "open" and r["level"] == "none"
    assert r["ruleId"] == "knight/web/zap_baseline/10038"
    assert r["properties"]["verdict_result"] == "inconclusive"
    assert v2["data"]["record_sha256"] in r["properties"]["record_sha256"]
    assert rep2["data"]["evidence_sha256"] in r["properties"]["evidence_sha256"]
    assert [x["kind"] for x in finding_results(doc)] == ["fail", "open"]
    assert of(doc, f)["kind"] == "fail"
    primaries = {x["partialFingerprints"]["knight/primary/v1"] for x in results(doc)}
    assert sarif().fingerprints(other)["primary"] not in primaries


def test_a_crawl_its_target_refused_is_a_coverage_result_that_names_the_target(home, signed):
    # Without a row of its own the line would be a general one that names no place, so two sites that refuse
    # everything would share one fingerprint.
    from test_report import crawled

    entry = crawled("c1", [("/", 403)])
    doc = document(signed)
    (r,) = [x for x in coverage_results(doc) if x["ruleId"] == "knight/coverage/target_refused"]
    assert (r["kind"], r["level"]) == ("open", "none")
    assert r["locations"] == [{"logicalLocations": [{"fullyQualifiedName": "juice-shop.lab.test", "kind": "resource"}]}]
    assert r["message"]["text"] == sarif().COVERAGE_TEXT["target_refused"]
    assert r["properties"]["chain_entries"] == [{"seq": entry["seq"], "hash": entry["hash"]}]
    assert "knight/coverage/not_tested" not in {x["ruleId"] for x in results(doc)}


def test_the_coverage_gaps_become_coverage_results_from_chain_entries(home, signed):
    # No call finished on the scope's one target: it and the refused call are open coverage results that name it.
    refused = refused_call()
    doc = document(signed)
    cover = coverage_results(doc)
    opened = [r for r in cover if r["kind"] == "open"]
    assert [r["ruleId"] for r in opened] == ["knight/coverage/target_not_finished", "knight/coverage/refused"]
    for r in opened:
        assert r["level"] == "none"
        assert r["properties"]["chain_entries"] == [{"seq": refused["seq"], "hash": refused["hash"]}]
        (loc,) = r["locations"]
        assert loc["logicalLocations"] == [{"fullyQualifiedName": "juice-shop.lab.test", "kind": "resource"}]
    assert refused["data"]["record_sha256"] in opened[1]["properties"]["sha256"]
    # The by-design table is one not-applicable result per row, from Knight's fixed table and its hash.
    design = [r for r in cover if r["kind"] == "notApplicable"]
    # The table of the default renderer, the one the model was built with (knight.report/7, which prints the table of knight.report/6).
    rows, sha = report.by_design(report.RENDERER)
    assert [r["ruleId"] for r in design] == ["knight/coverage/by_design"] * len(rows)
    for r, (area, reason) in zip(design, rows, strict=True):
        assert r["message"]["text"] == f"Not tested by design: {area}: {reason}"
        assert r["properties"] == {"by_design_sha256": sha}
        assert "locations" not in r
    # The tester's own rows are prose from the notes, never a chain entry, so none becomes a result.
    row = yaml.safe_load(NOTES.read_text())["not_tested"][0]
    assert row["reason"] not in json.dumps(doc) and f'"{row["area"]}' not in json.dumps(doc)

    # On the mixed engagement every open coverage result rests on the entries the model's section 7 claim names.
    f, *_rest, off = mixed()
    model = model_of(signed)
    (seven,) = [s for s in model.sections if s.number == 7]
    claims = [line.claim for line in seven.lines if line.style == "fact"]
    doc = sarif().document(model, scope.verify(*signed))
    opened = [r for r in coverage_results(doc) if r["kind"] == "open"]
    assert len(opened) == len(claims) and claims
    chain = {e["seq"]: e["hash"] for e in audit.entries(ENGAGEMENT)}
    for r, claim in zip(opened, claims, strict=True):
        entries = r["properties"]["chain_entries"]
        assert [(e["seq"], e["hash"]) for e in entries] == list(claim.entries)
        assert all(chain[e["seq"]] == e["hash"] for e in entries)
        assert r["properties"]["sha256"] == list(claim.sha256)
    (refusal,) = [r for r in opened if r["properties"]["chain_entries"] == [{"seq": off["seq"], "hash": off["hash"]}]]
    # The refused target is one the scope does not name, so the result names no place.
    assert refusal["ruleId"] == "knight/coverage/refused" and "locations" not in refusal
    assert [r["kind"] for r in finding_results(doc)] == ["fail", "open"] and of(doc, f)["kind"] == "fail"


def test_sarif_reads_the_by_design_table_of_the_models_renderer(home, signed):
    # knight.report/6 prints two more by-design rows than /5. The document gives one not-applicable result
    # per row of the table the model's own renderer printed, with that table's hash: /6's seven rows, /5's five, and the
    # table /1 to /4 printed for a model of one of them.
    scan()
    for renderer in ("knight.report/3", "knight.report/5", "knight.report/6", "knight.report/7", "knight.report/8", "knight.report/9", "knight.report/10",
                     "knight.report/11", "knight.report/12", "knight.report/13", "knight.report/14", "knight.report/15", "knight.report/16", "knight.report/17", "knight.report/18", "knight.report/19", "knight.report/20"):
        model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES), renderer=renderer)
        rows, sha = report.by_design(renderer)
        design = [r for r in coverage_results(sarif().document(model, scope.verify(*signed))) if r["kind"] == "notApplicable"]
        assert [r["message"]["text"] for r in design] == [f"Not tested by design: {area}: {reason}" for area, reason in rows], renderer
        assert all(r["properties"] == {"by_design_sha256": sha} for r in design), renderer
    assert len(report.by_design("knight.report/6")[0]) == len(report.BY_DESIGN) + 2
    assert report.by_design("knight.report/7") == report.by_design("knight.report/8") == report.by_design("knight.report/9") == report.by_design("knight.report/10") == report.by_design("knight.report/11") == report.by_design("knight.report/6") != report.by_design("knight.report/12") == report.by_design("knight.report/14") == report.by_design("knight.report/16") == report.by_design("knight.report/15") == report.by_design("knight.report/17")


def coverage_prints(signed, rule="knight/coverage/refused"):
    """The fingerprints of each coverage result of `rule` in the document at the head, by the first chain entry it rests on."""
    return {r["properties"]["chain_entries"][0]["seq"]: r["partialFingerprints"] for r in coverage_results(document(signed)) if r["ruleId"] == rule}


def coded_call(run_id, reasons, reason_code, status="refused", failure_class=None):
    """A call the run loop recorded with `status`, its fixed reasons and the code beside them, on the scope's target."""
    call = {"engagement": ENGAGEMENT, "run_id": run_id, "lane": "web", "tool": "zap", "profile": "baseline", "target": "juice-shop.lab.test"}
    sealed.key(ENGAGEMENT)
    run.write_record(run.Result(status, call, reasons=list(reasons), failure_class=failure_class, reason_code=reason_code), {})
    return last_call()


def test_a_coverage_fingerprint_holds_fixed_identifiers_and_no_free_text(home, signed):
    # The primary fingerprint of a coverage result held the SHA-256 of its reasons and of the raw
    # target, and a plain SHA-256 of free text is reversed by guessing: an address in a refusal's reasons was found from
    # a /16 in under a second. The primary is now made of fixed identifiers only: the rule, the scope entry that covers
    # the place ("unnamed" when none does), the status text without a chain entry number, the lane, tool and profile,
    # the failure class and the reason codes. Two gaps that differ only in reason text, or in a target the scope does
    # not name, share it.
    first = refused_call(reasons=("the gate refused 169.254.169.254",), run_id="r1")
    second = refused_call(reasons=("the gate refused 169.254.0.1",), run_id="r2")
    away = refused_call(target="offscope.lab.test", reasons=("not in scope",), run_id="r3")
    other = refused_call(target="203.0.113.9", reasons=("not in scope",), run_id="r4")
    prints = coverage_prints(signed)
    assert set(prints) == {first["seq"], second["seq"], away["seq"], other["seq"]}
    assert all(SHA.fullmatch(p) for fp in prints.values() for p in fp.values())
    # Only the address inside the reasons changes: the same primary.
    assert prints[first["seq"]] == prints[second["seq"]]
    # Only the target the scope does not name changes: the same primary, and the result names no place.
    assert prints[away["seq"]] == prints[other["seq"]]
    # The scope entry still tells the two pairs apart, as the class fingerprint does.
    assert prints[first["seq"]]["knight/primary/v1"] != prints[away["seq"]]["knight/primary/v1"]
    assert prints[first["seq"]]["knight/class/v1"] != prints[away["seq"]]["knight/class/v1"]
    # The same line twice gives the same fingerprints, and a later call with the same reasons joins the line and keeps them.
    assert coverage_prints(signed) == prints
    refused_call(reasons=("the gate refused 169.254.169.254",), run_id="r5")
    assert coverage_prints(signed)[first["seq"]] == prints[first["seq"]]
    base = prints[first["seq"]]["knight/primary/v1"]
    # Another failure class, reason code, lane, tool or profile on the same target with the same reasons is another gap.
    others = {
        "class": refused_call(reasons=("the gate refused 169.254.169.254",), run_id="r6", failure_class="target_caused"),
        "reason_code": coded_call("r7", ("the gate refused 169.254.169.254 again",), "foreign_addresses"),
        "lane": refused_call(reasons=("the gate refused 169.254.169.254",), run_id="r8", lane="scout"),
        "tool": refused_call(reasons=("the gate refused 169.254.169.254",), run_id="r9", tool="nuclei"),
        "profile": refused_call(reasons=("the gate refused 169.254.169.254",), run_id="r10", profile="full"),
    }
    now = coverage_prints(signed)
    moved = {name: now[e["seq"]]["knight/primary/v1"] for name, e in others.items()}
    assert base not in moved.values() and len(set(moved.values())) == len(moved), moved
    # A second reason code on its own line is another gap too.
    coded = coded_call("r11", ("the gate refused 169.254.169.254 once more",), "parser_refused")
    assert coverage_prints(signed)[coded["seq"]]["knight/primary/v1"] not in {base, *moved.values()}
    # No reason text, address or off-scope target reaches the document, as text or as a hash of it.
    doc = document(signed)
    text = json.dumps(doc)
    for word in ("169.254", "not in scope", "offscope.lab.test", "203.0.113.9", "the gate refused"):
        assert word not in text, word
    for e in (first, second, away, other):
        for value in (*e["data"]["reasons"], e["data"]["target"], "; ".join(e["data"]["reasons"])):
            assert hashlib.sha256(value.encode()).hexdigest() not in text, value


def test_the_planner_skip_and_osint_status_fingerprints(home, signed):
    # A planner line's text names the chain entry of its plan, which moves per run, so the same
    # skip in a later plan keeps its primary; two unfinished OSINT queries that differ only in status are two gaps.
    def skip(why):
        return audit.append(ENGAGEMENT, "plan", {"skipped": [{"entry": "juice-shop.lab.test", "why": why}]})

    skip("the crawl of http port 3000 failed 2 times")
    first = coverage_results(document(signed))
    skip("the crawl of http port 3000 failed 2 times")
    second = coverage_results(document(signed))
    (a,) = [r for r in first if r["ruleId"] == "knight/coverage/planner_skipped"]
    (b,) = [r for r in second if r["ruleId"] == "knight/coverage/planner_skipped"]
    assert a["properties"]["chain_entries"] != b["properties"]["chain_entries"]
    assert a["partialFingerprints"] == b["partialFingerprints"]
    query = {"source": "crtsh", "subject_kind": "domain", "subject": "example.com", "reasons": ["the source did not answer"], "failure_class": "tool"}
    failed = audit.append(ENGAGEMENT, "osint_query", {**query, "status": "failed"})
    halted = audit.append(ENGAGEMENT, "osint_query", {**query, "status": "halted"})
    prints = coverage_prints(signed, "knight/coverage/osint_unfinished")
    assert set(prints) == {failed["seq"], halted["seq"]}
    assert prints[failed["seq"]]["knight/primary/v1"] != prints[halted["seq"]]["knight/primary/v1"]
    assert prints[failed["seq"]]["knight/class/v1"] == prints[halted["seq"]]["knight/class/v1"]


def hostile_mix(signed):
    """A verified finding whose scan carried hostile text, an inconclusive candidate, session values, a refused call whose
    reasons carry the approved address, a path and a loot handle, and a stopped lane on a decoy. Returns the verified
    finding, every finding the chain holds, and the document."""
    cors, hostile = hostile_scan()
    rep = replay(cors, "10098-positive.jsonl")
    verdict("finding_replayed", cors, rep)
    csp = csp_at_root()
    verdict("finding_replay_inconclusive", csp, replay(csp, "mixed.jsonl", run_id="v2"))
    scan_session_values()
    refused_call(target="offscope.lab.test", run_id="off",
                 reasons=('target "offscope.lab.test" is not in scope', f"JUICE-SHOP.LAB.TEST at {APPROVED} asked for /rest/user/login with {HELD}"))
    audit.append(ENGAGEMENT, "lane_stopped", {"lane": "web", "call": 2, "run_id": "z1", "target": "decoy.lab.test",
                                              "reasons": ["decoy.lab.test is a flagged decoy"], "containers_killed": [], "kill_error": None})
    found = findings.collect(ENGAGEMENT)
    assert {g["id"]: g["status"] for g in found}[cors["id"]] == "verified"
    return cors, found, document(signed)


def metadata_only(doc, found, named):
    """The redaction check: the document holds no scanner text of any finding in `found`, no secret, loot handle, address,
    path or host the scope did not name, no free text from the chain, and each place it names is one of the scope's
    targets `named`. Raises AssertionError on the first breach."""
    text = json.dumps(doc)
    # No scanner text: no title, evidence excerpt or attack of any finding, hostile or not.
    for g in found:
        for field in ("title", "evidence_excerpt", "attack"):
            value = g.get(field)
            if isinstance(value, str) and len(value) >= 4:
                assert value not in text and json.dumps(value)[1:-1] not in text, (g["id"], field)
    for word in ("evil.example", "javascript", "<script", "onerror", "fence", "Access-Control-Allow-Origin"):
        assert word not in text, word
    # No secret, loot handle, address, path or host the scope did not name, and no free text from the chain.
    for word in (*CANARIES, "{loot:", "L-0123456789ab", "jsessionid", APPROVED, "offscope.lab.test", "decoy.lab.test", "/rest/user/login",
                 "not in scope", "refused for the test", "example.com", "lab-001"):
        assert word.lower() not in text.lower(), word
    # Every place a result names is the scope's target and a path, with no query. Each character of the URI is one RFC 3986
    # lets a path carry unencoded (sarif.URI_SAFE), or a bracket around an IPv6 literal host, and each percent sign starts
    # an encoded octet.
    for r in results(doc):
        for loc in r.get("locations", []):
            if "physicalLocation" in loc:
                raw = loc["physicalLocation"]["artifactLocation"]["uri"]
                uri = urlsplit(raw)
                assert uri.hostname in named and not uri.query and not uri.fragment and uri.path.startswith("/")
                brackets = {"[", "]"} if uri.netloc.startswith("[") else set()
                assert set(raw) <= sarif().URI_SAFE | brackets, raw
                assert not re.search(r"%(?![0-9A-F]{2})", raw), raw
            for logical in loc.get("logicalLocations", []):
                assert logical["fullyQualifiedName"] in named
    # A finding result's properties are the hashes and the verdict result, nothing else.
    for r in finding_results(doc):
        assert set(r["properties"]) == {"record_sha256", "evidence_sha256", "verdict_result"}
        assert set(r) <= {"ruleId", "ruleIndex", "kind", "level", "message", "locations", "partialFingerprints", "taxa", "properties"}


def test_a_result_carries_no_evidence_body_secret_or_address_beyond_the_scope_target(home, signed):
    cors, found, doc = hostile_mix(signed)
    assert [r["kind"] for r in finding_results(doc)] == ["fail", "open"]
    metadata_only(doc, found, scope.verify(*signed)["targets"])
    assert of(doc, cors)["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "http://juice-shop.lab.test:3000/"


def odd_path_scan(paths):
    """A ZAP baseline whose CSP alerts move from each path `paths` keys to the path it maps to; the candidates they make, in order."""
    raw = ZAP_JUICE_SHOP.read_bytes()
    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, raw)
    alerts = [{"target": SCAN["target"], **a} for a in parse.zap_json_v1(raw)]
    for was, now in paths.items():
        (moved,) = [a for a in alerts if a["plugin_id"] == 10038 and a["path"] == was]
        moved["path"] = now
    run.write_record(run.Result("done", {**SCAN, "resolved_address": APPROVED}, evidence_sha256=ev, alerts=alerts), {"origin": {"scheme": "http", "port": 3000}})
    found = {g["location"]["path"]: g for g in findings.collect(ENGAGEMENT) if g["standards"]["zap_plugin_id"] == 10038}
    return [found[now] for now in paths.values()]


def not_resent(f, why):
    """The inconclusive verdict knight verify records with no replay entry, for a finding it will not resend."""
    return audit.append(ENGAGEMENT, "finding_replay_inconclusive", {
        "finding": f["id"], "replay_entry": None, "run_id": None, "record": None, "record_sha256": None, "evidence_sha256": None,
        "request": request_of(f), "criteria": web.judge(f, []).criteria, "met": [], "result": "inconclusive",
        "reason": why, "table_sha256": web.table().sha256, "by": dict(VERIFIER)})


def test_a_location_path_stops_before_a_query_fragment_path_parameter_or_loot_handle(home, signed):
    # No fixture reached the path redaction. ZAP's parser percent-encodes a space and a non-ASCII
    # character and keeps a path parameter and a query.
    encoded = parse._zap_location("http://juice-shop.lab.test:3000/café menu/a;jsessionid=abc/b?q=1", "test")["path"]
    assert encoded == "/caf%C3%A9%20menu/a;jsessionid=abc/b?q=1"
    # One path in that form also holds a loot handle, a query, a fragment and a path parameter after it; another a path
    # parameter first. The order keeps the scrubber off both paths: a handle's text followed by `;name=value` reads to it
    # as a cookie header, so the parameter value here stays shorter than a secret.
    held, param = f"/caf%C3%A9%20menu/{HELD}/a?q=1#f;jsessionid=abc", "/ftp/a;jsessionid=abc/b?q=1#f"
    f, g = odd_path_scan({"/ftp/eastere.gg": held, "/ftp/coupons_2013.md.bak": param})
    # Knight will not resend a secret, so knight verify records an inconclusive verdict with no replay entry: an open result.
    not_resent(f, f"the finding holds a secret in its path, {held}")
    not_resent(g, f"the replay call was halted, at {param}")
    doc = document(signed)
    uris = {x["location"]["path"]: of(doc, x)["locations"] for x in (f, g)}
    assert uris == {held: [{"physicalLocation": {"artifactLocation": {"uri": "http://juice-shop.lab.test:3000/caf%C3%A9%20menu/"}}}],
                    param: [{"physicalLocation": {"artifactLocation": {"uri": "http://juice-shop.lab.test:3000/ftp/a"}}}]}
    assert [of(doc, x)["kind"] for x in (f, g)] == ["open", "open"]
    metadata_only(doc, findings.collect(ENGAGEMENT), scope.verify(*signed)["targets"])
    for word in ("q=1", "#f", "%7B", "loot"):
        assert word not in json.dumps(doc), word
    # B2: the redaction check refuses a URI that holds a character RFC 3986 does not let a path carry unencoded, or a
    # percent sign that starts no encoded octet, though such a URI names the scope's target with no query.
    for bad in ("/a b", "/{x}", "/café", "/a%2", "/a%zz"):
        broken = copy.deepcopy(doc)
        of(broken, g)["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] = f"http://juice-shop.lab.test:3000{bad}"
        with pytest.raises(AssertionError):
            metadata_only(broken, findings.collect(ENGAGEMENT), scope.verify(*signed)["targets"])


@pytest.mark.parametrize(("path", "shown"), [
    ("/a b/c", "/a%20b/c"),
    ("/café/x", "/caf%C3%A9/x"),
    ("/x/y?q=1/z", "/x/y"),
    ("/x/y#f/z", "/x/y"),
    ("/x/y;jsessionid=abc/z", "/x/y"),
    (f"/x/{HELD}/z", "/x/"),
    (f"/x{HELD}", "/"),
    ("/a%2Fb/c", "/a%2Fb/c"),
    ("/a%zz", "/a%25zz"),
    ("/a%2", "/a%252"),
    ("/a%", "/a%25"),
    ("/a%2fb", "/a%2Fb"),
    ("/a[0]/b", "/a%5B0%5D/b"),
    ("/a\"<b>`{c}|d\\e^", "/a%22%3Cb%3E%60%7Bc%7D%7Cd%5Ce%5E"),
    ("x", "/x"),
])
def test_each_path_stop_and_each_unsafe_character(path, shown):
    # Each cut on its own, and the encoding of a character a finding schema forbids, as a second line behind it. A percent
    # sign that starts an encoded octet stays, its hex digits upper case, so the octet is never encoded twice; any other
    # percent sign is encoded. A square bracket is a delimiter RFC 3986 keeps out of a path, so it is encoded too.
    assert sarif()._path(path) == shown
    assert set(shown) <= sarif().URI_SAFE
    assert not re.search(r"%(?![0-9A-F]{2})", shown)


def test_the_primary_fingerprint_is_stable_across_runs_and_engagements(home, tmp_path, keys, signed):
    f, *_rest = mixed()
    first = document(signed)
    head = audit.entries(ENGAGEMENT)[-1]["seq"]
    # The same model gives the same document, byte for byte.
    assert json.dumps(document(signed, head), sort_keys=True) == json.dumps(first, sort_keys=True)
    # A later scan gives the verified finding one more source; its fingerprints stay the same.
    from test_findings import by_id

    scan("z2")
    later = document(signed)
    assert len(by_id(f["id"])["sources"]) == 2 and by_id(f["id"])["status"] == "verified"
    assert of(later, f)["partialFingerprints"] == of(first, f)["partialFingerprints"]
    prints = of(first, f)["partialFingerprints"]
    assert set(prints) == {"knight/primary/v1", "knight/class/v1"} and all(SHA.fullmatch(p) for p in prints.values())
    # The same weakness at the same place in another engagement has another finding id and the same fingerprints.
    other = tmp_path / "scope-2.yaml"
    data = yaml.safe_load(EXAMPLE.read_text())
    data["scope"]["engagement"] = "lab-002"
    other.write_text(yaml.safe_dump(data))
    scope.sign(other, keys[0])
    scan_session_values(engagement="lab-001")
    scan_session_values(engagement="lab-002")
    mine = {(g["standards"]["zap_plugin_id"], g["location"]["path"], g["location"]["param"]): g for g in findings.collect("lab-001")}
    theirs = {(g["standards"]["zap_plugin_id"], g["location"]["path"], g["location"]["param"]): g for g in findings.collect("lab-002")}
    shared = set(mine) & set(theirs)
    assert shared
    for place in shared:
        assert mine[place]["id"] != theirs[place]["id"]
        assert sarif().fingerprints(mine[place]) == sarif().fingerprints(theirs[place])
    # The primary fingerprint holds the parameter name; the class fingerprint leaves it out, for grouping.
    moved = {**f, "location": {**f["location"], "param": "q"}}
    assert sarif().fingerprints(moved)["primary"] != sarif().fingerprints(f)["primary"]
    assert sarif().fingerprints(moved)["class"] == sarif().fingerprints(f)["class"]
    # Another place gives another primary fingerprint.
    assert sarif().fingerprints(ftp_finding())["primary"] != sarif().fingerprints(f)["primary"]


def test_each_fingerprint_input_moves_the_fingerprint_it_should(home):
    # The primary fingerprint is the rule, the alert reference and the place with its parameter; the
    # class fingerprint is the rule and the place without the parameter. No text a target wrote moves either.
    scan()
    f = csp_at_root()
    base = sarif().fingerprints(f)

    def moved(**change):
        g = copy.deepcopy(f)
        for key, value in change.items():
            if key in ("scheme", "port", "method", "path", "param"):
                g["location"][key] = value
            elif key == "alert_ref":
                g["standards"]["zap_alert_ref"] = value
            else:
                g[key] = value
        return sarif().fingerprints(g)

    # Changing the shown path changes the class fingerprint, as each other part of the place does.
    for change in ({"target": "elsewhere.lab.test"}, {"scheme": "https"}, {"port": 8443}, {"method": "POST"}, {"path": "/ftp"}):
        got = moved(**change)
        assert got["primary"] != base["primary"] and got["class"] != base["class"], change
    for change in ({"alert_ref": "10038-2"}, {"param": "q"}):
        got = moved(**change)
        assert got["primary"] != base["primary"] and got["class"] == base["class"], change
    for change in ({"title": "Another title"}, {"evidence_excerpt": "<script>alert(1)</script>"}, {"attack": "' OR 1=1 --"}):
        assert moved(**change) == base, change
    # Both fingerprints hashed the raw path, so a value a target wrote after the cut moved them. They
    # now hash the path the location shows (`_path`): raw paths that differ only after a `?`, `#` or `;`, or in a
    # segment that holds a loot handle, give the same fingerprints.
    for a, b in (("/a?token=1", "/a?token=2"), ("/a#one", "/a#two"), ("/a;jsessionid=1", "/a;jsessionid=2"),
                 (f"/a/{HELD}/x", "/a/{loot:cookie:L-ba9876543210}/y")):
        assert sarif()._path(a) == sarif()._path(b), (a, b)
        assert moved(path=a) == moved(path=b), (a, b)


def test_a_finding_on_a_target_the_scope_does_not_name_raises_and_a_decoy_gets_no_location(home, signed):
    # A finding result needs a scope target that covers its target and no excluded entry or flagged
    # decoy that does; a coverage result names no place when a decoy covers its target.
    error = sarif().SarifError
    f, _rep, v = verified_csp()
    refused_call()
    sc = scope.verify(*signed)
    assert sarif()._finding_result(sc, f, "fail", v)["kind"] == "fail"
    with pytest.raises(error, match="does not name"):
        sarif()._finding_result(sc, {**f, "target": "offscope.lab.test"}, "fail", v)
    decoy = {**sc, "targets": [*sc["targets"], "198.51.100.0/24"], "flagged_decoys": ["juice-shop.lab.test", "198.51.100.7"]}
    for target in ("juice-shop.lab.test", "198.51.100.7"):
        with pytest.raises(error, match="does not name"):
            sarif()._finding_result(decoy, {**f, "target": target}, "fail", v)
    near = sarif()._finding_result(decoy, {**f, "target": "198.51.100.8"}, "fail", v)
    assert near["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "http://198.51.100.8:3000/"
    with pytest.raises(error, match="does not name"):
        sarif()._finding_result({**sc, "excluded": ["juice-shop.lab.test"]}, f, "fail", v)
    # The same section 7 lines name the scope target under the signed scope and no place once a decoy entry covers it.
    model = model_of(signed)
    (seven,) = [s for s in model.sections if s.number == 7]
    design = report.by_design(model.renderer)
    named = [r for r in (sarif()._coverage(sc, line, {}, design) for line in seven.lines) if r is not None and r["kind"] == "open"]
    hidden = [r for r in (sarif()._coverage(decoy, line, {}, design) for line in seven.lines) if r is not None and r["kind"] == "open"]
    assert [r["ruleId"] for r in named] == [r["ruleId"] for r in hidden] == ["knight/coverage/refused", "knight/coverage/not_whole"]
    assert all("locations" in r for r in named) and not any("locations" in r for r in hidden)


def test_document_refuses_a_sanitized_model_an_unverified_scope_and_another_scope(home, tmp_path, keys, signed):
    # Each refusal of `document` raises SarifError and makes nothing.
    error = sarif().SarifError
    verified_csp()
    model, sc = model_of(signed), scope.verify(*signed)
    assert finding_results(sarif().document(model, sc))
    with pytest.raises(error, match="sanitized"):
        sarif().document(report.sanitize(model, ENGAGEMENT), sc)
    unverified = {**sc, "authorization": {**sc["authorization"], "signature_verified": False}}
    for bad in (unverified, {k: v for k, v in sc.items() if k != "authorization"}, None):
        with pytest.raises(error, match="not verified"):
            sarif().document(model, bad)
    # A scope for another engagement, and one for this engagement that is not the scope the model was built under.
    other = tmp_path / "scope-2.yaml"
    data = yaml.safe_load(EXAMPLE.read_text())
    data["scope"]["engagement"] = "lab-002"
    other.write_text(yaml.safe_dump(data))
    scope.sign(other, keys[0])
    changed = tmp_path / "scope-3.yaml"
    data = yaml.safe_load(EXAMPLE.read_text())
    data["scope"]["targets"].append("api.lab.test")
    changed.write_text(yaml.safe_dump(data))
    scope.sign(changed, keys[0])
    for path in (other, changed):
        with pytest.raises(error, match="not the one the report model was built under"):
            sarif().document(model, scope.verify(path, keys[1]))


def test_the_rule_id_is_knight_own_and_never_a_title(home, signed):
    cors, hostile = hostile_scan()
    verdict("finding_replayed", cors, replay(cors, "10098-positive.jsonl"))
    refused_call()
    doc = document(signed)
    (r,) = finding_results(doc)
    assert r["ruleId"] == f"knight/web/zap_baseline/{cors['standards']['zap_plugin_id']}" == "knight/web/zap_baseline/10098"
    rules = doc["runs"][0]["tool"]["driver"]["rules"]
    ids = [rule["id"] for rule in rules]
    assert ids == sorted(set(ids))
    assert all(RULE.fullmatch(i) or COVERAGE_RULE.fullmatch(i) for i in ids)
    # Each result points at its rule by id and index.
    for x in results(doc):
        assert rules[x["ruleIndex"]]["id"] == x["ruleId"]
    (rule,) = [rule for rule in rules if rule["id"] == r["ruleId"]]
    # The CWE is a property of the rule and a cross reference to the CWE taxonomy, never the id.
    cwe = cors["standards"]["cwe"]
    assert rule["properties"] == {"cwe": cwe, "zap_plugin_id": 10098}
    assert r["taxa"] == [{"id": str(cwe), "toolComponent": {"name": "CWE"}}]
    assert rule["relationships"] == [{"target": {"id": str(cwe), "toolComponent": {"name": "CWE"}}, "kinds": ["relevant"]}]
    # The title a target can steer reaches no rule and no message.
    text = json.dumps(doc)
    assert cors["title"] not in text and json.dumps(cors["title"])[1:-1] not in text
    assert "Cross-Domain" not in text


def test_the_tool_name_is_knight_and_no_strix_name_appears(home, signed):
    knight = importlib.import_module("knight")
    mixed()
    doc = document(signed)
    assert doc["version"] == "2.1.0" and doc["$schema"].endswith("sarif-schema-2.1.0.json")
    driver = doc["runs"][0]["tool"]["driver"]
    assert driver["name"] == "Knight" and driver["version"] == knight.__version__
    assert driver["informationUri"] == "https://github.com/ET-sec/knight"
    assert "strix" not in json.dumps(doc).lower()
    source = (ROOT / "src" / "knight" / "sarif.py").read_text(encoding="utf-8")
    assert "strix" not in source.lower()
    # The writer reaches no network: it imports no module that could open a connection.
    imported = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            imported |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0] if node.level == 0 else node.module)
    assert not imported & {"socket", "ssl", "http", "urllib", "requests", "httpx", "ftplib", "smtplib", "asyncio", "subprocess"}


def test_the_emitted_sarif_validates_against_the_official_2_1_0_schema(home, signed):
    check = validator()
    cors, found, doc = hostile_mix(signed)
    # The document carries every kind of result the writer makes, and names the schema it is checked against.
    assert {r["kind"] for r in results(doc)} == {"fail", "open", "notApplicable"}
    assert [r["kind"] for r in finding_results(doc)] == ["fail", "open"] and coverage_results(doc)
    assert doc["$schema"] == check.schema["id"]
    assert [f"{list(e.absolute_path)}: {e.message}" for e in check.iter_errors(doc)] == []
    # The validator refuses what the schema refuses, so a pass above means something.
    wrong_version = {**doc, "version": "2.0.0"}
    no_message = copy.deepcopy(doc)
    del finding_results(no_message)[0]["message"]
    wrong_level = copy.deepcopy(doc)
    finding_results(wrong_level)[0]["level"] = "critical"
    for broken in (wrong_version, no_message, wrong_level):
        assert not check.is_valid(broken)
    # The schema allows free text and any address, so the Knight check over the validated document is what refuses an
    # evidence body or a raw address that a valid document could carry.
    named = scope.verify(*signed)["targets"]
    metadata_only(doc, found, named)
    body = copy.deepcopy(doc)
    of(body, cors)["message"]["text"] += " " + cors["evidence_excerpt"]
    address = copy.deepcopy(doc)
    of(address, cors)["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] = f"http://{APPROVED}:3000/"
    for leaked in (body, address):
        assert check.is_valid(leaked)
        with pytest.raises(AssertionError):
            metadata_only(leaked, found, named)


def test_the_vendored_schema_carries_its_license():
    data = SCHEMA.read_bytes()
    # The schema is the file OASIS publishes, byte for byte: its notice lets it be copied, never modified.
    assert hashlib.sha256(data).hexdigest() == SCHEMA_SHA256
    schema = json.loads(data)
    assert schema["id"] == sarif().SCHEMA_URI and schema["$schema"] == "http://json-schema.org/draft-04/schema#"
    # The license file sits beside it, names where it came from and its hash, and carries the OASIS notice in full.
    text = SCHEMA_LICENSE.read_text(encoding="utf-8")
    flat = " ".join(text.split())
    assert sarif().SCHEMA_URI in flat and SCHEMA_SHA256 in flat
    assert "Copyright © OASIS Open 2023. All Rights Reserved." in flat
    assert ("provided that the above copyright notice and this section are included on all such copies and derivative "
            "works. However, this document itself may not be modified in any way") in flat
    assert "OASIS DISCLAIMS ALL WARRANTIES" in flat
    assert "The name \"OASIS\" is a trademark of OASIS" in flat


# --- A finding ZAP's active scan reported -----------------------------------------
# SARIF names rules for ZAP's baseline alone, so a verified or inconclusive active finding is left out of the
# document, and one coverage result in fixed text says findings were left out; document() and knight ci still run. The
# first round gave the active scan rule ids of its own; these tests failed against that.

OTHER_SOURCE_TEXT = ("Findings from work other than ZAP's baseline, ZAP's active scan among them, are left out of this document; "
                     "the Markdown report lists them.")


def active_scanned():
    """A ZAP active scan's SQL injection candidate on Juice Shop, its record written as the run loop writes it."""
    raw = json.dumps(ACTIVE_REPORT).encode()
    sealed.key(ENGAGEMENT)
    alerts = [{"target": SCAN["target"], **a} for a in parse.zap_json_v1(raw)]
    call = {**SCAN, "run_id": "za", "profile": "active", "inputs": {**SCAN["inputs"], "scan_minutes": 1, "policy": "lab-1"}, "resolved_address": APPROVED}
    run.write_record(run.Result("done", call, evidence_sha256=run.store_evidence(ENGAGEMENT, raw), alerts=alerts), {"origin": {"scheme": "http", "port": 3000}})
    (f,) = [g for g in findings.collect(ENGAGEMENT) if g["found_by"]["profile"] == "active"]
    return f


def active_verified():
    """The active scan's candidate and the verdict a replay of its request reproduced."""
    f = active_scanned()
    rep = replay(f, "40018-positive.jsonl", run_id="v1", profile="active")
    return f, rep, verdict("finding_replayed", f, rep)


def other_source(doc):
    """The one coverage result that says findings from other work were left out."""
    (r,) = [r for r in results(doc) if r["ruleId"] == "knight/coverage/other_source"]
    return r


def assert_left_out(doc, f, count):
    """No result or rule names the finding, and the coverage note says `count` findings were left out."""
    primary = sarif().fingerprints({**f, "found_by": {**f["found_by"], "profile": "baseline"}})["primary"]
    assert all(r["partialFingerprints"]["knight/primary/v1"] != primary for r in results(doc))
    rules = [x["id"] for x in doc["runs"][0]["tool"]["driver"]["rules"]]
    assert all(RULE.fullmatch(x) or COVERAGE_RULE.fullmatch(x) for x in rules), rules
    note = other_source(doc)
    assert note["kind"] == "open" and note["level"] == "none" and note["message"]["text"] == OTHER_SOURCE_TEXT
    assert note["properties"] == {"findings_left_out": count} and "locations" not in note
    rule = {"rule": "knight/coverage/other_source"}
    assert note["partialFingerprints"] == {"knight/primary/v1": sarif()._sha256(rule), "knight/class/v1": sarif()._sha256(rule)}
    (described,) = [x for x in doc["runs"][0]["tool"]["driver"]["rules"] if x["id"] == "knight/coverage/other_source"]
    assert described["shortDescription"]["text"] == OTHER_SOURCE_TEXT


def test_a_verified_active_finding_is_left_out_with_a_fixed_coverage_note(home, signed):
    f, _rep, _v = active_verified()
    assert {g["id"]: g["status"] for g in findings.collect(ENGAGEMENT)}[f["id"]] == "verified"
    doc = document(signed)
    assert_left_out(doc, f, 1)
    assert [r for r in results(doc) if r["kind"] == "fail"] == []
    # rule_id names ZAP's baseline alone, and the baseline's rule ids are as they were.
    with pytest.raises(sarif().SarifError, match="zap/active"):
        sarif().rule_id(f)
    assert sarif().rule_id({**f, "found_by": {**f["found_by"], "profile": "baseline"}}) == "knight/web/zap_baseline/40018"
    errors = sorted(validator().iter_errors(doc), key=lambda e: list(e.path))
    assert not errors, errors[0].message
    metadata_only(doc, findings.collect(ENGAGEMENT), scope.verify(*signed)["targets"])


def test_an_inconclusive_active_candidate_is_left_out_too(home, signed):
    f = active_scanned()
    verdict("finding_replay_inconclusive", f, replay(f, "40018-positive.jsonl", run_id="v1", status="failed", profile="active"))
    assert {g["id"]: g["status"] for g in findings.collect(ENGAGEMENT)}[f["id"]] == "candidate"
    doc = document(signed)
    assert_left_out(doc, f, 1)
    assert [r for r in results(doc) if r["ruleId"].startswith("knight/web/")] == []


def test_a_fixed_finding_a_later_scan_reported_again_is_not_left_out_as_fixed(home, signed, monkeypatch):
    # Failed before: a fixed finding was left out with no count, whatever a scan said since.
    from test_findings import SQL_REPORT, by_id, retest, retested, scan_by, sql_verified

    f = sql_verified()
    fixed = retest("finding_retest_fixed", f, [retested("40018-negative.jsonl", "r1")])
    doc = document(signed)
    assert finding_results(doc) == [] and [r for r in results(doc) if r["ruleId"] == "knight/coverage/other_source"] == []
    scan_by("active", "zb", json.dumps(SQL_REPORT).encode())
    assert_left_out(document(signed), f, 1)
    # Were it of the source SARIF names rules for, it would be one open result, in words of its own, on the retest's entry.
    monkeypatch.setattr(sarif(), "exported", lambda finding: True)
    (r,) = finding_results(document(signed))
    assert (r["kind"], r["level"], r["properties"]["verdict_result"]) == ("open", "none", "fixed")
    assert r["message"]["text"].endswith(" fixed, and a later scan reported it again; it needs review.")
    assert fixed["data"]["record_sha256"] in r["properties"]["record_sha256"] and by_id(f["id"])["status"] == "fixed"


def test_a_document_that_leaves_nothing_out_holds_no_note(home, signed):
    verified_csp()
    doc = document(signed)
    assert [r for r in results(doc) if r["ruleId"] == "knight/coverage/other_source"] == []
    assert [r["ruleId"] for r in results(doc) if r["ruleId"].startswith("knight/web/")] == ["knight/web/zap_baseline/10038"]


def test_a_finding_from_work_sarif_names_no_rule_for_has_no_rule(home):
    for profile in ("full", "active"):
        f = {"id": "F-" + "0" * 16, "found_by": {"lane": "web", "tool": "zap", "profile": profile}, "standards": {"zap_plugin_id": 40018}}
        with pytest.raises(sarif().SarifError, match=f"zap/{profile}"):
            sarif().rule_id(f)


# --- The Static Analysis Results Interchange Format (SARIF) document and knight ci hold the web lane alone, and refuse any other by name ---


def relaned_after_build(monkeypatch, which):
    """findings.collect with the lane of each finding `which` picks set to one no row can ever hold."""
    collect = findings.collect

    def relaned(*args, **kwargs):
        found = collect(*args, **kwargs)
        for f in found:
            if which(f):
                f["lane"] = "no-such-lane"
        return found

    monkeypatch.setattr(findings, "collect", relaned)


def test_sarif_refuses_an_engagement_that_holds_a_finding_of_a_lane_the_table_does_not_hold(home, signed, monkeypatch):
    # SARIF counts each other lane's findings in one result; a lane the table does not hold has no key to count
    # under, so it is still refused, and its text is quoted cut (findings.lane_text).
    verified_csp()
    model = model_of(signed)
    relaned_after_build(monkeypatch, lambda f: f["status"] == "candidate")
    with pytest.raises(sarif().SarifError) as err:
        sarif().document(model, scope.verify(*signed))
    assert str(err.value) == "SARIF counts findings only of a lane the lane table holds, and the engagement holds findings of lane 'no-such-lane'"


def test_knight_ci_refuses_to_read_a_risk_from_a_verified_finding_of_another_lane(home, signed, monkeypatch):
    ci = importlib.import_module("knight.ci")
    verified_csp()
    model = model_of(signed)
    assert ci.highest(model) == "medium"
    relaned_after_build(monkeypatch, lambda f: f["status"] == "verified")
    with pytest.raises(ci.CiError) as err:
        ci.highest(model)
    assert str(err.value) == "knight ci reads a ZAP risk only from findings of lane 'web', and a verified finding is of lane 'no-such-lane'"


def test_knight_ci_refuses_an_incomplete_scan_when_a_record_caps_at_read(home, signed, monkeypatch):
    # knight ci scores the scan, so it refuses one a capped record left incomplete (ci.highest collects with
    # a capped list and raises CiError naming knight findings) rather than attest a job with a record not judged. Kills a
    # removal of ci's own capped check.
    ci = importlib.import_module("knight.ci")
    verified_csp()
    model = model_of(signed)
    assert ci.highest(model) == "medium"
    real = loot.scrub

    def fake(engagement, run_id, tool, rows, fields):
        if run_id == "z1":
            raise loot.TooManySecrets("more than the cap")
        return real(engagement, run_id, tool, rows, fields)

    monkeypatch.setattr(loot, "scrub", fake)
    with pytest.raises(ci.CiError) as err:
        ci.highest(model)
    assert "incomplete scan" in str(err.value) and "knight findings" in str(err.value)


def test_sarif_verifier_and_metrics_refuse_an_incomplete_scan(home, signed, monkeypatch):
    # Row 11 M3: SARIF, the verifier and the metrics are scored or attesting readers, so each refuses a scan a capped
    # record left incomplete (through collect_complete). Pins sarif.py:374, verifier.py:184 and metrics.py:322 against a
    # collect_complete -> collect revert, which would drop a capped record's findings from a signed or scored artifact.
    sarif_mod = sarif()
    verifier = importlib.import_module("knight.verifier")
    metrics = importlib.import_module("knight.metrics")
    verified_csp()
    model = model_of(signed)
    real = loot.scrub

    def fake(engagement, run_id, tool, rows, fields):
        if run_id == "z1":
            raise loot.TooManySecrets("more than the cap")
        return real(engagement, run_id, tool, rows, fields)

    monkeypatch.setattr(loot, "scrub", fake)
    with pytest.raises(sarif_mod.SarifError, match="the scan is incomplete"):
        sarif_mod.document(model, scope.verify(*signed))
    with pytest.raises(findings.FindingError, match="the scan is incomplete"):
        verifier.plan(ENGAGEMENT)
    # collect_complete raises before the answer key is read, so a placeholder key reaches the refusal.
    with pytest.raises(metrics.MetricsError, match="the scan is incomplete"):
        metrics.compute(ENGAGEMENT, None, model.head["seq"])


# --- SARIF carries the web findings and one counted result per other lane --------
# A finding of another lane no longer switches SARIF off for the whole engagement. Each other lane that has findings is
# one result of the fixed rule OTHER_LANE_RULE (kind review at level none, or kind fail at error when any of that lane's
# findings is verified), holding the lane's table key, the counts and the words "the signed report lists them", and no byte of a
# finding; the same counts are in the run's properties. With no other lane the document is what it was.

OTHER_LANE_RULE = "knight/other_lane_findings"
# The bytes knight ci writes for two fixtures, each SHA-256 in them replaced by its order of first appearance (since a
# chain's hashes move with its timestamps), as the older code wrote them.
# The documents of a knight.report/5 model, which knight.report/6 leaves byte equal, and of a knight.report/6 model, whose
# section 7 holds two more by-design rows and the hash of their table.
WEB_ONLY = {"verified_csp": "b0ad89fef397bb6dacfc1c0ac7ca03b4f40ace1066ec6fb137032a47220a4d8e",
            "mixed": "9f1d55723b22506c8e5ccd0a152c0509674b5d6f17dcd30a5e72449d9095397e"}
WEB_ONLY_6 = {"verified_csp": "24ca0832e885fed30db79e53274661f11f0277c2fffda187a7b2578f32d9108d",
              "mixed": "8f9cd8861bf67b5dc7d5b21c3f9b5adac19db0d98b8bab2197449fa40a2b9230"}
# Of a knight.report/12 model, whose by-design rows on exploit class work and on signing in say what is true.
WEB_ONLY_12 = {"verified_csp": "557a51b3383ce3a6a0cea2e584a3596a215e31fc652d260fac7cab38f9f6fcf5",
               "mixed": "70adf72a49316831ab868cc5bbae1bbcc5ae93189892df3413de179f2f2a9fd6"}
# Of a knight.report/14 model, whose section 7 also names the calls with no sound count of answers and holds newer by-design rows.
WEB_ONLY_14 = {"verified_csp": "cdef91b1ba618ab9c5d67583cbd06bbbf0df4e2ff0121b1b84b09df079775798",
               "mixed": "64f7c3ed8ceeddaabf8312e8e2dde49dc78af6a8f6e39fb8002a94ac38fd5495"}


def normal_bytes(doc):
    """The bytes knight ci writes for `doc`, each SHA-256 in them replaced by its order of first appearance."""
    text = json.dumps(doc, indent=2, ensure_ascii=True) + "\n"
    seen = {}
    return SHA.sub(lambda m: seen.setdefault(m[0], f"H{len(seen)}"), text).encode()


def relaned_to(monkeypatch, lane, which):
    """findings.collect with the lane of each finding `which` picks set to `lane`."""
    collect = findings.collect

    def relaned(*args, **kwargs):
        found = collect(*args, **kwargs)
        for f in found:
            if which(f):
                f["lane"] = lane
        return found

    monkeypatch.setattr(findings, "collect", relaned)


def other_lane_results(doc):
    return [r for r in results(doc) if r["ruleId"] == OTHER_LANE_RULE]


def without_other_lanes(doc):
    """The document's web and coverage results, without their rule index, which a rule added before them moves."""
    return [{k: v for k, v in r.items() if k != "ruleIndex"} for r in results(doc) if r["ruleId"] != OTHER_LANE_RULE]


@pytest.mark.parametrize("fixture", list(WEB_ONLY))
def test_with_no_other_lane_the_web_sarif_is_byte_for_byte_what_it_was(home, signed, fixture):
    # A guard, not a fix: it passed before the change and must still pass after.
    verified_csp() if fixture == "verified_csp" else mixed()
    five = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES), renderer="knight.report/5")
    assert hashlib.sha256(normal_bytes(sarif().document(five, scope.verify(*signed)))).hexdigest() == WEB_ONLY[fixture]
    ten = sarif().document(report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES), renderer="knight.report/10"), scope.verify(*signed))
    assert hashlib.sha256(normal_bytes(ten)).hexdigest() == WEB_ONLY_6[fixture]
    twelve = sarif().document(report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES), renderer="knight.report/12"), scope.verify(*signed))
    assert hashlib.sha256(normal_bytes(twelve)).hexdigest() == WEB_ONLY_12[fixture]
    # Two by-design rows are all that knight.report/12 moves.
    moved = [(old["message"]["text"], new["message"]["text"]) for old, new in zip(results(ten), results(twelve), strict=True) if old["message"] != new["message"]]
    assert [new.split(":")[1].strip() for _old, new in moved] == ["Exploit class web work", "Authenticated testing"]
    assert [r for r in results(ten) if r["ruleId"] != "knight/coverage/by_design"] == [r for r in results(twelve) if r["ruleId"] != "knight/coverage/by_design"]
    doc = document(signed)
    assert hashlib.sha256(normal_bytes(doc)).hexdigest() == WEB_ONLY_14[fixture]
    # The calls not shown to have tested their target in full are all that knight.report/14 adds.
    old, new = ([r for r in results(d) if r["kind"] != "notApplicable"] for d in (twelve, doc))
    assert {r["ruleId"] for r in new if r["ruleId"] not in {o["ruleId"] for o in old}} == {"knight/coverage/not_whole"}
    assert set(doc["runs"][0]["properties"]) == {"head", "scope_sha256"} and other_lane_results(doc) == []


def test_one_unverified_mcp_finding_adds_one_review_result_at_level_none_beside_the_web_results(home, signed, monkeypatch):
    f, _rep, _v = verified_csp()
    web = document(signed)
    model = model_of(signed)
    (picked,) = [g for g in findings.collect(ENGAGEMENT) if g["status"] == "candidate"][:1]
    relaned_to(monkeypatch, "mcp", lambda g: g["id"] == picked["id"])
    doc = sarif().document(model, scope.verify(*signed))
    (counted,) = other_lane_results(doc)
    rules = doc["runs"][0]["tool"]["driver"]["rules"]
    assert {k: v for k, v in counted.items() if k != "partialFingerprints"} == {
        "ruleId": OTHER_LANE_RULE,
        "ruleIndex": [r["id"] for r in rules].index(OTHER_LANE_RULE),
        "kind": "review",
        "level": "none",
        "message": {"text": "Lane mcp holds 1 finding, 0 of them verified, which SARIF does not carry; the signed report lists them."},
        "properties": {"lane": "mcp", "findings": 1, "verified": 0},
    }
    assert doc["runs"][0]["properties"]["other_lanes"] == {"mcp": {"findings": 1, "verified": 0}}
    # The web results are the ones the document held before, the verified finding among them.
    assert without_other_lanes(doc) == without_other_lanes(web) and of(doc, f)["kind"] == "fail"
    errors = sorted(validator().iter_errors(doc), key=lambda e: list(e.path))
    assert not errors, errors[0].message


def test_one_verified_mcp_finding_puts_its_lane_at_error_and_many_unverified_cannot_lower_it(home, signed, monkeypatch):
    f, _rep, _v = verified_csp()
    model = model_of(signed)
    held = findings.collect(ENGAGEMENT)
    unverified = [g for g in held if g["status"] == "candidate"]
    assert len(unverified) >= 5
    # The one verified finding and every candidate are of lane mcp: one verified among many unverified.
    relaned_to(monkeypatch, "mcp", lambda g: True)
    doc = sarif().document(model, scope.verify(*signed))
    (counted,) = other_lane_results(doc)
    assert (counted["kind"], counted["level"]) == ("fail", "error")
    assert counted["properties"] == {"lane": "mcp", "findings": len(held), "verified": 1}
    assert counted["message"]["text"] == (f"Lane mcp holds {len(held)} findings, 1 of them verified, which SARIF does not carry; "
                                          "the signed report lists them.")
    # No web finding is left, so the document holds no finding result; the coverage results stay.
    assert finding_results(doc) == [] and coverage_results(doc)
    # The text of the added result holds no byte of a finding: no id, title, target, place, tool or hash. Its rule id
    # and fingerprints are fixed or hashed from the rule and the lane key alone.
    said = json.dumps({k: counted[k] for k in ("message", "properties")})
    prints = {"rule": "knight/other_lane_findings", "lane": "mcp"}
    assert counted["partialFingerprints"] == {"knight/primary/v1": sarif()._sha256(prints), "knight/class/v1": sarif()._sha256({"rule": prints["rule"]})}
    for g in held:
        for value in (g["id"], g["title"], g["target"], g["location"]["url"], g["location"]["path"], g["found_by"]["tool"],
                      *(s["record_sha256"] for s in g["sources"]), *(s["evidence_sha256"] for s in g["sources"])):
            assert str(value) not in said, value
    assert "juice-shop" not in said and "zap" not in said.lower()



# --- SARIF's kind and level go together ----------------------------------------
# SARIF 2.1.0 sections 3.27.9 and 3.27.10: a result whose kind is not fail has level none or no level, and a result of a
# level other than none has kind fail or no kind. Knight's vendored schema does not encode the pair, so this test reads
# every result each document holds: web findings, coverage results and the counted result of another lane, unverified
# and verified. It failed before its fix: the counted result was kind review at warning or at error.
def coupled(doc):
    """The results of `doc` whose kind and level SARIF 2.1.0 does not allow together."""
    bad = []
    for r in results(doc):
        kind, level = r.get("kind"), r.get("level")
        if (kind is not None and kind != "fail" and level not in (None, "none")) or (level not in (None, "none") and kind not in (None, "fail")):
            bad.append((r["ruleId"], kind, level))
    return bad


@pytest.mark.parametrize("case", ["mixed", "verified_csp", "one unverified mcp", "every finding mcp"])
def test_every_result_knight_writes_pairs_a_level_other_than_none_with_kind_fail_alone(case, home, signed, monkeypatch):
    if case == "mixed":
        mixed()
    else:
        verified_csp()
    model = model_of(signed)
    if case == "one unverified mcp":
        (picked,) = [g for g in findings.collect(ENGAGEMENT) if g["status"] == "candidate"][:1]
        relaned_to(monkeypatch, "mcp", lambda g: g["id"] == picked["id"])
    elif case == "every finding mcp":
        relaned_to(monkeypatch, "mcp", lambda g: True)
    doc = sarif().document(model, scope.verify(*signed))
    assert results(doc) and coupled(doc) == []
    if case.endswith("mcp"):
        (counted,) = other_lane_results(doc)
        verified = counted["properties"]["verified"]
        assert (counted["kind"], counted["level"]) == (("fail", "error") if verified else ("review", "none"))


def test_knight_ci_reads_no_risk_from_the_counted_result_of_another_lane(home, signed, monkeypatch):
    # knight ci refuses before it writes when another lane holds a verified finding, so highest never meets a counted
    # result of kind fail; it still passes over that rule by name, so such a result is never read as a ZAP risk.
    ci = importlib.import_module("knight.ci")
    verified_csp()
    model = model_of(signed)
    doc = sarif().document(model, scope.verify(*signed))
    counted = {"ruleId": OTHER_LANE_RULE, "kind": "fail", "level": "error", "message": {"text": "x"},
               "partialFingerprints": {"knight/primary/v1": "0" * 64, "knight/class/v1": "0" * 64}, "properties": {"lane": "mcp", "findings": 1, "verified": 1}}
    doc["runs"][0]["results"].append(counted)
    assert ci.highest(model) == "medium"




# --- A dropped finding of another lane is not counted as verified --------------
# The counted result's verified number counts findings of status verified alone, so a lane whose one finding was dropped
# is a review result at level none with 0 verified. It failed against its mutant in a scratch copy, with any status
# other than candidate counted: the result was a fail result at error with 1 verified.
def test_one_dropped_mcp_finding_is_counted_unverified_at_level_none(home, signed, monkeypatch):
    verified_csp()
    model = model_of(signed)
    (picked,) = [g for g in findings.collect(ENGAGEMENT) if g["status"] == "candidate"][:1]
    collect = findings.collect

    def dropped(*args, **kwargs):
        found = collect(*args, **kwargs)
        for g in found:
            if g["id"] == picked["id"]:
                g["lane"], g["status"] = "mcp", "dropped"
        return found

    monkeypatch.setattr(findings, "collect", dropped)
    doc = sarif().document(model, scope.verify(*signed))
    (counted,) = other_lane_results(doc)
    assert (counted["kind"], counted["level"], counted["properties"]) == ("review", "none", {"lane": "mcp", "findings": 1, "verified": 0})
    assert doc["runs"][0]["properties"]["other_lanes"] == {"mcp": {"findings": 1, "verified": 0}}
    assert counted["message"]["text"] == "Lane mcp holds 1 finding, 0 of them verified, which SARIF does not carry; the signed report lists them."


# --- An MCP server section 7 names is a coverage result that names its scope target -----------------------
# Section 7 says "Not judged" for an MCP server inspect could not read, and "No tool listed" for one that lists no tools.
# SARIF's coverage table knew neither line's first words, so each fell through to knight/coverage/not_tested with no
# location, and a reader of the file could not see which target's server went unjudged. Each test below failed before its
# fix: the result's rule was knight/coverage/not_tested and it held no location.

MCP_RULES = {"not_judged": "knight/coverage/mcp_not_judged", "no_tools": "knight/coverage/mcp_no_tools"}


def mcp_output(case):
    """Inspect output for ledgerline: a server inspect answered with an error of category `case`, the redirect fixture
    (server_startup), or a server that lists no tools."""
    from test_parse import AS_FIXTURES, as_server, inspect

    if case == "redirect":
        return at_ledgerline((AS_FIXTURES / "redirect.json").read_bytes())
    if case == "no_tools":
        return at_ledgerline(inspect(as_server([])))
    words = server_words()
    error = {"category": case, "message": words[3], "exception": words[0], "server_output": words[4]}
    return at_ledgerline(inspect(as_server(signature=None, error=error)))


def mcp_document(verified):
    model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES))
    return sarif().document(model, verified[0])


def mcp_results(doc, entry):
    """The coverage results that rest on the chain entry `entry`."""
    return [r for r in coverage_results(doc) if {"seq": entry["seq"], "hash": entry["hash"]} in r["properties"].get("chain_entries", [])]


@pytest.mark.parametrize("case", ["server_startup", "server_http_error", "redirect", "no_tools"])
def test_an_mcp_server_section_7_names_is_a_coverage_result_that_names_its_scope_target(verified, home, monkeypatch, case):
    knight = importlib.import_module("knight")
    mcp_scan_through_the_run_loop(verified, monkeypatch, output=mcp_output(case))
    (entry,) = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call" and e["data"]["status"] == "done"]
    doc = mcp_document(verified)
    rule = MCP_RULES["no_tools" if case == "no_tools" else "not_judged"]
    (r,) = mcp_results(doc, entry)
    assert r["ruleId"] == rule, (knight.__file__, r)
    assert (r["kind"], r["level"]) == ("open", "none")
    assert r["locations"] == [{"logicalLocations": [{"fullyQualifiedName": "juice-shop.lab.test", "kind": "resource"}]}]
    name = rule.removeprefix("knight/coverage/")
    assert r["message"]["text"] == sarif().COVERAGE_TEXT[name]
    rules = doc["runs"][0]["tool"]["driver"]["rules"]
    assert rules[r["ruleIndex"]] == {"id": rule, "name": "".join(w.title() for w in name.split("_")),
                                     "shortDescription": {"text": sarif().COVERAGE_TEXT[name]}}
    assert "knight/coverage/not_tested" not in {x["ruleId"] for x in results(doc)}
    assert [f"{list(e.absolute_path)}: {e.message}" for e in validator().iter_errors(doc)] == []
    # Nothing the server wrote, and no address, reaches the file: the place is the scope target alone.
    text = json.dumps(doc)
    for word in server_words():
        assert word not in text, word
    metadata_only(doc, [], verified[0]["targets"])


def test_an_mcp_not_judged_fingerprint_holds_fixed_identifiers_and_no_error_category(verified, home, monkeypatch):
    # The error category is in the line's reason text, which the primary leaves out as it does every reason: the same
    # server on the same target with another category is the same gap. The server's scope id, a name on the line, and the
    # scope target are in it, as a Failed line's lane, tool and failure class are.
    mcp_scan_through_the_run_loop(verified, monkeypatch, "m1", output=mcp_output("server_startup"))
    mcp_scan_through_the_run_loop(verified, monkeypatch, "m2", output=mcp_output("server_http_error"))
    mcp_scan_through_the_run_loop(verified, monkeypatch, "m3", output=mcp_output("no_tools"))
    done = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call" and e["data"]["status"] == "done"]
    assert len(done) == 3
    doc = mcp_document(verified)
    (startup,), (http,), (empty,) = (mcp_results(doc, e) for e in done)
    assert startup["ruleId"] == http["ruleId"] == MCP_RULES["not_judged"] and empty["ruleId"] == MCP_RULES["no_tools"]
    assert startup["properties"]["chain_entries"] != http["properties"]["chain_entries"]
    assert startup["partialFingerprints"] == http["partialFingerprints"]
    gap = {"rule": MCP_RULES["not_judged"], "target": "juice-shop.lab.test", "names": ["ledgerline"], "status": "Not judged: ", "reason_codes": []}
    assert startup["partialFingerprints"]["knight/primary/v1"] == sarif()._sha256(gap)
    assert startup["partialFingerprints"]["knight/class/v1"] == sarif()._sha256({"rule": MCP_RULES["not_judged"], "target": "juice-shop.lab.test"})
    assert empty["partialFingerprints"]["knight/primary/v1"] == sarif()._sha256(
        {**gap, "rule": MCP_RULES["no_tools"], "status": "No tool listed: "})
    # Neither category, nor the line's reason words, reaches the document, as text or as a hash of it.
    text = json.dumps(doc)
    for value in ("server_startup", "server_http_error", "the server answered inspect with an error", "the server lists no tools"):
        assert value not in text and hashlib.sha256(value.encode()).hexdigest() not in text, value


# A nuclei call whose target left some checks unanswered is a coverage result of its own that names the scope
# target. Failed before: section 7 held no such line.
def test_a_target_not_fully_tested_is_a_coverage_result_that_names_it_and_no_count(verified, home):
    from test_report import nuclei_scan

    entry = nuclei_scan("n1", {"asked": 1300, "unanswered": 1}, profile="file-read")
    doc = mcp_document(verified)
    (r,) = mcp_results(doc, entry)
    assert r["ruleId"] == "knight/coverage/not_whole" and (r["kind"], r["level"]) == ("open", "none")
    assert r["locations"] == [{"logicalLocations": [{"fullyQualifiedName": "juice-shop.lab.test", "kind": "resource"}]}]
    assert r["message"]["text"] == sarif().COVERAGE_TEXT["not_whole"]
    # The same gap whatever the count, so a second run with another is the same alert.
    gap = {"rule": "knight/coverage/not_whole", "target": "juice-shop.lab.test", "names": ["infra", "nuclei", "file-read"],
           "status": "Not fully tested: ", "reason_codes": []}
    assert r["partialFingerprints"]["knight/primary/v1"] == sarif()._sha256(gap)
    assert [f"{list(e.absolute_path)}: {e.message}" for e in validator().iter_errors(doc)] == []


def test_a_recording_is_filed_as_no_test_of_its_target_and_never_as_an_open_gap():
    # Failed before, since section 7 had no such line. The target's own line says what is still open.
    design = report.by_design(report.RENDERER)
    d = {"status": "done", "lane": "capture", "tool": "tshark", "target": "10.20.0.5", "record_sha256": "a" * 64}
    entry = {"seq": 3, "hash": "c" * 64, "kind": "call", "data": d}
    (line,) = report._recorded(report._Chain([entry]), [(entry, d, {"capture": {"ended": "duration"}, "captures": [{"packets": 0}]})])
    got = sarif()._coverage({"targets": ["10.20.0.0/24"]}, line, {3: d}, design)
    assert (got["ruleId"], got["kind"]) == ("knight/coverage/recorded", "notApplicable"), got


# --- An AI endpoint's "Not judged" line is a coverage result of its own ---
# report._ai_not_judged's line opens "Not judged: " as an MCP server's does, so the coverage table in sarif.py filed it
# as mcp_not_judged with the MCP text. The tests below failed before their fix: the rule was knight/coverage/mcp_not_judged.

AI_RULE = "knight/coverage/ai_not_judged"


# No test held the line for a call that names no ai_endpoint, "Not judged: AI
# endpoint with no scope id", which must file as ai_not_judged and never as mcp_not_judged.
@pytest.mark.parametrize("why", ["origin", "module", "no scope id"])
def test_an_ai_endpoint_section_7_names_not_judged_is_an_ai_not_judged_result_and_no_mcp_one(verified, home, why):
    import test_findings

    good = test_findings.garak_scan()
    if why == "no scope id":
        bad = test_findings.garak_scan("g2", call={k: v for k, v in test_findings.AI_CALL.items() if k != "ai_endpoint"})
    else:
        bad = test_findings.garak_scan("g2", origin=None) if why == "origin" else test_findings.garak_scan("g2", probe=test_findings.ai_lab.DAN)
    assert findings.ai_unread(records_of(bad)) == ("origin" if why == "no scope id" else why)
    model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES))
    assert model.renderer not in report.NO_AI
    doc = sarif().document(model, verified[0])
    # The results that rest on the bad record's call entry, but for a scope target's own line, which rests on every call.
    on_bad = [r for r in coverage_results(doc) if {"seq": bad["seq"], "hash": bad["hash"]} in r["properties"].get("chain_entries", [])
              and r["ruleId"] != "knight/coverage/target_not_finished"]
    assert [x["ruleId"] for x in on_bad] == [AI_RULE], [(x["ruleId"], x["message"]) for x in on_bad]
    (r,) = on_bad
    assert r["ruleId"] == AI_RULE and (r["kind"], r["level"]) == ("open", "none")
    assert r["message"]["text"] == sarif().COVERAGE_TEXT["ai_not_judged"]
    assert "Model Context Protocol" not in r["message"]["text"]
    assert "knight/coverage/mcp_not_judged" not in {x["ruleId"] for x in results(doc)}
    rules = doc["runs"][0]["tool"]["driver"]["rules"]
    assert rules[r["ruleIndex"]] == {"id": AI_RULE, "name": "AiNotJudged", "shortDescription": {"text": sarif().COVERAGE_TEXT["ai_not_judged"]}}
    # The endpoint's scope id is a name on the line, so the primary fingerprint holds it and no reason word; a call
    # that names no endpoint gives no name, and its status is the whole first part. The call's tool is a name too.
    names, status = ([], "Not judged: AI endpoint with no scope id") if why == "no scope id" else (["assistant"], "Not judged: AI endpoint ")
    names = [*names, "garak"]
    assert r["partialFingerprints"]["knight/primary/v1"] == sarif()._sha256(
        {"rule": AI_RULE, "target": sarif()._named(verified[0], good["data"]["target"]) or sarif().UNNAMED, "names": names,
         "status": status, "reason_codes": []})
    assert [f"{list(e.absolute_path)}: {e.message}" for e in validator().iter_errors(doc)] == []
    # The good record's candidate is counted with the other lanes, never as a finding result.
    assert doc["runs"][0]["properties"]["other_lanes"] == {"ai": {"findings": 1, "verified": 0}}


# Mutation of d227d88b (sarif.py:125, the ai_not_judged row's names flag True to False): no test's scope listed the
# garak call's target, so no result could name a location either way. With the target listed, the result names the
# scope target entry that covers it, as an MCP server's not judged result does.
def test_an_ai_endpoint_not_judged_result_names_the_scope_target_as_its_location(verified, home):
    import test_findings

    listed = dict(verified[0], targets=[*verified[0]["targets"], "assistant.lab.test"])
    test_findings.garak_scan(origin=None)
    model = report.build(ENGAGEMENT, listed, None, report.load_notes(NOTES))
    doc = sarif().document(model, listed)
    (r,) = [x for x in coverage_results(doc) if x["ruleId"] == AI_RULE]
    assert r["locations"] == [{"logicalLocations": [{"fullyQualifiedName": "assistant.lab.test", "kind": "resource"}]}]
    assert [f"{list(e.absolute_path)}: {e.message}" for e in validator().iter_errors(doc)] == []


# A PyRIT record Knight cannot read: an export holds one run, so hostile.jsonl as written is read, and
# this is it with both its conversations named the result (findings.pyrit_unread "conversations").
UNREAD_RUN = {"fixture": "hostile.jsonl", "turns": lambda kept: [dict(r, branch="result") for r in kept]}


#  report._ai_not_judged writes a line for a PyRIT record Knight could not
# read too, and sarif.COVERAGE files it as ai_not_judged. The rule's text named garak probes alone, and the primary held
# no tool, so a garak line and a PyRIT line on one endpoint folded into one alert. Failed before: the text named garak
# alone, and the two primaries were equal.
def test_a_pyrit_not_judged_line_is_an_ai_not_judged_result_whose_text_names_pyrit(verified, home):
    import test_findings

    bad = test_findings.pyrit_scan(**UNREAD_RUN)
    doc = sarif().document(report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES)), verified[0])
    (r,) = [x for x in coverage_results(doc) if {"seq": bad["seq"], "hash": bad["hash"]} in x["properties"].get("chain_entries", [])
            and x["ruleId"] != "knight/coverage/target_not_finished"]
    assert r["ruleId"] == AI_RULE and r["message"]["text"] == sarif().COVERAGE_TEXT["ai_not_judged"]
    assert "garak probes" in r["message"]["text"] and "PyRIT conversations" in r["message"]["text"]
    assert r["partialFingerprints"]["knight/primary/v1"] == sarif()._sha256(
        {"rule": AI_RULE, "target": sarif().UNNAMED, "names": ["assistant", "pyrit"], "status": "Not judged: AI endpoint ", "reason_codes": []})
    assert [f"{list(e.absolute_path)}: {e.message}" for e in validator().iter_errors(doc)] == []


def test_a_garak_and_a_pyrit_not_judged_line_on_one_endpoint_are_two_alerts(verified, home):
    import test_findings

    garak = test_findings.garak_scan(origin=None)
    pyrit = test_findings.pyrit_scan("p2", **UNREAD_RUN)
    doc = sarif().document(report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES)), verified[0])
    ai = [x for x in coverage_results(doc) if x["ruleId"] == AI_RULE]
    assert len(ai) == 2
    by = {e["seq"]: x["partialFingerprints"] for x in ai for e in (garak, pyrit)
          if {"seq": e["seq"], "hash": e["hash"]} in x["properties"]["chain_entries"]}
    assert by[garak["seq"]]["knight/primary/v1"] != by[pyrit["seq"]]["knight/primary/v1"]
    # The class fingerprint groups them: the same rule on the same scope target.
    assert by[garak["seq"]]["knight/class/v1"] == by[pyrit["seq"]]["knight/class/v1"]


# sarif.py:305 `and` read as `or` lived, since every test's call entry named a tool
# of the fixed identifier shape. A tool that is not a string, or a string of another shape, puts no name in the
# fingerprint. Failed before (under that mutant): the odd string joined the names and a number raised TypeError.
def test_only_a_tool_of_the_fixed_identifier_shape_is_a_fingerprint_name():
    from knight import report

    chain = {1: {"tool": "garak"}, 2: {"tool": "Not A Tool"}, 3: {"tool": 5}, 4: "no entry", 5: {"tool": "pyrit"}}
    claim = report.Claim(kind="call", entries=tuple((seq, "0" * 64) for seq in (1, 2, 3, 4, 5, 6)), sha256=())
    assert sarif()._tools(claim, chain) == ["garak", "pyrit"]


def records_of(entry):
    from knight import records

    return records.open(ENGAGEMENT).read_record(entry["data"])


# sarif.document reads the findings as the model's renderer read them, so a /5 model over a chain
# holding a garak candidate counts no ai lane and a /6 one does. Dropping the ai flag at sarif.document fails this test.
def test_sarif_reads_a_garak_candidate_under_report_6_alone(verified, home, monkeypatch):
    import test_findings

    from test_report import spy_ai

    test_findings.garak_scan()
    seen = spy_ai(monkeypatch)
    five = report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES), renderer="knight.report/5")
    seen.clear()
    doc = sarif().document(five, verified[0])
    assert seen and set(seen) == {False}, seen
    assert "other_lanes" not in doc["runs"][0]["properties"]
    six = report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES), renderer="knight.report/6")
    seen.clear()
    doc = sarif().document(six, verified[0])
    assert seen and set(seen) == {True}, seen
    assert doc["runs"][0]["properties"]["other_lanes"] == {"ai": {"findings": 1, "verified": 0}}



def test_a_finished_grpcurl_call_is_no_gap_and_says_that_its_requests_are_not_counted(home, signed):
    # Before, the line's first words stood in no row, so a call that listed everything read as not tested.
    from test_report import grpcurl_started

    grpcurl_started("r1", 7)
    (r,) = [r for r in coverage_results(document(signed)) if r["ruleId"] == "knight/coverage/requests_not_counted"]
    assert (r["kind"], r["level"], bool(r["locations"])) == ("notApplicable", "none", True)
    assert r["message"]["text"] == sarif().COVERAGE_TEXT["requests_not_counted"]


def test_a_target_that_left_checks_unanswered_is_one_open_result_for_each_place(home, signed):
    # Before, SARIF knew neither line's first words, so each would have fallen through to
    # not_tested with no place, and two counts of one place were two results with one fingerprint.
    from test_report import asked_of

    asked_of("n1", requests={"asked": 100, "unanswered": 3})
    asked_of("n2", requests={"asked": 100, "unanswered": 40})
    asked_of("n3", tool="naabu")
    open_ = [r for r in coverage_results(document(signed)) if r["ruleId"] == "knight/coverage/not_whole"]
    assert len(open_) == 2 and len({r["partialFingerprints"]["knight/primary/v1"] for r in open_}) == 2
    assert all((r["kind"], r["level"]) == ("open", "none") and r["locations"] for r in open_)
    assert [len(r["properties"]["chain_entries"]) for r in open_] == [2, 1]
    assert {r["message"]["text"] for r in open_} == {sarif().COVERAGE_TEXT["not_whole"]}


@pytest.mark.parametrize("kept", [
    {"requests": {"asked": 100, "unanswered": 0}, "net_relay": {"connections": 100, "refused": 2, "failed": 0, "local": 0}},
    {"requests": {"asked": 0, "unanswered": 0}},
    {"requests": {"asked": 100, "unanswered": 3}},
], ids=["a-loss-on-knights-side", "nothing-to-check", "checks-unanswered"])
def test_the_text_of_a_place_not_fully_tested_is_true_whoever_lost_the_answer(home, signed, kept):
    # It said the target had left checks unanswered, of a connection Knight's own relay refused too.
    from test_report import asked_of

    asked_of("n1", **kept)
    (open_,) = [r for r in coverage_results(document(signed)) if r["ruleId"] == "knight/coverage/not_whole"]
    assert open_["message"]["text"] == "A call here is not shown to have tested its target in full; section 7 of the report says why."


@pytest.mark.parametrize("prefix", ["Not mapped whole: ", "Not crawled whole: "])
def test_a_map_or_crawl_not_whole_names_its_target_in_a_result_of_its_own(prefix):
    # SARIF knew neither line's first words, so each fell through to not_tested with no place, and two sites shared
    # one fingerprint: a dashboard showed one alert, for nobody.
    from knight import report

    sc = {"targets": ["one.lab.test", "two.lab.test"]}
    got = []
    for seq, host in enumerate(sc["targets"], 1):
        line = report.Line("fact", (f"{prefix}target ", report.Value(host, "host"), ", lane web, 1 call: x."), report.Claim("call", ((seq, "0" * 64),), ()))
        got.append(sarif()._coverage(sc, line, {seq: {}}, ((), "")))
    assert [r["ruleId"] for r in got] == ["knight/coverage/not_whole"] * 2
    assert [r["locations"][0]["logicalLocations"][0]["fullyQualifiedName"] for r in got] == sc["targets"]
    assert len({r["partialFingerprints"][sarif().PRIMARY] for r in got}) == 2


def test_a_silent_target_and_a_port_no_rule_took_are_open_results_of_one_rule_at_their_target(home, signed):
    # Failed before: no such lines, and with the lines alone they would have been not_tested with no place.
    from test_report import unseen

    # Two plans, since a target one of whose services answered is not silent in the same one.
    unseen("web-1", silent=("juice-shop.lab.test",))
    unseen("ai-1", ("juice-shop.lab.test", [3000]))
    got = [r for r in coverage_results(document(signed)) if r["ruleId"] == "knight/coverage/not_looked_at"]
    assert [r["kind"] for r in got] == ["open"] * 2
    assert {r["locations"][0]["logicalLocations"][0]["fullyQualifiedName"] for r in got} == {"juice-shop.lab.test"}
    # Two alerts and not one, each the same whichever ports are named.
    assert len({r["partialFingerprints"][sarif().PRIMARY] for r in got}) == 2


def test_a_target_no_call_shows_an_answer_of_is_an_open_result_of_its_own_rule(home, signed):
    from test_report import asked_of

    asked_of("n1", tool="naabu")
    rules = [r["ruleId"] for r in coverage_results(document(signed))]
    assert "knight/coverage/target_unanswered" in rules and "knight/coverage/target_not_finished" not in rules


def test_a_range_called_in_part_is_one_open_result_whose_fingerprint_no_later_count_moves(home, tmp_path, keys):
    from test_report import FULL_COUNT, asked_of, ranged

    ranged_scope = ranged(tmp_path, keys, ["192.0.2.0/24"])
    seen = []
    for run_id, target in (("n1", "192.0.2.7"), ("n2", "192.0.2.8")):
        asked_of(run_id, target=target, address=target, requests=FULL_COUNT)
        (one,) = [r for r in coverage_results(document(ranged_scope)) if r["ruleId"] == "knight/coverage/called_in_part"]
        assert one["kind"] == "open" and one["locations"][0]["logicalLocations"][0]["fullyQualifiedName"] == "192.0.2.0/24"
        seen.append(one["partialFingerprints"])
    # A dashboard keeps one alert for the range while its addresses are called one after another.
    assert seen[0] == seen[1]


def test_a_platform_whose_login_is_unknown_is_an_open_result_of_its_own_rule(home, signed, monkeypatch):
    # Failed before: no such line, and with the line alone it would have been not_tested with no place.
    from test_report import probed

    probed(monkeypatch, "p1", ("n8n", "unknown"))
    (got,) = [r for r in coverage_results(document(signed)) if r["ruleId"] == "knight/coverage/login_not_known"]
    assert got["kind"] == "open" and got["locations"][0]["logicalLocations"][0]["fullyQualifiedName"] == "juice-shop.lab.test"
