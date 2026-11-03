"""SARIF export: the report model `report.build` makes from the audit chain becomes a SARIF 2.1.0 document that holds
metadata and hashes only.

The engagements are built with the helpers of tests/test_findings.py and tests/test_report.py, the way the run loop and
`knight verify` write records and chain entries, so what each test exercises is the SARIF writer. The writer is
imported inside each test, so a missing module fails each test on its own rather than the collection."""

import ast
import importlib
import json
import re
from pathlib import Path
from urllib.parse import urlsplit

import sealed
import yaml

from knight import audit, findings, parse, report, run, scope
from test_findings import APPROVED, ENGAGEMENT, SCAN, ZAP_JUICE_SHOP, csp_at_root, replay, verdict
from test_report import EXAMPLE, HOSTILE, NOTES, keys, refused_call, scan_session_values, signed, verified_csp  # noqa: F401 - fixtures
from test_run import home  # noqa: F401 - fixture
from test_zap import CANARIES

ROOT = Path(__file__).resolve().parents[1]
RULE = re.compile(r"knight/web/zap_baseline/[0-9]+")
COVERAGE_RULE = re.compile(r"knight/coverage/[a-z_]+")
SHA = re.compile(r"[0-9a-f]{64}")
HELD = "{loot:cookie:L-0123456789ab}"


def sarif():
    return importlib.import_module("knight.sarif")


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
    enum = json.loads((ROOT / "schemas" / "finding.schema.json").read_text())["properties"]["severity"]["properties"]["risk"]["enum"]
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
    assert [r["ruleId"] for r in design] == ["knight/coverage/by_design"] * len(report.BY_DESIGN)
    for r, (area, reason) in zip(design, report.BY_DESIGN, strict=True):
        assert r["message"]["text"] == f"Not tested by design: {area}: {reason}"
        assert r["properties"] == {"by_design_sha256": report.BY_DESIGN_SHA256}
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


def test_a_result_carries_no_evidence_body_secret_or_address_beyond_the_scope_target(home, signed):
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
    doc = document(signed)
    assert [r["kind"] for r in finding_results(doc)] == ["fail", "open"]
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
    # Every place a result names is the scope's target and a path, with no query.
    named = scope.verify(*signed)["targets"]
    for r in results(doc):
        for loc in r.get("locations", []):
            if "physicalLocation" in loc:
                uri = urlsplit(loc["physicalLocation"]["artifactLocation"]["uri"])
                assert uri.hostname in named and not uri.query and not uri.fragment and uri.path.startswith("/")
            for logical in loc.get("logicalLocations", []):
                assert logical["fullyQualifiedName"] in named
    assert of(doc, cors)["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "http://juice-shop.lab.test:3000/"
    # A finding result's properties are the hashes and the verdict result, nothing else.
    for r in finding_results(doc):
        assert set(r["properties"]) == {"record_sha256", "evidence_sha256", "verdict_result"}
        assert set(r) <= {"ruleId", "ruleIndex", "kind", "level", "message", "locations", "partialFingerprints", "taxa", "properties"}


def test_the_primary_fingerprint_is_stable_across_runs_and_engagements(home, tmp_path, keys, signed):
    f, *_rest = mixed()
    first = document(signed)
    head = audit.entries(ENGAGEMENT)[-1]["seq"]
    # The same model gives the same document, byte for byte.
    assert json.dumps(document(signed, head), sort_keys=True) == json.dumps(first, sort_keys=True)
    # A later scan gives the verified finding one more source; its fingerprints stay the same.
    from test_findings import by_id, scan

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
