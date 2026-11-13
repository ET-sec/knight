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

from knight import audit, findings, parse, report, run, scope
from knight.verify import web
from test_findings import APPROVED, ENGAGEMENT, SCAN, VERIFIER, ZAP_JUICE_SHOP, csp_at_root, last_call, replay, request_of, scan, verdict
from test_report import EXAMPLE, HOSTILE, NOTES, keys, refused_call, scan_session_values, signed, verified_csp  # noqa: F401 - fixtures
from test_run import home  # noqa: F401 - fixture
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
    (seven,) = [s for s in model_of(signed).sections if s.number == 7]
    named = [r for r in (sarif()._coverage(sc, line, {}) for line in seven.lines) if r is not None and r["kind"] == "open"]
    hidden = [r for r in (sarif()._coverage(decoy, line, {}) for line in seven.lines) if r is not None and r["kind"] == "open"]
    assert [r["ruleId"] for r in named] == [r["ruleId"] for r in hidden] == ["knight/coverage/refused"]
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


def test_sarif_refuses_an_engagement_that_holds_a_finding_of_another_lane(home, signed, monkeypatch):
    verified_csp()
    model = model_of(signed)
    relaned_after_build(monkeypatch, lambda f: f["status"] == "candidate")
    with pytest.raises(sarif().SarifError) as err:
        sarif().document(model, scope.verify(*signed))
    assert str(err.value) == "SARIF is made only for findings of lane 'web', and the engagement holds findings of lane 'no-such-lane'"


def test_knight_ci_refuses_to_read_a_risk_from_a_verified_finding_of_another_lane(home, signed, monkeypatch):
    ci = importlib.import_module("knight.ci")
    verified_csp()
    model = model_of(signed)
    doc = sarif().document(model, scope.verify(*signed))
    assert ci.highest(doc, ENGAGEMENT, model.head["seq"]) == "medium"
    relaned_after_build(monkeypatch, lambda f: f["status"] == "verified")
    with pytest.raises(ci.CiError) as err:
        ci.highest(doc, ENGAGEMENT, model.head["seq"])
    assert str(err.value) == "knight ci reads a ZAP risk only from findings of lane 'web', and a verified finding is of lane 'no-such-lane'"
