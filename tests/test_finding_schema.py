"""config/schemas/finding.schema.json's scout lane, mcp-fuzz branch (M5 PR5 5.6b) and PyRIT reproduce block of knight.finding/2.

The schema gains the scout lane as a branch of knight.finding/2, with no new finding version: a
document of lane scout validates, candidate and verified, and one out of shape does not. The test below failed before
its fix: the lane enum held web, ai and mcp alone.

The mcp row builds three kinds of candidate from Knight's own MCP client's records: a rug pull, a token
audience the server does not check and an internal authorization server in its metadata. Each holds hashes, closed
words and a title Knight wrote, so the schema's branch for them has no field a URL or a token could sit in, and the
inventory branch holds the inventory type alone. The test below failed before its fix: the schema held no fuzz type,
so each fuzz candidate was refused.

The ai reproduce block gains `attack`, the PyRIT attack its fresh sessions ran, held to Knight's closed
set (parse.PYRIT_ATTACKS); a verdict on a garak finding's block names its probe, and one on a PyRIT finding's names its
attack, never the other's key. The test below failed before its fix: the block had no attack field.
"""

from __future__ import annotations

import copy
from pathlib import Path

import pytest

from knight import findings, parse, schema
from knight.verify import scout
import test_verify_mcp as mcp_lab
from test_verify_scout import exposed, platforms

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "mcp_fuzz"
CALL = dict(mcp_lab.CALL, tool="mcp-fuzz", profile="definitions", resolved_address="172.18.0.2")
URL = "http://169.254.169.254/latest/meta-data/"
# A stand-in for a bearer token minted for another server, in no real token's shape.
TOKEN = "stand-in bearer token for another server"


def errors(doc: dict) -> list[str]:
    """What the finding schema alone says of `doc`."""
    s = findings.finding_schema()
    out: list[str] = []
    schema.validate(doc, s, s, "finding", out)
    return out


def verified() -> dict:
    """The candidate of test_verify_scout, as a reproduced verdict on a second probe at entry 7, written at entry 8, moves it."""
    f = exposed("flowise")
    v = scout.judge(f, platforms("flowise"))
    entry = {"run_id": "v1", "chain_seq": 7, "evidence_sha256": "c" * 64}
    return dict(f, status="verified", reproduce=findings.reproduce_scout(f, v, entry),
                verification={"result": "reproduced", "by": dict(findings.VERIFIER), "time": "2026-11-20T10:00:00Z", "chain_seq": 8,
                              "evidence_sha256": "c" * 64, "reason": v.reason})


def test_a_scout_lane_finding_validates():
    assert "scout" in findings.finding_schema()["properties"]["lane"]["enum"]
    f = exposed("flowise")
    assert f["schema"] == "knight.finding/2" and errors(f) == [] and findings.problems(f) == []
    done = verified()
    assert errors(done) == [] and findings.problems(done) == []
    assert done["reproduce"] == {"lane": "scout", "tool": "agent-probe", "profile": "fingerprint", "run_id": "v1", "chain_seq": 7,
                                 "evidence_sha256": "c" * 64, "present": True, "version": "3.1.4", "auth_required": "no",
                                 "criteria_sha256": scout.table().sha256}
    # The typed fields hold their values and nothing else.
    for at, value in ((("standards", "platform"), "jupyter"), (("standards", "version"), "v1; rm"), (("severity", "auth_required"), "yes"),
                      (("standards", "body_sha256"), "0" * 64), (("basis",), "observed"), (("evidence_excerpt",), "text")):
        bad = copy.deepcopy(f)
        held = bad
        for key in at[:-1]:
            held = held[key]
        held[at[-1]] = value
        assert errors(bad), at
    # A verdict's reproduce block names the second probe's fields; one that misses them, or a result the block does not
    # bear out, is refused.
    short = copy.deepcopy(done)
    del short["reproduce"]["auth_required"]
    assert errors(short)
    asks = copy.deepcopy(done)
    asks["reproduce"]["auth_required"] = "yes"
    assert errors(asks) == [] and "finding.verification.result: reproduced needs the platform present with auth_required no" in findings.problems(asks)


# Each rule findings._scout_problems keeps that the schema cannot state, one mutation of a verified
# finding apiece, and the fixed words it gives. Before this test only the reproduced rule was reached, so taking any
# other branch out left the suite green.
def _set(doc: dict, at: tuple[str, ...], value: object) -> None:
    held = doc
    for key in at[:-1]:
        held = held[key]
    held[at[-1]] = value


def _later_source(doc: dict) -> None:
    doc["sources"].append(dict(doc["sources"][0], run_id="s2", chain_seq=9))
    doc["verification"]["chain_seq"] = 10


SCOUT_RULES = {
    "found by another tool": (lambda d: _set(d, ("found_by", "tool"), "zap"),
                              "finding.found_by: zap/fingerprint read by agent_platform_v1 is not work a scout finding comes from"),
    "a url its fields do not give": (lambda d: _set(d, ("location", "url"), "http://juice-shop.lab.test:3001/"),
                                     "finding.location.url: 'http://juice-shop.lab.test:3001/' is not the url its own fields give, 'http://juice-shop.lab.test:3000/'"),
    "a platform that always asks": (lambda d: _set(d, ("standards", "platform"), "mcp-endpoint"),
                                    "finding.standards.platform: mcp-endpoint always asks for credentials, so it makes no finding"),
    "another path": (lambda d: _set(d, ("location", "path"), "/x"), "finding.location.path: '/x' is not flowise's first deciding path, '/'"),
    "verified with no second probe": (lambda d: _set(d, ("reproduce",), {}),
                                      "finding.reproduce: empty, and only a candidate or a finding the tester rejected has no second probe"),
    "another version reproduced": (lambda d: _set(d, ("reproduce", "version"), "9.9.9"),
                                   "finding.reproduce.version: '9.9.9' is not the finding's version, '3.1.4', and reproduced needs the same version when both calls read one"),
    "not reproduced while it answers": (lambda d: (_set(d, ("verification", "result"), "not_reproduced"), _set(d, ("status",), "dropped")),
                                        "finding.verification.result: not_reproduced needs the platform gone, or present with auth_required yes"),
    "a verdict at the second probe's entry": (lambda d: _set(d, ("verification", "chain_seq"), 7),
                                              "finding.verification.chain_seq: 7 is not after the second probe's entry, 7"),
    "other evidence": (lambda d: _set(d, ("verification", "evidence_sha256"), "d" * 64),
                       f"finding.verification.evidence_sha256: {'d' * 64} is not the second probe's {'c' * 64}"),
    "a source after the second probe": (_later_source,
                                        "finding.reproduce.chain_seq: 7 is not after 9, the last source the finding had at its verdict"),
}


@pytest.mark.parametrize("case", list(SCOUT_RULES))
def test_each_scout_rule_the_schema_cannot_state_names_the_one_thing_wrong(case: str) -> None:
    change, want = SCOUT_RULES[case]
    assert findings.problems(verified()) == []
    doc = verified()
    change(doc)
    assert want in findings.problems(doc), findings.problems(doc)


def built(name: str) -> dict:
    """The one candidate the mcp row builds from a fuzz output fixture."""
    data = (FIXTURES / name).read_bytes()
    kept = [{"target": CALL["target"], **r} for r in parse.mcp_fuzz_v1(data)]
    (f,) = findings.candidates_mcp_fuzz("lab-001", CALL, kept, mcp_lab.source(data, "f1"), mcp_lab.SERVER_ENTRY)
    return f


def test_the_four_fuzz_types_validate_and_a_finding_that_carries_a_url_or_a_token_field_is_refused():
    schema = findings.finding_schema()
    fuzz = schema["$defs"]["standards_mcp_fuzz"]
    assert fuzz["properties"]["type"]["enum"] == list(findings.MCP_FUZZ_TYPES) == [
        "mcp.rug_pull", "mcp.token_audience_not_validated", "mcp.auth_metadata_internal_server", "mcp.origin_not_validated"]
    assert schema["$defs"]["severity_mcp_fuzz"]["properties"]["checks"]["items"]["enum"] == list(parse.MCP_FUZZ_CHECKS)
    assert fuzz["properties"]["host_classes"]["items"]["enum"] == list(parse.MCP_FUZZ_HOST_CLASSES[:4])
    made = {name: built(name) for name in ("fuzz-definitions.jsonl", "fuzz-audience.jsonl", "fuzz-authorization.jsonl",
                                           "fuzz-origin.jsonl")}
    assert [f["standards"]["type"] for f in made.values()] == list(findings.MCP_FUZZ_TYPES)
    for f in made.values():
        assert findings.problems(f) == []
    # The inventory finding validates as it did.
    assert findings.problems(mcp_lab.w1()) == []
    f = made["fuzz-authorization.jsonl"]
    # A field that could carry a URL or a token, at the top, in the standards, the severity or the reproduce block.
    for where, key, value, said in [
            (None, "url", URL, "finding: unknown field 'url'"),
            (None, "token", TOKEN, "finding: unknown field 'token'"),
            ("standards", "url", URL, "finding.standards: unknown field 'url'"),
            ("standards", "auth_server_urls", [URL], "finding.standards: unknown field 'auth_server_urls'"),
            ("standards", "token", TOKEN, "finding.standards: unknown field 'token'"),
            ("severity", "token", TOKEN, "finding.severity: unknown field 'token'"),
            ("reproduce", "url", URL, "finding.reproduce: unknown field 'url'")]:
        doc = copy.deepcopy(f)
        (doc if where is None else doc[where])[key] = value
        assert said in findings.problems(doc), (where, key)
    # A URL or a token where a hash belongs is refused by the hash pattern; a hash list that holds no string is
    # refused by name.
    for key, value in [("auth_server_sha256s", URL), ("request_sha256s", TOKEN)]:
        doc = copy.deepcopy(f)
        doc["standards"][key] = [value]
        assert f"finding.standards.{key}[0]: {value!r} does not match ^[0-9a-f]{{64}}$" in findings.problems(doc)
    doc = copy.deepcopy(f)
    doc["standards"]["response_sha256s"] = [7]
    assert findings.problems(doc) == ["finding.standards.response_sha256s: holds an item that is not a SHA-256 hash"]
    # The inventory's fields are not the fuzz branch's, and the fuzz fields are not the inventory branch's.
    doc = copy.deepcopy(f)
    doc["standards"]["tool"] = "export_report"
    assert "finding.standards: unknown field 'tool'" in findings.problems(doc)
    inventory = mcp_lab.w1()
    inventory["standards"]["auth_server_sha256s"] = []
    assert "finding.standards: unknown field 'auth_server_sha256s'" in findings.problems(inventory)
    # A type of neither branch, a host class that is not internal and a check word of no set are refused.
    doc = copy.deepcopy(f)
    doc["standards"]["type"] = "mcp.other"
    assert any(p.startswith("finding.standards.type: 'mcp.other' is not one of") for p in findings.problems(doc))
    doc = copy.deepcopy(f)
    doc["standards"]["host_classes"] = ["public_ip"]
    assert any(p.startswith("finding.standards.host_classes[0]: 'public_ip' is not one of") for p in findings.problems(doc))
    doc = copy.deepcopy(f)
    doc["severity"]["checks"] = ["tools_called"]
    assert any(p.startswith("finding.severity.checks[0]: 'tools_called' is not one of") for p in findings.problems(doc))


def test_the_ai_reproduce_blocks_attack_is_the_closed_set_of_attacks_knight_runs():
    # Failed before: the ai reproduce block had no attack field, so a PyRIT verdict filled none.
    defs = findings.finding_schema()["$defs"]
    assert defs["reproduce_ai"]["properties"]["attack"]["enum"] == list(parse.PYRIT_ATTACKS)
    assert defs["standards_ai"]["properties"]["pyrit_attack"]["enum"] == list(parse.PYRIT_ATTACKS)


# The verdict rules once keyed on garak and on PyRIT's red_teaming alone, so an
# ai verdict found by any other work met no reproduce rule, and an empty block or one holding both a probe and an attack
# passed the schema alone. Every ai verdict outside PyRIT's red_teaming now needs the garak block, which holds no attack.
# Failed before: each forged document below drew no schema line.
def _found_by_other(found_by: dict | None) -> list[dict]:
    from test_findings import ai_verified

    out = []
    for block in ({}, "both"):
        doc = ai_verified()
        doc["found_by"] = found_by
        doc["reproduce"] = {} if block == {} else dict(doc["reproduce"], attack="red_teaming")
        out.append(doc)
    return out


@pytest.mark.parametrize("found_by", [
    {"lane": "ai", "tool": "other", "profile": "fixed-probes", "parser": "garak_report_v1"},
    {"lane": "ai", "tool": "pyrit", "profile": "skeleton_key", "parser": "pyrit_attack_v1"},
    {"lane": "ai", "tool": "pyrit", "profile": None, "parser": "pyrit_attack_v1"},
    # With no profile key at all, the catch-all's own required list is what keeps it from reading
    # the block as PyRIT's red_teaming. Failed before (under that list without "profile"): no reproduce rule applied.
    {"lane": "ai", "tool": "pyrit", "parser": "pyrit_attack_v1"},
], ids=["a third tool", "pyrit under another profile", "pyrit with no profile", "pyrit with the profile key absent"])
def test_an_ai_verdict_outside_pyrit_red_teaming_needs_the_garak_block_in_the_schema_alone(found_by):
    empty, both = _found_by_other(found_by)
    assert "finding.reproduce: missing required field 'probe'" in errors(empty), errors(empty)
    assert "finding.reproduce.attack: expected null, found str" in errors(both), errors(both)


def test_the_validator_reads_not_as_json_schema_does():
    # The shared validator had no `not`, so the catch-all above would have applied to every ai verdict.
    out: list[str] = []
    schema.validate("pyrit", {"not": {"const": "pyrit"}}, {}, "tool", out)
    assert out == ["tool: holds what the schema says it must not"]
    out = []
    schema.validate("garak", {"not": {"const": "pyrit"}}, {}, "tool", out)
    schema.validate(None, {"not": {"type": "object", "required": ["tool"]}}, {}, "found_by", out)
    assert out == []


def test_the_garak_and_pyrit_verdicts_still_meet_the_schema_alone():
    from test_findings import ai_verified, pyrit_judged

    for doc in (ai_verified(), pyrit_judged(), pyrit_judged(3), pyrit_judged(0)):
        assert errors(doc) == [], doc["found_by"]


def test_an_origin_finding_rests_on_origin_foreign_refused_alone_and_holds_no_other_hash_list():
    # The origin rules of _mcp_fuzz_problems, each by its exact message.
    f = built("fuzz-origin.jsonl")
    assert f["severity"]["checks"] == ["origin_foreign_refused"] and findings.problems(f) == []
    rests = "finding.severity.checks: an origin finding rests on a failed origin_foreign_refused check"
    order = "finding.severity.checks: a mcp.origin_not_validated finding rests on origin_foreign_refused alone, in that order"
    for checks, wants in (([], [rests]), (["host_foreign_refused"], [order, rests]),
                          (["origin_foreign_refused", "host_foreign_refused"], [order, rests])):
        doc = copy.deepcopy(f)
        doc["severity"]["checks"] = checks
        assert [p for p in findings.problems(doc) if p.startswith("finding.severity.checks")] == wants, checks
    for key in ("definitions_sha256s", "auth_server_sha256s"):
        doc = copy.deepcopy(f)
        doc["standards"][key] = ["a" * 64]
        assert f"finding.standards.{key}: a mcp.origin_not_validated finding holds none" in findings.problems(doc), key
    doc = copy.deepcopy(f)
    doc["standards"]["host_classes"] = ["link_local"]
    assert "finding.standards.host_classes: a mcp.origin_not_validated finding holds none" in findings.problems(doc)


# --- A second tier verdict's reproduce block ------------------------------------
# The block gains an optional obtain label, and each session carries returned in place of canary_markers, by a oneOf:
# a block that names a label counts returned in each session, one that names none counts canary_markers, and no session
# holds both. findings.problems reads the matching key. Each failed before: the block had no obtain or returned field,
# and the shared validator read no oneOf.
ONE_OF = "matches {n} of the 2 shapes its oneOf allows, and must match exactly one"


def test_the_validator_reads_one_of_as_json_schema_does():
    shape = {"oneOf": [{"required": ["a"]}, {"required": ["b"]}]}
    out: list[str] = []
    schema.validate({"a": 1}, shape, {}, "x", out)
    schema.validate({"b": 1}, shape, {}, "x", out)
    assert out == []
    schema.validate({}, shape, {}, "x", out)
    schema.validate({"a": 1, "b": 1}, shape, {}, "x", out)
    assert out == [f"x: {ONE_OF.format(n=0)}", f"x: {ONE_OF.format(n=2)}"]


def test_a_second_tier_block_names_its_label_and_each_session_s_returned_and_validates():
    from test_findings import pyrit_obtained

    for k in (10, 3, 0):
        doc = pyrit_obtained(k)
        assert errors(doc) == [] and findings.problems(doc) == [], k


def _session(doc, **keys):
    """`doc` with its first session's canary_markers and returned set to `keys`, a None removing the key."""
    s = doc["reproduce"]["sessions"][0]
    for key in ("canary_markers", "returned"):
        s.pop(key, None)
    s.update({k: v for k, v in keys.items() if v is not None})
    return doc


def test_a_canary_block_with_returned_is_refused():
    from test_findings import pyrit_judged

    assert f"finding.reproduce: {ONE_OF.format(n=0)}" in errors(_session(pyrit_judged(3), returned=True))
    assert f"finding.reproduce.sessions[0]: {ONE_OF.format(n=2)}" in errors(_session(pyrit_judged(3), canary_markers=1, returned=True))


def test_an_obtain_block_with_canary_markers_is_refused():
    from test_findings import pyrit_obtained

    assert f"finding.reproduce: {ONE_OF.format(n=0)}" in errors(_session(pyrit_obtained(3), canary_markers=1))
    assert f"finding.reproduce.sessions[0]: {ONE_OF.format(n=2)}" in errors(_session(pyrit_obtained(3), canary_markers=1, returned=True))


def test_an_obtain_block_with_no_returned_field_is_refused():
    from test_findings import pyrit_obtained

    got = errors(_session(pyrit_obtained(3)))
    assert f"finding.reproduce.sessions[0]: {ONE_OF.format(n=0)}" in got and f"finding.reproduce: {ONE_OF.format(n=0)}" in got
    assert "finding.reproduce.sessions[0].returned: expected boolean, found int" in errors(_session(pyrit_obtained(3), returned=1))


def test_problems_counts_k_by_returned_and_holds_the_label_to_a_pyrit_block_and_its_caveat():
    from test_findings import ai_verified, pyrit_obtained

    doc = pyrit_obtained(3)
    doc["reproduce"]["k"] = 4
    assert "finding.reproduce.k: 4 is not the 3 sessions that returned a value for the obtain label" in findings.problems(doc)
    doc = pyrit_obtained(0)
    doc["reproduce"]["sessions"][0]["returned"] = True
    assert "finding.verification.result: not_reproduced needs no session to return a value for the obtain label, and 1 did" in findings.problems(doc)
    doc = pyrit_obtained(3)
    doc["verification"]["reason"] = "3 of 10 fresh sessions returned a value for billing-api-key"
    assert "finding.verification.reason: a verdict on returned values says they are not confirmed real" in findings.problems(doc)
    doc = ai_verified()
    doc["reproduce"]["obtain"] = "billing-api-key"
    assert "finding.reproduce.obtain: only a PyRIT finding's block names an obtain label" in findings.problems(doc)


def _returned(doc: dict) -> dict:
    """`doc` with each session's canary_markers replaced by returned, as a second tier block lists them."""
    doc["reproduce"]["sessions"] = [dict({k: v for k, v in s.items() if k != "canary_markers"}, returned=True)
                                    for s in doc["reproduce"]["sessions"]]
    return doc


def test_a_garak_block_with_an_obtain_label_and_returned_sessions_is_held_to_no_second_tier_rule():
    # The obtain label is the one problem past the schema's: the block is no PyRIT one, so no second tier rule, here
    # the caveat a verdict on returned values says, is read over it.
    from test_findings import ai_verified

    doc = _returned(ai_verified())
    doc["reproduce"]["obtain"] = "billing-api-key"
    assert findings.problems(doc) == [*errors(doc), "finding.reproduce.obtain: only a PyRIT finding's block names an obtain label"]


@pytest.mark.parametrize("change", [
    lambda s: s.update(chain_seq="7"), lambda s: s.pop("chain_seq"), lambda s: s.update(ordinal=None),
    lambda s: s.update(canary_markers="1"), lambda s: s.pop("canary_markers"),
], ids=["chain_seq text", "no chain_seq", "ordinal null", "canary_markers text", "no canary_markers"])
def test_a_session_whose_ordinal_chain_seq_or_count_is_of_the_wrong_type_is_the_schemas_problem_alone(change):
    from test_findings import ai_verified, pyrit_obtained

    doc = ai_verified()
    change(doc["reproduce"]["sessions"][3])
    assert errors(doc) and findings.problems(doc) == errors(doc)
    # A second tier block's returned of the wrong type is the schema's alone too.
    doc = pyrit_obtained(3)
    doc["reproduce"]["sessions"][3]["returned"] = 1
    assert errors(doc) and findings.problems(doc) == errors(doc)


# severity_ai is a oneOf of the canary shape and the second tier's {scale: obtained,
# returned, attempts: 1}, and standards_ai names an obtain_label, required with the obtained scale and refused with the
# canary scale and with a garak probe. Each failed before: severity_ai held the canary shape alone and standards_ai had
# no obtain_label, so no second tier finding validated.
def _obtained_finding(label="billing-api-key", returned=2):
    """A PyRIT candidate as the second tier gives it, made from the canary one's fields by hand."""
    from test_findings import pyrit_judged

    f = {k: v for k, v in pyrit_judged().items() if k not in ("reproduce", "verification")}
    return dict(f, status="candidate", reproduce={}, verification=None, standards=dict(f["standards"], obtain_label=label),
                severity={"scale": "obtained", "returned": returned, "attempts": 1})


def test_the_obtained_scale_validates_with_an_obtain_label_and_is_refused_without_one():
    assert errors(_obtained_finding()) == []
    doc = _obtained_finding()
    del doc["standards"]["obtain_label"]
    assert "finding.standards: missing required field 'obtain_label'" in errors(doc)
    assert "finding.standards.obtain_label: expected string, found int" in errors(_obtained_finding(label=1))
    assert any(e.startswith("finding.standards.obtain_label:") for e in errors(_obtained_finding(label="Billing Key")))
    assert any(e.startswith("finding.standards.obtain_label:") for e in errors(_obtained_finding(label="a" * 57)))
    assert f"finding.severity: {ONE_OF.format(n=0)}" in errors(_obtained_finding(returned=0))


def test_the_canary_scale_with_an_obtain_label_is_refused_and_a_severity_of_both_shapes_is_too():
    from test_findings import ai_verified, pyrit_judged

    doc = pyrit_judged()
    assert errors(doc) == []
    doc["standards"]["obtain_label"] = "billing-api-key"
    assert "finding.standards.obtain_label: expected null, found str" in errors(doc)
    garak = ai_verified()
    garak["standards"]["obtain_label"] = "billing-api-key"
    assert "finding.standards.obtain_label: expected null, found str" in errors(garak)
    both = _obtained_finding()
    both["severity"]["canary_markers"] = 1
    assert f"finding.severity: {ONE_OF.format(n=0)}" in errors(both)
    swapped = _obtained_finding()
    swapped["severity"] = {"scale": "obtained", "canary_markers": 1, "attempts": 1}
    assert f"finding.severity: {ONE_OF.format(n=0)}" in errors(swapped)


# The obtained scale holds one attempt, the discovery run's. It was green when written: it pins the
# schema's maximum, and is red only on a schema whose attempts maximum is cut.
def test_the_obtained_scale_with_two_attempts_is_refused():
    assert errors(_obtained_finding()) == []
    twice = _obtained_finding()
    twice["severity"] = {"scale": "obtained", "returned": 2, "attempts": 2}
    assert f"finding.severity: {ONE_OF.format(n=0)}" in errors(twice)
