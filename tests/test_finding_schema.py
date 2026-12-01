"""The finding schema's mcp-fuzz branch (M5 PR5 5.6b).

The mcp row builds three kinds of candidate from Knight's own MCP client's records: a rug pull, a token audience the
server does not check and an internal authorization server in its metadata. Each holds hashes, closed words and a
title Knight wrote, so the schema's branch for them has no field a URL or a token could sit in, and the inventory
branch holds the inventory type alone. The test below failed before its fix: the schema held no fuzz type, so each
fuzz candidate was refused."""

from __future__ import annotations

import copy
from pathlib import Path

from knight import findings, parse
import test_verify_mcp as mcp_lab

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "mcp_fuzz"
CALL = dict(mcp_lab.CALL, tool="mcp-fuzz", profile="definitions", resolved_address="172.18.0.2")
URL = "http://169.254.169.254/latest/meta-data/"
# A stand-in for a bearer token minted for another server, in no real token's shape.
TOKEN = "stand-in bearer token for another server"


def built(name: str) -> dict:
    """The one candidate the mcp row builds from a fuzz output fixture."""
    data = (FIXTURES / name).read_bytes()
    kept = [{"target": CALL["target"], **r} for r in parse.mcp_fuzz_v1(data)]
    (f,) = findings.candidates_mcp_fuzz("lab-001", CALL, kept, mcp_lab.source(data, "f1"), mcp_lab.SERVER_ENTRY)
    return f


def test_the_three_fuzz_types_validate_and_a_finding_that_carries_a_url_or_a_token_field_is_refused():
    schema = findings.finding_schema()
    fuzz = schema["$defs"]["standards_mcp_fuzz"]
    assert fuzz["properties"]["type"]["enum"] == list(findings.MCP_FUZZ_TYPES) == [
        "mcp.rug_pull", "mcp.token_audience_not_validated", "mcp.auth_metadata_internal_server"]
    assert schema["$defs"]["severity_mcp_fuzz"]["properties"]["checks"]["items"]["enum"] == list(parse.MCP_FUZZ_CHECKS)
    assert fuzz["properties"]["host_classes"]["items"]["enum"] == list(parse.MCP_FUZZ_HOST_CLASSES[:4])
    made = {name: built(name) for name in ("fuzz-definitions.jsonl", "fuzz-audience.jsonl", "fuzz-authorization.jsonl")}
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
