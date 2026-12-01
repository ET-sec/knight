"""The scout judge (verify/scout.py): whether a second agent probe of the same origin reproduces an exposed agent
platform finding, and the scout part of the criteria table it is judged by.

A platform record of agent_platform_v1 whose auth_required is no is a candidate of lane scout
(findings.candidate_scout). knight verify makes one more agent-probe fingerprint call of the finding's origin, and the
judge reads the platform records the parser made of it: the platform id, the version and the auth value, never a byte
the platform wrote. Each test below failed before its fix: there was no scout judge, no scout part of the table and no
scout candidate.
"""

from __future__ import annotations

import copy
from pathlib import Path

import pytest
import yaml

from knight import findings, parse
from knight.verify import VerifyError, scout, web

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).parent / "fixtures" / "agent_probe"
ENGAGEMENT = "lab-001"
TARGET = "juice-shop.lab.test"
# The scout call that found the platform, as the harness wrote it, and the chain entry that vouches for its record.
CALL = {"engagement": ENGAGEMENT, "run_id": "s1", "lane": "scout", "tool": "agent-probe", "profile": "fingerprint", "target": TARGET,
        "inputs": {"scheme": "http", "port": 3000}}
SOURCE = {"run_id": "s1", "chain_seq": 3, "record": "s1-agent-probe.json", "record_sha256": "a" * 64, "evidence_sha256": "b" * 64,
          "resolved_address": "172.18.0.2"}
ORIGIN = {"scheme": "http", "port": 3000}
# The pinned table hashes of the other lanes, which the scout part must not move (tests/test_verify_mcp.py pins them too).
# Recorded again when the table got the row of ZAP's active scan, rule 40018. before the scout rows came in; the scout
# part moved nothing. Confirmed by computing web.table().sha256 on 79d67fdc in a throwaway worktree.
# Recorded again when row 40018 changed: it judges the alert whose evidence is the status line of a 500 reply
# (only_with_status_evidence) in place of the one whose evidence holds its marker; the web table hashes 8cf88b10....
# It moved once more when the callback section came in, and for nothing else.
# Recorded again from the tree with the callback section beside row 40018.
WEB_TABLE_SHA256 = "03e74de2360554978adba83810f8c0286f88ded2a6ccd412bdffd485f2617c29"


def platforms(fixture: str) -> list[dict]:
    """The platform records agent_platform_v1 makes of one fixture's probe output."""
    return parse.agent_platform_v1((FIXTURES / f"{fixture}.jsonl").read_bytes())


def exposed(fixture: str = "flowise") -> dict:
    """The candidate a first probe's record of the fixture's platform gives."""
    (record,) = platforms(fixture)
    f = findings.candidate_scout(ENGAGEMENT, CALL, dict(record, target=TARGET), SOURCE, ORIGIN)
    assert f is not None
    return f


def test_a_second_probe_that_finds_the_same_platform_and_auth_value_reproduces():
    for fixture in ("n8n", "flowise", "langflow", "ollama", "mcp-inspector"):
        f = exposed(fixture)
        v = scout.judge(f, platforms(fixture))
        assert (v.result, v.present, v.auth_required) == ("reproduced", True, "no"), fixture
        assert v.version == f["standards"]["version"] and v.reason == scout.REPRODUCED
    # A version only one of the two calls read is no difference: the platform and its auth value decide.
    f = exposed("flowise")
    (second,) = platforms("flowise")
    for first, then in ((None, second["version"]), (second["version"], None)):
        held = copy.deepcopy(f)
        held["standards"]["version"] = first
        v = scout.judge(held, [dict(second, version=then)])
        assert (v.result, v.version) == ("reproduced", then)
    # Another platform on the same origin beside it does not change the verdict on this one.
    (other,) = platforms("ollama")
    assert scout.judge(f, [other, second]).result == "reproduced"


def test_a_second_probe_that_names_another_platform_or_a_different_auth_value_does_not_reproduce():
    f = exposed("flowise")
    # Another platform at the origin, and not the finding's, says the probe got replies and the finding's platform is gone.
    gone = scout.judge(f, platforms("ollama"))
    assert (gone.result, gone.present, gone.version, gone.auth_required, gone.reason) == ("not_reproduced", False, None, None, scout.GONE)
    (second,) = platforms("flowise")
    asks = scout.judge(f, [dict(second, auth_required="yes")])
    assert (asks.result, asks.present, asks.auth_required, asks.reason) == ("not_reproduced", True, "yes", scout.ASKS)


def test_a_second_probe_that_names_no_platform_at_all_is_inconclusive():
    # The probe prints status 0 for a send that failed and the parser names a platform only from a
    # 2xx deciding line, so a probe that got no reply names none. An empty list cannot tell a platform gone from a
    # network fault, and a fault must never drop a finding.
    f = exposed("flowise")
    v = scout.judge(f, [])
    assert (v.result, v.present, v.version, v.auth_required, v.reason) == ("inconclusive", None, None, None, scout.NOTHING)


def test_a_second_probe_that_reads_another_version_is_inconclusive_only_while_it_answered_no_401_or_403():
    # A version that changed says the two calls may not have seen one deployment, so a second probe
    # whose fingerprint paths still answered no 401 or 403 under another version does not reproduce the finding.
    f = exposed("flowise")
    (second,) = platforms("flowise")
    assert second["version"] is not None and second["version"] != "9.9.9"
    v = scout.judge(f, [dict(second, version="9.9.9", auth_required="no")])
    assert (v.result, v.present, v.version, v.auth_required) == ("inconclusive", None, None, None)
    assert v.reason == "the second probe read another version of the platform than the first, so the two may not have seen one deployment"
    # A platform that now asks for credentials is not_reproduced whatever version it reads, since an upgrade
    # that turns credentials on is the usual fix. The judge reads the auth
    # value before it compares the versions.
    for then in ("9.9.9", None, second["version"]):
        asks = scout.judge(f, [dict(second, version=then, auth_required="yes")])
        assert (asks.result, asks.present, asks.version, asks.auth_required, asks.reason) == ("not_reproduced", True, then, "yes", scout.ASKS), then


def test_a_second_probe_that_did_not_finish_is_inconclusive():
    f = exposed("flowise")
    for value in (None, "flowise", {"platform": "flowise"}, [["flowise"]]):
        v = scout.judge(f, value)
        assert (v.result, v.present, v.version, v.auth_required) == ("inconclusive", None, None, None), value
    assert scout.judge(f, None).reason == "the second probe did not finish or its output was refused, so it cannot judge the finding"
    (second,) = platforms("flowise")
    # Two records of one platform, a record out of shape, and two versions the calls read that differ say nothing sure.
    assert scout.judge(f, [second, second]).result == "inconclusive"
    assert scout.judge(f, [dict(second, auth_required="maybe")]).result == "inconclusive"
    assert scout.judge(f, [dict(second, version="9.9.9")]).result == "inconclusive"
    # A finding that names no platform the table holds, or one that asks for credentials, is no finding to judge.
    for broken in ({"platform": "jupyter"}, {"type": "web.other"}):
        held = copy.deepcopy(f)
        held["standards"].update(broken)
        assert scout.judge(held, [second]).result == "inconclusive"
    held = copy.deepcopy(f)
    held["severity"]["auth_required"] = "yes"
    assert scout.judge(held, [second]).result == "inconclusive"


def test_the_verdict_carries_the_scout_table_hash():
    table = scout.table()
    doc = yaml.safe_load((ROOT / scout.TABLE_PATH).read_text(encoding="utf-8"))
    body = doc["verification"]
    assert table.sha256 == web.table_sha256({"verification": {"version": body["version"], "scout": body["scout"]}})
    f = exposed("flowise")
    for value in (platforms("flowise"), [], None):
        assert scout.judge(f, value).criteria_sha256 == table.sha256
    assert table.sha256 != web.table().sha256


def test_the_web_judge_and_its_table_hash_are_unchanged():
    # The web judge's three sends, and its table's hash over the web part alone, are what they were before the scout part.
    assert web.SENDS == 3 and findings.WEB_VERIFY.calls == 3
    assert web.table().sha256 == WEB_TABLE_SHA256
    full = yaml.safe_load((ROOT / web.TABLE_PATH).read_text(encoding="utf-8"))
    assert "scout" in full["verification"] and web.table_problems(full, web.table().kinds) == []


def test_the_table_holds_a_scout_row_for_every_platform_and_none_for_an_id_the_table_lacks():
    doc = yaml.safe_load((ROOT / scout.TABLE_PATH).read_text(encoding="utf-8"))
    assert list(doc["verification"]["scout"]) == [p.id for p in parse.AGENT_PLATFORMS]
    assert scout.table_problems(doc) == []
    extra = copy.deepcopy(doc)
    extra["verification"]["scout"]["jupyter"] = dict(scout.RULE)
    missing = copy.deepcopy(doc)
    del missing["verification"]["scout"]["ollama"]
    other = copy.deepcopy(doc)
    other["verification"]["scout"]["ollama"] = {"same": ["platform"]}
    rows = f"{scout.TABLE_PATH}: verification.scout holds one row for each platform of parse.AGENT_PLATFORMS, and no other"
    assert scout.table_problems(extra) == [rows] and scout.table_problems(missing) == [rows]
    assert scout.table_problems(other) == [f"{scout.TABLE_PATH}: scout.ollama: the row holds same, platform and auth_required, and same_when_both_read, version"]
    assert scout.table_problems({"verification": {"version": 1}}) == [rows]


def test_a_table_whose_scout_part_is_wrong_is_refused_when_loaded(tmp_path):
    doc = yaml.safe_load((ROOT / scout.TABLE_PATH).read_text(encoding="utf-8"))
    del doc["verification"]["scout"]["n8n"]
    (tmp_path / "catalog").mkdir()
    (tmp_path / scout.TABLE_PATH).write_text(yaml.safe_dump(doc), encoding="utf-8")
    with pytest.raises(VerifyError, match="one row for each platform"):
        scout.load(tmp_path)
