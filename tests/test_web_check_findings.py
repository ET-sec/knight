"""The findings of smugglex and the cache scanner: from a run record's web_checks to a finding, and its second look.

Both tools found holes and no finding or report said so. The records here are the two recorded lab
reports, read by their own parsers and written the way the run loop writes them, so each test starts where a real run
ends. Each test below failed before: no reading of the web row named web_checks.
"""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any

import pytest

import sealed
from knight import audit, findings, parse, records, run
from knight.verify import web, web_checks
from test_run import home, verified  # noqa: F401  # fixtures

FIXTURES = Path(__file__).parent / "fixtures"
ENGAGEMENT = "lab-001"
TARGET = "edge.lab.test"
SMUGGLEX = (FIXTURES / "smugglex" / "lab.json").read_bytes()
WCVS = (FIXTURES / "wcvs" / "lab.json").read_bytes()
PARSED = {"smugglex": parse.smugglex_json_v1(SMUGGLEX), "web-cache-vulnerability-scanner": parse.wcvs_json_v1(WCVS)}
SMUGGLE_CALL = {"engagement": ENGAGEMENT, "run_id": "s1", "lane": "web", "tool": "smugglex", "profile": "scan", "target": TARGET,
                "resolved_address": "172.24.1.13", "args_sha256": "c" * 64, "inputs": {"scheme": "http", "port": 8080}}
CACHE_CALL = {**SMUGGLE_CALL, "run_id": "c1", "tool": "web-cache-vulnerability-scanner"}


def scan(call: dict, status: str = "done", checks: Any = "recorded", origin: Any = "call", **over: Any) -> dict:
    """One finished scan as the run loop writes it, sealed evidence first: its chain entry."""
    whole = {**copy.deepcopy(call), **over}
    checks = copy.deepcopy(PARSED[whole["tool"]]) if checks == "recorded" else checks
    if checks is not None and isinstance(checks, list):
        checks = [{"target": whole["target"], **r} if isinstance(r, dict) else r for r in checks]
    sealed.key(ENGAGEMENT)
    evidence = run.store_evidence(ENGAGEMENT, SMUGGLEX if whole["tool"] == "smugglex" else WCVS)
    extra = {} if origin is None else {"origin": {"scheme": whole["inputs"]["scheme"], "port": whole["inputs"]["port"]} if origin == "call" else origin}
    run.write_record(run.Result(status, whole, evidence_sha256=evidence, web_checks=checks), extra)
    return [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call"][-1]


def changed(tool: str, key: str, word: str, **over: Any) -> list[dict]:
    assert [r[key] for r in PARSED[tool]].count(word) == 1
    return [{**r, **over} if r[key] == word else dict(r) for r in PARSED[tool]]


def test_each_check_that_said_vulnerable_is_one_finding_and_no_other_is(home):
    entry = scan(SMUGGLE_CALL)
    found = {f["standards"]["check"]: f for f in findings.collect(ENGAGEMENT)}
    assert set(found) == {"te-cl", "cl-edge"}
    f = found["te-cl"]
    assert findings.problems(f) == [] and findings.scan_kind(f) == web_checks.SMUGGLING and findings.judged_kind(f) is None
    assert (f["schema"], f["lane"], f["status"], f["reproduce"], f["verification"]) == ("knight.finding/2", "web", "candidate", {}, None)
    assert f["title"] == "smugglex's te-cl check found request smuggling at this port"
    assert f["location"] == {"url": "http://edge.lab.test:8080/", "scheme": "http", "host": TARGET, "port": 8080, "path": "/",
                             "path_truncated": False, "method": "GET", "param": None}
    assert f["standards"] == {"type": "web.request_smuggling", "cwe": 444, "check": "te-cl"}
    # smugglex's own confidence, said to be that, and no severity Knight worked out.
    assert f["severity"] == {"scale": "smugglex", "confidence": "low"}
    assert (f["evidence_excerpt"], f["attack"], f["basis"]) == (None, None, "derived")
    assert f["found_by"] == {"lane": "web", "tool": "smugglex", "profile": "scan", "parser": "smugglex_json_v1"}
    (source,) = f["sources"]
    assert (source["chain_seq"], source["run_id"], source["resolved_address"]) == (entry["seq"], "s1", "172.24.1.13")


def test_each_technique_that_said_vulnerable_is_one_finding(home):
    scan(CACHE_CALL)
    found = {f["standards"]["technique"]: f for f in findings.collect(ENGAGEMENT)}
    assert set(found) == {"forwarding", "headers"}
    for word, f in found.items():
        assert findings.problems(f) == [] and f["basis"] == "derived"
        assert f["standards"] == {"type": "web.cache_poisoning", "cwe": 349, "technique": word}
        assert any("standards.cwe" in line for line in findings.problems({**f, "standards": {**f["standards"], "cwe": 436}}))
        assert f["title"] == f"The cache scanner's {word} technique found cache poisoning at this port"
        (record,) = [r for r in PARSED["web-cache-vulnerability-scanner"] if r["technique"] == word]
        assert f["severity"] == {"scale": "wcvs", "shown_by": [k for k in findings.POISONED_BY if record[k]]} and f["severity"]["shown_by"]


def test_a_finding_of_a_recorded_report_is_one_the_judge_can_name_and_reproduces(home):
    # A finding the judge cannot name would read inconclusive for ever, in silence (SHAPE.md, commit b).
    scan(SMUGGLE_CALL)
    scan(CACHE_CALL)
    found = findings.collect(ENGAGEMENT)
    assert len(found) == 4
    for f in found:
        fresh = [PARSED[f["found_by"]["tool"]]] * web_checks.scans(f["standards"]["type"])
        assert web_checks.judge(f, fresh).result == "reproduced", f["title"]


def test_a_finding_holds_nothing_of_the_record_but_closed_words(home):
    scan(SMUGGLE_CALL)
    scan(CACHE_CALL)
    for f in findings.collect(ENGAGEMENT):
        kept = json.dumps({k: v for k, v in f.items() if k != "sources"})
        for record in PARSED[f["found_by"]["tool"]]:
            for key in ("payload_sha256", "payload_bytes", "payload_index", "normal_ms", "attack_ms", "indicator", "proxy_forwarded"):
                assert f'"{key}"' not in kept
            if record.get("payload_sha256"):
                assert record["payload_sha256"] not in kept


def test_a_second_scan_of_the_same_origin_adds_a_source_and_changes_nothing_else(home):
    scan(SMUGGLE_CALL)
    before = {f["id"]: f for f in findings.collect(ENGAGEMENT)}
    scan(SMUGGLE_CALL, run_id="s2", checks=changed("smugglex", "check", "te-cl", confidence="high"))
    after = {f["id"]: f for f in findings.collect(ENGAGEMENT)}
    assert set(after) == set(before)
    for fid, f in after.items():
        assert [s["run_id"] for s in f["sources"]] == ["s1", "s2"]
        assert {k: v for k, v in f.items() if k != "sources"} == {k: v for k, v in before[fid].items() if k != "sources"}


def test_another_check_port_scheme_target_or_engagement_is_another_finding_and_the_lane_is_in_the_id():
    base = ("lab-001", TARGET, web_checks.SMUGGLING, "http", 8080, "te-cl")
    ids = {findings.scan_finding_id(*(change if at == n else v for n, v in enumerate(base)))
           for at, change in ((9, None), (0, "lab-002"), (1, "other.lab.test"), (3, "https"), (4, 8081), (5, "cl-te"))}
    assert len(ids) == 6
    assert findings.scan_finding_id("lab-001", TARGET, web_checks.POISONING, "http", 8080, "headers") not in ids


@pytest.mark.parametrize("over", [
    {"status": "failed"}, {"status": "refused"}, {"checks": None}, {"checks": []},
    {"checks": changed("smugglex", "check", "te-cl", vulnerable=False)[1:2]},
    # What smugglex says of a check that did not run to its end is no finding.
    {"checks": [{**r, "run": "abandoned"} for r in PARSED["smugglex"]]}])
def test_a_call_that_did_not_finish_or_found_nothing_files_no_finding(home, over):
    scan(SMUGGLE_CALL, **over)
    assert findings.collect(ENGAGEMENT) == []


@pytest.mark.parametrize(("over", "words"), [
    ({"checks": {"check": "te-cl"}}, "not a list of records"), ({"checks": ["te-cl"]}, "does not say whether"),
    ({"checks": [{"check": "te-cl", "run": "ran", "vulnerable": 1}]}, "does not say whether"),
    ({"checks": [{"check": "lab-canary", "run": "ran", "vulnerable": True, "confidence": "low"}]}, "names no check"),
    ({"origin": None}, "does not say which scheme and port"), ({"origin": {"scheme": "http", "port": 8081}}, "but the call asked for"),
    ({"profile": "other"}, "from a profile that files none")])
def test_a_record_out_of_shape_stops_the_listing_by_name(home, over, words):
    scan(SMUGGLE_CALL, **over)
    with pytest.raises(findings.FindingError, match=words) as caught:
        findings.collect(ENGAGEMENT)
    assert "lab-canary" not in str(caught.value)


def test_a_document_that_breaks_its_kinds_rules_is_named(home):
    scan(SMUGGLE_CALL)
    good = next(f for f in findings.collect(ENGAGEMENT) if f["standards"]["check"] == "te-cl")

    def broken(change) -> list[str]:
        f = copy.deepcopy(good)
        change(f)
        return findings.problems(f)

    assert broken(lambda f: None) == []
    for change, words in (
            (lambda f: f["found_by"].update(tool="zap"), "found_by"), (lambda f: f["found_by"].update(parser="wcvs_json_v1"), "found_by"),
            (lambda f: f.update(title="lab-canary"), "title"), (lambda f: f["location"].update(url="http://edge.lab.test/"), "url"),
            (lambda f: f["standards"].update(check="headers"), "check"), (lambda f: f["standards"].update(cwe=349), "cwe"),
            (lambda f: f["severity"].update(scale="wcvs"), "severity"), (lambda f: f["severity"].update(confidence="certain"), "confidence"),
            (lambda f: f.update(basis="observed"), "basis"), (lambda f: f.update(evidence_excerpt="x"), "evidence_excerpt"),
            (lambda f: f["location"].update(path="/admin", url="http://edge.lab.test:8080/admin"), "path"),
            (lambda f: f["standards"].update(payload_sha256="a" * 64), "standards"),
            (lambda f: f.update(reproduce={"run_id": "r1"}), "reproduce")):
        assert any(words in line for line in broken(change)), (words, broken(change))


def test_no_replay_resends_one(home):
    scan(SMUGGLE_CALL)
    for f in findings.collect(ENGAGEMENT):
        assert web.replayable(f) is not None


def test_knight_findings_lists_them_in_fixed_words_and_says_who_closes_them(home):
    scan(SMUGGLE_CALL)
    scan(CACHE_CALL)
    listed = {f["standards"].get("check") or f["standards"]["technique"]: findings.LANES["web"].listing(f) for f in findings.collect(ENGAGEMENT)}
    assert "http://edge.lab.test:8080/" in listed["te-cl"][1] and "CWE-444" in listed["te-cl"][1] and "smugglex's own confidence low" in listed["te-cl"][1]
    assert "CWE-349" in listed["headers"][1] and "shown by " in listed["headers"][1]
    for lines in listed.values():
        assert "candidate" in lines[0] and "it may stay open; scan again before you reject it (knight findings reject), since no later scan brings back a finding a person rejected" in lines[2]
        assert not any(word in " ".join(lines) for word in ("clean", "safe", "not vulnerable"))


def test_findings_first_seen_with_other_inputs_are_scanned_again_each_with_its_own(home):
    """Failed before: one group for the origin, whose three signed scans took the inputs of the finding
    with the lowest id, so a hole that payload 60 showed was looked for with 5 payloads and never shown."""
    from knight import verifier

    few, many = ({**SMUGGLE_CALL["inputs"], "max_payloads": n, "timeout": 5} for n in (5, 78))
    scan(SMUGGLE_CALL, inputs=few, checks=changed("smugglex", "check", "cl-edge", vulnerable=False, confidence=None))
    scan(SMUGGLE_CALL, run_id="s2", inputs=many)
    groups, _skipped = verifier.plan(ENGAGEMENT)
    asked = {f["standards"]["check"]: [c["inputs"] for c in g.calls(ENGAGEMENT, "v1")] for g in groups for f in g.findings}
    assert len(groups) == 2 and asked == {"te-cl": [few] * 3, "cl-edge": [many] * 3}


def test_findings_first_seen_with_the_same_inputs_share_their_scans(home):
    from knight import verifier

    scan(SMUGGLE_CALL)
    ((group,), _skipped) = verifier.plan(ENGAGEMENT)
    assert len(group.findings) == 2 and len(group.calls(ENGAGEMENT, "v1")) == 3


@pytest.mark.parametrize("over, why", [({"attack_status": 504}, "gateway"), ({"attack_status": 408}, "gateway"), ({"attack_status": 520}, "gateway"),
                                       ({"normal_status": 502}, "gateway"), ({"run": "abandoned"}, "cut")])
def test_a_check_a_gateway_answered_or_that_was_cut_short_is_no_finding_and_section_6_says_it(home, verified, over, why):
    """Failed before: the first two were findings whose title says request smuggling was found, and the third was
    left out with no word anywhere."""
    from knight import report

    checks = changed("smugglex", "check", "te-cl", **over)
    shop(SMUGGLE_CALL, checks=checks)
    assert {f["standards"]["check"] for f in findings.collect(ENGAGEMENT)} == {"cl-edge"}
    said = tiers(verified)
    for tier, text in said.items():
        six = section(text, 6)
        assert "Said vulnerable and no finding: target " in six and "smugglex's te-cl check" in six and report.SCAN_UNFILED[why].rstrip(".") in six, tier
    assert SHOP not in said["sanitized"]
    # A report that was signed before it keeps its bytes.
    for renderer in report.NO_RANGE_PART:
        assert "Said vulnerable" not in str(report.render(report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES), renderer), "full"))


def test_a_cache_technique_every_check_of_which_a_gateway_answered_is_no_finding_and_section_6_says_it(home, verified):
    # Failed before: a candidate, "The cache scanner's headers technique found cache poisoning".
    from knight import report

    shop(CACHE_CALL, checks=changed(CACHE_CALL["tool"], "technique", "headers", reflected=0, void=1))
    assert {f["standards"]["technique"] for f in findings.collect(ENGAGEMENT)} == {"forwarding"}
    for tier, text in tiers(verified).items():
        assert "the cache scanner's headers technique" in section(text, 6) and report.SCAN_UNFILED["gateway"].rstrip(".") in section(text, 6), tier


def test_what_the_scanners_own_proxy_refused_is_said_and_never_reads_as_tested(home, verified):
    """Failed before: the counts reached no reader, so a technique whose every request the proxy refused read as clean."""
    from knight import asked, report

    entry = shop(CACHE_CALL, checks=[{**r, "vulnerable": False} for r in PARSED[CACHE_CALL["tool"]]])
    body = records.open(ENGAGEMENT).read_record(entry["data"])
    refused = PARSED[CACHE_CALL["tool"]][0]["proxy_refused"]
    assert asked.held_back(body) == {word: n for word, n in refused.items() if n} and sum(asked.held_back(body).values()) == 136
    assert asked.state(entry["data"], body) == "partial" and asked.state(entry["data"], body, attacks=False) == "whole"
    for tier, text in tiers(verified).items():
        seven = section(text, 7)
        assert "refused 136 of the scanner's requests (connect 1, line break 10, header 75, host 50)" in seven, tier
        assert "what did not match is not shown absent" in seven, tier
    assert "of the scanner's requests" not in str(report.render(report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES), "knight.report/14"), "full"))
    # With nothing refused the call is whole, as before.
    clean = [{**r, "vulnerable": False, "proxy_refused": dict.fromkeys(refused, 0)} for r in PARSED[CACHE_CALL["tool"]]]
    again = shop(CACHE_CALL, run_id="c2", checks=clean)
    assert asked.state(again["data"], records.open(ENGAGEMENT).read_record(again["data"])) == "whole"


def test_a_parameter_finders_record_in_the_same_field_is_no_finding_and_stops_no_listing(home):
    # It files the names it found in web_checks too. Failed before: the listing stopped at "a tool that reports none".
    from knight import asked

    assert findings.PARAM_FINDER == asked.FINDER[1]
    names = [{"record": "page", "port": 8080, "names": 40, "unresolved": 0, "changed": []}, {"record": "name", "name": "debug"}]
    scan(SMUGGLE_CALL)
    before = findings.collect(ENGAGEMENT)
    scan(SMUGGLE_CALL, run_id="p1", tool="param-finder", profile="guess", checks=names)
    assert findings.collect(ENGAGEMENT) == before and len(before) == 2
    # Nor does it make a reader that leaves the two kinds out any less strict.
    v = judged(by_word("te-cl"), [rescan() for _ in range(3)], finding="F-" + "0" * 24)
    with pytest.raises(findings.FindingError, match=f"audit entry {v['seq']} .*no record the audit chain vouches for reported"):
        findings.collect(ENGAGEMENT, without=tuple(findings.SCAN_KINDS))
    # Any other tool's results in the field are still refused by name.
    scan(SMUGGLE_CALL, run_id="z1", tool="zap", profile="active", checks=names)
    with pytest.raises(findings.FindingError, match="from a tool that reports none"):
        findings.collect(ENGAGEMENT)


def test_the_table_the_parsers_and_the_kinds_name_the_same_two_tools():
    assert set(findings.SCAN_KINDS) == set(web_checks.KINDS)
    (reading,) = [r for r in findings.EXTRA_READINGS["web"] if r.field == "web_checks"]
    # Every type its candidates can be of, so an older reader leaves the whole reading out.
    assert set(reading.types) == set(findings.SCAN_KINDS)
    assert dict(reading.parsers) == {"smugglex": "smugglex_json_v1", "web-cache-vulnerability-scanner": "wcvs_json_v1"}
    from knight import parsers

    assert all(parsers.REGISTRY[name].record_field == "web_checks" for name in reading.parsers.values())
    assert records.canonical_target(TARGET) == TARGET


# --- the second look: fresh scans, each signed for --------------------------------------------------------------------
# Each test below failed before: knight verify refused both kinds as no replay's to judge.
CLEAN = changed("smugglex", "check", "te-cl", vulnerable=False, confidence=None)


def by_word(word: str) -> dict:
    (f,) = [f for f in findings.collect(ENGAGEMENT) if word in f["standards"].values()]
    return f


def judged(f: dict, fresh: list[dict], kind: str = "finding_replayed", **change: Any) -> dict:
    """A verdict entry on the fresh scan entries `fresh`, as knight verify writes one, with `change` over its fields."""
    reader = records.open(ENGAGEMENT)
    got = findings._scan_judge(f, [reader.read_record(e["data"]) for e in fresh])
    last = fresh[-1]
    data = {"finding": f["id"], "replay_entry": last["seq"], **{k: last["data"][k] for k in ("run_id", "record", "record_sha256", "evidence_sha256")},
            **findings._scan_entry(f, got), "result": findings.VERDICTS[kind], "reason": got.reason, "table_sha256": got.criteria_sha256,
            "by": dict(findings.VERIFIER), "replay_entries": [e["seq"] for e in fresh]}
    return audit.append(ENGAGEMENT, kind, data | change)


def rescan(run_id: str = "v1", checks: Any = "recorded", **over: Any) -> dict:
    return scan(SMUGGLE_CALL, run_id=run_id, checks=checks, **over)


def test_three_fresh_scans_that_show_it_verify_a_smuggling_finding(home):
    scan(SMUGGLE_CALL)
    f = by_word("te-cl")
    fresh = [rescan() for _ in range(3)]
    entry = judged(f, fresh)
    after = by_word("te-cl")
    assert after["status"] == "verified" and findings.problems(after) == []
    assert after["reproduce"]["scans"] == [{"chain_seq": e["seq"], "run_id": "v1", "evidence_sha256": e["data"]["evidence_sha256"],
                                             "resolved_address": "172.24.1.13"} for e in fresh]
    assert (after["reproduce"]["shown"], after["reproduce"]["chain_seq"]) == (3, fresh[-1]["seq"])
    assert after["reproduce"]["criteria_sha256"] == web_checks.table().sha256
    assert (after["verification"]["result"], after["verification"]["chain_seq"]) == ("reproduced", entry["seq"])
    # The fresh scans reported it too, so they are sources, and the other check's finding is still open.
    assert len(after["sources"]) == 4 and by_word("cl-edge")["status"] == "candidate"
    # It stays verified when a later scan reports it or does not.
    rescan("later")
    rescan("clean", CLEAN)
    assert by_word("te-cl")["status"] == "verified"
    assert f"fresh scans {', '.join(str(e['seq']) for e in fresh)}" in " ".join(findings.LANES["web"].listing(by_word("te-cl")))


def test_one_fresh_scan_verifies_a_poisoning_finding(home):
    scan(CACHE_CALL)
    f = by_word("headers")
    judged(f, [scan(CACHE_CALL, run_id="v1")])
    after = by_word("headers")
    assert after["status"] == "verified" and findings.problems(after) == [] and len(after["reproduce"]["scans"]) == 1


@pytest.mark.parametrize("scans", [["recorded", "recorded", CLEAN], [CLEAN, CLEAN, CLEAN]], ids=["one of three clean", "none shows it"])
def test_fresh_scans_that_do_not_all_show_it_leave_the_finding_open(home, scans):
    scan(SMUGGLE_CALL)
    f = by_word("te-cl")
    judged(f, [rescan(checks=c) for c in scans], "finding_replay_inconclusive")
    after = by_word("te-cl")
    assert (after["status"], after["reproduce"], after["verification"]) == ("candidate", {}, None)


def test_fresh_scans_of_another_address_leave_it_open_in_words_of_their_own_and_may_still_verify_it(home):
    # The newest source before the fresh scans is the one compared with, and the entry is judged again so.
    scan(SMUGGLE_CALL, resolved_address="172.24.1.99")
    scan(SMUGGLE_CALL, run_id="s2")
    f = by_word("te-cl")
    entry = judged(f, [rescan(checks=CLEAN, resolved_address="fd00::17") for _ in range(3)], "finding_replay_inconclusive")
    assert "asked another address of the target than the newest scan that reported it" in entry["data"]["reason"]
    assert by_word("te-cl")["status"] == "candidate"
    judged(by_word("te-cl"), [rescan("v2", resolved_address=a) for a in ("172.24.1.13", "172.24.1.13", "172.24.1.99")])
    after = by_word("te-cl")
    assert after["status"] == "verified" and after["verification"]["reason"].endswith("; 1 of them asked another address of the target than the newest scan that reported it")


def test_a_verdict_that_hides_that_its_scans_asked_another_address_does_not_hold(home):
    scan(SMUGGLE_CALL)
    judged(by_word("te-cl"), [rescan(resolved_address="172.24.1.99") for _ in range(3)], reason="3 of 3 fresh scans show it")
    with pytest.raises(findings.FindingError, match="does not hold when its fresh scans are judged again"):
        findings.collect(ENGAGEMENT)


def test_neither_tool_runs_over_ipv6_so_a_fresh_scan_is_of_its_sources_family():
    # The family is asked for too. A fresh call names none, so it is an IPv4 one, as every call that found one
    # of these was. The day a profile serves IPv6 this turns red: then a fresh call must name its newest source's family.
    from knight import profile

    for row in findings.SCAN_KINDS.values():
        prof = profile.load("web", row.source[0], catalog_profile=row.source[1])
        assert prof.serves(4) and not prof.serves(6), row.source


def test_no_entry_can_say_the_hole_is_gone(home):
    # There is no not_reproduced, so a finding_dropped entry is no verdict of knight verify's.
    scan(SMUGGLE_CALL)
    f = by_word("te-cl")
    judged(f, [rescan(checks=CLEAN) for _ in range(3)], "finding_dropped")
    with pytest.raises(findings.FindingError, match="lets no scan say that"):
        findings.collect(ENGAGEMENT)


@pytest.mark.parametrize(("change", "words"), [
    ({"reason": "lab-canary"}, "does not hold when its fresh scans are judged again"), ({"shown": 2}, "does not hold"), ({"scans": 1}, "does not hold"),
    ({"table_sha256": "0" * 64}, "does not hold"), ({"by": {"kind": "verifier", "name": "lab-canary"}}, "was not written by knight verify"),
    ({"result": "not_reproduced"}, "states result"), ({"record_sha256": "0" * 64}, "record_sha256 that does not match"),
    ({"source_entries": []}, "names source entries"), ({"source_entries": [0]}, "names source entries"), ({"source_entries": None}, "names source entries"),
    ({"replay_entry": None}, "names replay entry"), ({"replay_entries": []}, "names replay entry"), ({"replay_entries": "abc"}, "names fresh scans"),
    ({"replay_entries": [True, 2, 3]}, "names fresh scans")])
def test_a_verdict_entry_the_fresh_scans_do_not_give_stops_the_listing(home, change, words):
    scan(SMUGGLE_CALL)
    f = by_word("te-cl")
    judged(f, [rescan() for _ in range(3)], **change)
    with pytest.raises(findings.FindingError, match=words) as caught:
        findings.collect(ENGAGEMENT)
    assert "lab-canary" not in str(caught.value)


@pytest.mark.parametrize(("last", "words"), [
    (None, "a verdict needs 3"), ({"call": CACHE_CALL}, "not a scan of the finding's target"),
    ({"target": "other.lab.test"}, "not a scan of the finding's target"), ({"inputs": {"scheme": "http", "port": 8081}}, "does not hold")],
    ids=["two scans", "another tool", "another target", "another port"])
def test_a_verdict_on_too_few_scans_or_on_another_tools_targets_or_ports_does_not_hold(home, last, words):
    scan(SMUGGLE_CALL)
    f = by_word("te-cl")
    cited = [rescan(), rescan()]
    if last is not None:
        cited.append(scan(CACHE_CALL, run_id="v1") if "call" in last else rescan(**last))
    judged(f, cited, reason="3 of 3 fresh scans show it", shown=3)
    with pytest.raises(findings.FindingError, match=words):
        findings.collect(ENGAGEMENT)


def test_a_scan_that_reported_it_between_the_look_and_the_verdict_leaves_the_verdict_moving_nothing(home):
    scan(SMUGGLE_CALL)
    f = by_word("te-cl")
    fresh = [rescan() for _ in range(2)]
    rescan("somebody-else")
    fresh.append(rescan())
    judged(f, fresh)
    assert by_word("te-cl")["status"] == "candidate"
    # And knight verify writes no such verdict: a finished scan of the target after the first fresh one holds it back.
    entries = [e for e in audit.entries(ENGAGEMENT) if e["data"].get("run_id") != "v1"]
    assert findings.LANES["web"].reported_after(f, fresh[0]["seq"], entries, None) is not None


def test_a_verdict_on_a_scan_that_did_not_finish_is_inconclusive_and_moves_nothing(home):
    scan(SMUGGLE_CALL)
    f = by_word("te-cl")
    first, failed = rescan(), rescan(status="failed", checks=None)
    got = findings._scan_inconclusive(f, "fresh scan 2 of 3 was failed, so it gave no check to judge: x")
    data = {"finding": f["id"], "replay_entry": failed["seq"], **{k: failed["data"][k] for k in ("run_id", "record", "record_sha256", "evidence_sha256")},
            **findings._scan_entry(f, got), "result": "inconclusive", "reason": got.reason, "table_sha256": got.criteria_sha256,
            "by": dict(findings.VERIFIER), "replay_entries": [first["seq"], failed["seq"]]}
    audit.append(ENGAGEMENT, "finding_replay_inconclusive", data)
    assert by_word("te-cl")["status"] == "candidate"
    audit.append(ENGAGEMENT, "finding_replayed", data | {"result": "reproduced"})
    with pytest.raises(findings.FindingError, match="rests on 1 finished fresh scans, and a verdict needs 3"):
        findings.collect(ENGAGEMENT)


def test_the_fresh_calls_are_the_first_scans_own_inputs_and_one_set_of_calls_judges_all_findings_of_an_origin(home):
    from knight import verifier

    asked = {"scheme": "http", "port": 8080, "max_payloads": 40, "timeout": 9}
    scan(SMUGGLE_CALL, inputs=asked)
    scan(SMUGGLE_CALL, run_id="s2")
    (group,), skipped = verifier.plan(ENGAGEMENT)
    assert skipped == [] and [f["standards"]["check"] for f in group.findings] and len(group.findings) == 2 and group.signed_only
    calls = group.calls(ENGAGEMENT, "v1")
    assert len(calls) == len(group.names()) == 3
    for call in calls:
        assert (call["lane"], call["tool"], call["profile"], call["target"]) == ("web", "smugglex", "scan", TARGET)
        # Not the profile's defaults and not the newer scan's: a shorter one might not reach the payload that showed it.
        assert call["inputs"] == asked


def test_knight_verify_asks_a_signature_for_every_fresh_scan_and_makes_no_call_without_it(home):
    from knight import verifier

    scan(SMUGGLE_CALL)
    scan(CACHE_CALL)
    groups, skipped = verifier.plan(ENGAGEMENT)
    assert skipped == [] and len(groups) == 2
    assert verifier._signed(groups, skipped, None) == []
    said = {f["standards"]["type"]: str(why) for f, why in skipped}
    assert "each of its three replay calls" in said[web_checks.SMUGGLING] and "its one replay call" in said[web_checks.POISONING]


def test_a_retest_of_one_is_refused_by_name(home):
    from knight import verifier

    scan(SMUGGLE_CALL)
    f = by_word("te-cl")
    judged(f, [rescan() for _ in range(3)])
    with pytest.raises(verifier.VerifierError, match="no retest can show it fixed"):
        verifier.plan_retest(ENGAGEMENT, [f["id"]], {})


def test_a_reproduce_block_out_of_form_is_named(home):
    scan(SMUGGLE_CALL)
    judged(by_word("te-cl"), [rescan() for _ in range(3)])
    good = by_word("te-cl")

    def broken(change) -> list[str]:
        f = copy.deepcopy(good)
        change(f)
        return findings.problems(f)

    assert broken(lambda f: None) == []
    for change in (lambda f: f["reproduce"]["scans"].pop(0), lambda f: f["reproduce"].update(shown=2), lambda f: f["reproduce"]["scans"].reverse(),
                   lambda f: f["reproduce"].update(run_id="other"), lambda f: f["reproduce"].update(request={}), lambda f: f["reproduce"].pop("shown"),
                   lambda f: f.update(reproduce={}), lambda f: f["verification"].update(chain_seq=1),
                   lambda f: f["verification"].update(result="not_reproduced"), lambda f: f["verification"].update(evidence_sha256="0" * 64),
                   lambda f: f["reproduce"]["scans"][0].update(payload="lab-canary")):
        assert broken(change)


# --- the report: sections 4, 6 and 10 -----------------------------------------------------------------------------------
# Each test below failed before: no section named either kind.
NOTES = FIXTURES / "report" / "notes-lab.yaml"
# The lab scope's own target, which the report's scope signs.
SHOP = "juice-shop.lab.test"


def tiers(verified, renderer: str | None = None) -> dict[str, str]:
    """The full and the sanitized report at the head as a reader sees them, each held to lint first."""
    from knight import report

    model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES), *([] if renderer is None else [renderer]), public_key=verified[2])
    out = {}
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        raw = report.render(m, tier)
        path, _ = report.write(m, tier, raw)
        assert report.lint(path, ENGAGEMENT, pub=verified[2], scope=verified[3], notes=NOTES) == [], tier
        text = raw.decode() if isinstance(raw, bytes) else str(raw)
        out[tier] = " ".join(re.sub(r"\\(.)", r"\1", text).replace("`", "").split())
    return out


def section(text: str, n: int) -> str:
    return text.split(f"## {n}. ", 1)[1].split(f"## {n + 1}. ", 1)[0]


def shop(call: dict, **over: Any) -> dict:
    return scan(call, target=SHOP, **over)


def test_a_verified_finding_of_each_tool_stands_in_section_4_with_its_fresh_scans_and_what_it_does_not_show(home, verified):
    from knight import report

    shop(SMUGGLE_CALL)
    f = by_word("te-cl")
    fresh = [shop(SMUGGLE_CALL, run_id="v1") for _ in range(3)]
    judged(f, fresh)
    shop(CACHE_CALL)
    g = by_word("headers")
    judged(g, [shop(CACHE_CALL, run_id="v2")])
    said = tiers(verified)
    for tier, text in said.items():
        four = section(text, 4)
        assert "smugglex's te-cl check found request smuggling at this port" in four and "The cache scanner's headers technique found cache poisoning" in four, tier
        assert "CWE-444" in four and "CWE-349" in four and report.SCAN_PROOF in four
        assert "smugglex gave the check confidence low; it gives no severity, and Knight adds none." in four
        assert report.SCAN_NAMES["te-cl"] in four and all(limit in four for limit in report.SCAN_LIMITS.values())
        assert f"judged on 3 fresh scans by the tool that found it, at audit chain entries {', '.join(str(e['seq']) for e in fresh)}" in four
        assert "judged on 1 fresh scan by the tool that found it, at audit chain entry " in four and "3 of 3 fresh scans show it" in four
    assert "Fresh scan 2 of 3: run v1" in said["full"] and "Fresh scan 2 of 3" not in said["sanitized"]
    assert said["full"].count(", asked at 172.24.1.13; it shows the finding.") == 4 and "172.24.1.13" not in said["sanitized"]
    assert SHOP in section(said["full"], 4) and SHOP not in said["sanitized"]


def test_an_open_finding_stands_in_section_6_and_says_no_scan_can_show_it_gone(home, verified):
    from knight import report, verifier

    shop(SMUGGLE_CALL)
    for tier, text in tiers(verified).items():
        six = section(text, 6)
        # That closing is for good is said where a person is told to close it. Failed before: it was not.
        assert all("before you reject it" in words and "no later scan brings back" in words for words in (report.SCAN_NEVER_GONE, verifier.RETEST_SCANNED))
        assert six.count(report.SCAN_NEVER_GONE) == 2 and "not scanned again as of audit chain entry" in six and "with 3 fresh scans" in six, tier
        assert "No finding was verified" in section(text, 4)
        assert report.SCAN_PROOF not in text
    assert "knight verify --emit-calls" in section(tiers(verified)["full"], 10)
    # Fresh scans that do not show it leave it there, in the judge's words, and no line says clean or safe.
    f = by_word("te-cl")
    judged(f, [shop(SMUGGLE_CALL, run_id="v1", checks=CLEAN) for _ in range(3)], "finding_replay_inconclusive")
    for text in tiers(verified).values():
        six = section(text, 6)
        assert "0 of 3 fresh scans show it" in six and "Knight cannot tell a mended site from one that turned the check away" in six
        assert not re.search(r"\b(clean|safe|not vulnerable)\b", six)


@pytest.mark.parametrize("was", ["candidate", "verified"])
def test_a_person_closes_one_and_what_they_typed_stands_in_the_full_report_alone(home, verified, was):
    # The one way such a finding leaves the list. What a person typed never reaches the client's copy (report._typed).
    shop(SMUGGLE_CALL)
    f = by_word("te-cl")
    if was == "verified":
        judged(f, [shop(SMUGGLE_CALL, run_id="v1") for _ in range(3)])
    typed = "the front end was replaced on Tuesday, asked of zzjdoe"
    entry = findings.reject(ENGAGEMENT, f["id"], typed, "operator-1", verified[1], verified[2], verified_scope=verified[0])
    (after,) = [g for g in findings.collect(ENGAGEMENT, public_key=verified[2]) if g["id"] == f["id"]]
    assert (after["status"], after["verification"]["result"]) == ("dropped", "rejected") and findings.problems(after) == []
    assert bool(after["reproduce"]) == (was == "verified")
    said = tiers(verified)
    for tier, text in said.items():
        assert f"at audit chain entry {entry['seq']}" in section(text, 6) and "te-cl" not in section(text, 4), tier
    assert typed in said["full"] and "zzjdoe" not in said["sanitized"] and "Tuesday" not in said["sanitized"]
    # A later scan does not bring back what a person closed.
    shop(SMUGGLE_CALL, run_id="later")
    (after,) = [g for g in findings.collect(ENGAGEMENT, public_key=verified[2]) if g["id"] == f["id"]]
    assert after["status"] == "dropped"


def test_an_older_renderer_reads_the_chain_without_them_and_its_bytes_do_not_move(home, verified):
    from knight import report

    shop(SMUGGLE_CALL)
    judged(by_word("te-cl"), [shop(SMUGGLE_CALL, run_id="v1") for _ in range(3)])
    for renderer in report.NO_RANGE_PART:
        model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES), renderer)
        text = report.render(model, "full")
        text = text.decode() if isinstance(text, bytes) else str(text)
        assert "smuggling at this port" not in text and "No finding was verified as of audit chain entry" in text.replace("\\", ""), renderer
    assert "smuggling at this port" in tiers(verified)["full"]


@pytest.mark.parametrize("over", [{"checks": {"check": "te-cl"}}, {"checks": ["te-cl"]}, {"profile": "other"}, {"origin": None}],
                         ids=["no list", "no records", "another profile", "no origin"])
def test_a_record_of_theirs_no_reading_can_read_stops_no_report_that_was_signed_before_them(home, verified, over):
    # For a finding type as for a lane: the reading is newer than the report. Failed before: the listing stopped.
    from knight import report

    shop(SMUGGLE_CALL, **over)
    for renderer in report.NO_RANGE_PART:
        assert findings.collect_complete(ENGAGEMENT, without=report.left_out(renderer)) == []
        assert report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES), renderer).renderer == renderer
    # A reader that knows them still stops, by name.
    with pytest.raises(findings.FindingError):
        findings.collect_complete(ENGAGEMENT, without=report.left_out(report.RENDERER))


def test_a_closed_word_of_either_scan_is_not_taken_for_the_targets_unless_another_record_holds_it(home, verified):
    """The report learns every text a run record holds, to replace it in the sanitized tier. Failed before: these two tools'
    own closed words were learned too, so `cookies` or `abandoned` was replaced in Knight's own sentences, and lint refused
    the client's copy of a report with one of these findings, whose title names the check."""
    from knight import report

    shop(SMUGGLE_CALL)
    shop(CACHE_CALL)

    def learned(renderer: str = report.RENDERER) -> set[str]:
        model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES), renderer, public_key=verified[2])
        return {v.text for v in model.hidden}

    closed = {*parse.SMUGGLEX_CHECKS, *parse.WCVS_TECHNIQUES.values()}
    assert not closed & learned()
    # An older report learned them and keeps its bytes.
    assert {"te-cl", "cookies"} <= learned("knight.report/14")
    # The parameter finder's name `cookies`, in the same field, is the target's. (`headers` is a parser's field name too, which no
    # version learns: report._record_words.)
    shop(SMUGGLE_CALL, run_id="p1", tool="param-finder", profile="guess", checks=[
        {"record": "page", "port": 8080, "names": 40, "unresolved": 0, "changed": []}, {"record": "name", "name": "cookies"}])
    assert closed & learned() == {"cookies"}


def test_an_unreadable_record_of_these_two_tools_excuses_their_own_verdicts_alone(home):
    # Failed before: one such record turned the check off for every entry.
    without = tuple(findings.SCAN_KINDS)
    scan(SMUGGLE_CALL)
    f = by_word("te-cl")
    scan(SMUGGLE_CALL, run_id="b1", checks={"check": "te-cl"})
    judged(f, [rescan() for _ in range(3)], finding="F-" + "1" * 24)
    assert findings.collect(ENGAGEMENT, without=without) == []
    # The same words on calls of another tool are a verdict on a finding nobody reported.
    others = [scan(SMUGGLE_CALL, run_id="n1", lane="scout", tool="nmap", profile="top", checks=None)]
    v = judged(f, others, "finding_replay_inconclusive", finding="F-" + "2" * 24)
    with pytest.raises(findings.FindingError, match=f"audit entry {v['seq']} is a finding_replay_inconclusive verdict for .*which no record"):
        findings.collect(ENGAGEMENT, without=without)


def test_the_scorer_and_the_results_file_take_a_report_that_holds_one(home, verified):
    from knight import report, sarif

    shop(SMUGGLE_CALL)
    judged(by_word("te-cl"), [shop(SMUGGLE_CALL, run_id="v1") for _ in range(3)])
    model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES))
    whole = sarif.document(model, verified[0])
    document = json.dumps(whole)
    # Failed before: a verified one was only a number in the note on work SARIF names no rule for, at level none, so a
    # scanner that stops at an error passed it by. It is counted by its kind, and names no finding.
    (held,) = [r for r in whole["runs"][0]["results"] if r["ruleId"] == "knight/web/request_smuggling"]
    assert (held["kind"], held["level"], held["properties"]) == ("fail", "error", {"type": "request_smuggling", "findings": 2, "verified": 1})
    assert not any("other_source" in r["ruleId"] for r in whole["runs"][0]["results"])
    assert "web.request_smuggling" not in document and "smuggling at this port" not in document
