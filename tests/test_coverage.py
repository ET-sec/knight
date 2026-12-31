"""The coverage map: each place of an engagement takes one closed word from the report's own
model, a gap is section 7's own line, and nothing is counted twice.

The engagements are built with the helpers of tests/test_findings.py and tests/test_report.py, the way the run loop and
`knight verify` write records and chain entries. The module is imported inside each test, so a missing one fails each
test on its own rather than the collection."""

import ast
import dataclasses
import importlib
import json
import re
from html.parser import HTMLParser
from pathlib import Path

import pytest
import sealed
import yaml

from knight import asked, audit, cli, output, records, report, run, scope
from test_findings import APPROVED, ENGAGEMENT, SCAN, csp_at_root, probe_scan, replay, scan, verdict
from test_report import EXAMPLE, NOTES, OPEN_PORT, asked_of, kept_call, keys, older_fixed, refused_call, signed, verified_csp  # noqa: F401 - fixtures
from test_run import home  # noqa: F401 - fixture

ROOT = Path(__file__).resolve().parents[1]
TARGET = SCAN["target"]
FULL = {"asked": 100, "unanswered": 0}
NONE = {"asked": 100, "unanswered": 100}
SOME = {"asked": 100, "unanswered": 3}
WORDS = {"tested", "scanned", "tested_in_part", "scanned_in_part", "no_answer", "not_finished", "found_not_tested", "not_tried"}


def coverage():
    return importlib.import_module("knight.coverage")


def model_of(signed, at=None):
    return report.build(ENGAGEMENT, scope.verify(*signed), at, report.load_notes(NOTES))


def mapped(signed, at=None):
    return coverage().make(model_of(signed, at), scope.verify(*signed))


def doc_of(signed, at=None):
    return coverage().document(mapped(signed, at))


def clean_of(signed):
    model = model_of(signed)
    return coverage().sanitize(coverage().make(model, scope.verify(*signed)), model)


def signed_for(tmp_path, keys, **changes):  # noqa: F811 - the fixture's value
    """The example scope with `changes` laid over it, signed with the test's throwaway key."""
    doc = yaml.safe_load(EXAMPLE.read_text(encoding="utf-8"))
    doc["scope"].update(changes)
    path = tmp_path / "changed.yaml"
    path.write_text(yaml.safe_dump(doc), encoding="utf-8")
    scope.sign(path, keys[0])
    return path, keys[1]


def on(target, run_id, tool="nmap", lane="scout", profile=None, inputs=None, address=None, assets=(), given=None, **extra):
    """A finished call on `target`, as asked_of files one on the lab's own; `given` is what the harness added to the call."""
    call = {"engagement": ENGAGEMENT, "run_id": run_id, "lane": lane, "tool": tool, "profile": profile, "target": target,
            "inputs": inputs or {"port_profile": "top100"}, "resolved_address": address or target, **(given or {})}
    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, run_id.encode())
    run.write_record(run.Result("done", call, evidence_sha256=ev, assets=list(assets)), extra)


def probed(run_id="s1", port=3000, requests=FULL, **more):
    """A finished scan that looks for a weakness at one port of the lab's target."""
    asked_of(run_id, tool="smugglex", lane="web", profile="scan", inputs={"port": port}, requests=requests, **more)


def the_target(doc, name=TARGET):
    (one,) = [t for t in doc["targets"] if t["name"] == name]
    return one


def box(doc, port, name=TARGET):
    (one,) = [b for b in the_target(doc, name)["places"] if b["port"] == port]
    return one


def boxes(doc):
    return [b for t in doc["targets"] for b in t["places"]]


def section_7(signed):
    return [line for line in model_of(signed).sections[6].lines if line.style == "fact"]


def test_a_scan_answered_in_full_reads_as_tested_and_one_that_was_not_reads_as_in_part(home, signed):
    probed()
    doc = doc_of(signed)
    assert (the_target(doc)["word"], box(doc, 3000)["word"]) == ("tested", "tested")
    asked_of("n1", requests=FULL)
    doc = doc_of(signed)
    assert (the_target(doc)["word"], box(doc, None)["word"], box(doc, 3000)["word"]) == ("tested", "scanned", "tested")
    asked_of("n2", inputs={"port_profile": "top1000"}, requests=SOME)
    doc = doc_of(signed)
    assert (the_target(doc)["word"], box(doc, None)["word"]) == ("tested_in_part", "scanned_in_part")


# Failed before: an address only a port scan ran at read "tested in part: nmap", and nothing had tested it.
def test_what_only_a_port_scan_ran_at_reads_as_scanned_in_part_until_a_test_ran_there(home, signed):
    asked_of("n1", requests=SOME)
    doc, clean = doc_of(signed), coverage().document(clean_of(signed))
    assert (the_target(doc)["word"], box(doc, None)["word"], [t["word"] for t in box(doc, None)["tests"]]) == ("scanned_in_part",) * 2 + (["scanned_in_part"],)
    (one,) = clean["targets"]
    assert (one["word"], [(b["word"], [t["word"] for t in b["tests"]]) for b in one["places"]]) == ("scanned_in_part", [("scanned_in_part", ["scanned_in_part"])])
    for made in (mapped(signed), clean_of(signed)):
        page = coverage().page(made).decode()
        assert "1 target: 1 scanned in part" in page and "scanned in part: nmap" in page and "tested in part: " not in page
    probed(requests=NONE)
    assert [the_target(doc_of(signed))["word"], box(doc_of(signed), None)["word"]] == ["tested_in_part", "scanned_in_part"]


def test_a_name_with_a_signed_address_nobody_called_reads_as_scanned_in_part_after_a_scan_alone(home, tmp_path, keys):
    signed = signed_for(tmp_path, keys, resolved={TARGET: [APPROVED, "172.18.0.9"]})
    asked_of("n1", requests=FULL)
    assert (the_target(doc_of(signed))["word"], box(doc_of(signed), None)["word"]) == ("scanned_in_part", "scanned")


def test_a_call_on_a_binary_stands_at_no_place():
    # A call of lane re names an artifact and no target. Failed before: it stood at a host called none.
    module = coverage()
    binary = module._Call(7, {"lane": "re", "tool": "ghidra", "profile": "export", "artifact": "a" * 64}, None)
    held, stands = module._places([binary], [])
    assert held == {} and stands == {}


def test_the_two_words_for_a_place_left_open_differ_in_shape_and_not_by_color_alone():
    marks = {word: re.sub(r"#[0-9a-f]{6}", "", coverage()._mark(word, 0, 0)) for word in WORDS}
    assert len(set(marks.values())) == len(WORDS)


# Each of these read as tested, and no call there had looked for a weakness.
@pytest.mark.parametrize("ports", [{"port_profile": "top100"}, {"port_profile": "listed", "ports": "22"}])
def test_a_port_scan_alone_reads_as_scanned_and_says_how_much_it_asked(home, signed, ports):
    asked_of("n1", inputs=ports, requests={"asked": 1, "unanswered": 0})
    doc = doc_of(signed)
    assert (the_target(doc)["word"], box(doc, None)["word"], box(doc, None)["tests"][0]["asked"]) == ("scanned", "scanned", 1)
    page = coverage().page(mapped(signed)).decode()
    assert "1 target: 1 scanned, not tested" in page and ", 1 asked</td>" in page


@pytest.mark.parametrize(("lane", "tool", "profile"), [("scout", "agent-probe", "fingerprint"), ("web", "api-map", "static"), ("web", "scrapling", "fetch"),
                                                       ("infra", "nuclei", "detect")])
def test_a_tool_that_only_finds_out_what_is_there_never_makes_a_port_read_as_tested(home, signed, lane, tool, profile):
    asked_of("n1", assets=[OPEN_PORT], requests=FULL)
    asked_of("f1", tool=tool, lane=lane, profile=profile, inputs={"port": 3000}, requests={"asked": 10, "unanswered": 0})
    doc = doc_of(signed)
    assert box(doc, 3000)["word"] == "found_not_tested" and [t["word"] for t in box(doc, 3000)["tests"]] == ["scanned"]
    assert the_target(doc)["word"] == "scanned_in_part"
    probed()
    assert (box(doc_of(signed), 3000)["word"], the_target(doc_of(signed))["word"]) == ("tested", "tested")


def test_a_port_a_fingerprint_was_only_half_answered_at_is_still_not_said_to_be_tested_in_part(home, signed):
    asked_of("f1", tool="agent-probe", profile="fingerprint", inputs={"port": 3000}, requests=SOME)
    doc = doc_of(signed)
    assert (box(doc, 3000)["word"], [t["word"] for t in box(doc, 3000)["tests"]]) == ("found_not_tested", ["scanned_in_part"])


def test_every_tool_with_a_profile_is_judged_as_one_that_looks_for_a_weakness_or_not():
    # A new tool or profile stands in none of these, so somebody has to say which it is before it lands.
    only_finds = {("infra", "nuclei", "detect"), ("infra", "nuclei", "services"), ("scout", "nmap", None), ("scout", "naabu", None), *(("scout", "nmap-scripts", name) for name in ("look", "chosen", "fragile", "guest")),
                  ("scout", "agent-probe", "fingerprint"), ("web", "scrapling", "fetch"),
                  ("web", "playwright", "browse"), ("web", "playwright", "workflow"), ("web", "stealth", "crawl"), ("web", "api-map", "static"),
                  ("web", "api-map", "browser"), ("web", "param-finder", "guess"),
                  # These look for weaknesses, and Knight has no reader for them, so nothing reads as tested by them.
                  ("web", "graphql-cop", "checks"),
                  ("web", "sqlmap", "detect-risk1"), ("web", "sqlmap", "detect-risk2"), ("web", "sqlmap", "detect-risk3"), ("web", "ffuf", "dir"), ("web", "ffuf", "params"), ("web", "grpcurl", "list")}
    seen = set()
    for path in sorted((ROOT / "profiles").glob("*/*.yaml")):
        lane, (tool, _dot, profile) = path.parent.name, path.stem.partition(".")
        if lane == "osint":
            continue
        data = {"lane": lane, "tool": tool, "profile": profile or None}
        ways = [coverage()._seeks(data), asked._stands_in(data, asked.LOOKS_FOR_NOTHING), tuple(data.values()) in only_finds]
        assert ways.count(True) == 1, (data, ways)
        seen.add((lane, tool, data["profile"]))
    assert only_finds <= seen and all(any(row == one[: len(row)] for one in seen) for row in coverage().SEEKS)


# Failed before: a call whose output nobody reads made its target read as scanned, though nothing shows that it said a word.
@pytest.mark.parametrize(("tool", "profile"), [("sqlmap", "detect-risk1"), ("graphql-cop", "checks")])
def test_a_target_only_an_unread_call_named_reads_as_one_that_gave_no_answer(home, signed, tool, profile):  # noqa: F811 - the fixture's value
    kept_call("k1", tool, profile, b"")
    doc = doc_of(signed)
    assert (the_target(doc)["word"], box(doc, 3000)["word"]) == ("no_answer", "no_answer")


# Section 7 said that the planner had left something out at the target, and the target read as tested.
@pytest.mark.parametrize("why", ["3 more HTTP origins wait for the next plan", "port 8443 speaks a scheme the fingerprint probe does not send, so no rule probes it"])
def test_a_target_the_planner_left_something_out_of_holds_its_line_and_never_reads_as_tested(home, tmp_path, keys, why):
    signed = signed_for(tmp_path, keys, targets=[TARGET, "192.0.2.0/24"])
    probed()
    assert the_target(doc_of(signed))["word"] == "tested"
    audit.append(ENGAGEMENT, "plan", {"rules": "web-1", "skipped": [{"entry": entry, "why": why} for entry in (TARGET, "192.0.2.9", "gone.lab.test")]})
    doc = doc_of(signed)
    assert the_target(doc)["word"] == "tested_in_part"
    said = {name: [doc["gaps"][n]["says"] for n in held] for name, held in
            ((TARGET, the_target(doc)["gaps"]), ("range", the_target(doc, "192.0.2.0/24")["gaps"]), ("apart", doc["elsewhere"]))}
    assert [len(lines) for lines in said.values()] == [1, 2, 1] and all(why in lines[-1] for lines in said.values())
    assert "gone.lab.test" in said["apart"][0]


# A signed address nobody called was nowhere on the map, and its name read as tested.
def test_a_name_with_a_signed_address_nobody_called_never_reads_as_tested(home, tmp_path, keys):
    out = {"excluded": ["172.18.0.8"], "flagged_decoys": ["172.18.0.7"]}
    signed = signed_for(tmp_path, keys, resolved={TARGET.upper(): [APPROVED, "172.18.0.9", "172.18.0.8", "172.18.0.7"], "gone.lab.test": ["172.18.0.6"]}, **out)
    refused_call(target="offscope.lab.test", run_id="off")
    assert (the_target(doc_of(signed))["word"], the_target(doc_of(signed))["addresses"]) == ("not_tried", {"called": 0, "of": 2})
    probed()
    one = the_target(doc_of(signed))
    assert (one["word"], one["addresses"], [b["word"] for b in one["places"]]) == ("tested_in_part", {"called": 1, "of": 2}, ["tested"])
    assert "calls named 1 of 2 addresses" in coverage().page(mapped(signed)).decode()
    probed("s2", address="172.18.0.9")
    assert (the_target(doc_of(signed))["word"], the_target(doc_of(signed))["addresses"]) == ("tested", {"called": 2, "of": 2})


AI = {"id": "helpdesk", "target": TARGET, "provider": "self", "provider_risk_accepted": True, "port": 8000, "path": "/v1/chat", "shape": "rest_json"}
MCP = {"id": "tools-one", "target": TARGET, "scheme": "http", "port": 8001, "path": "/mcp", "transport": "streamable_http"}
API = {"id": "shop-api", "target": TARGET, "scheme": "http", "port": 8002, "base_path": "/", "kind": "openapi", "format": "json", "sha256": "a" * 64, "bytes": 10,
       "methods": ["read"], "values": ["fixed"]}


# So was an endpoint the scope signs by its port.
@pytest.mark.parametrize(("listed", "field", "entry", "by"), [
    ("ai_endpoints", "ai_endpoint", AI, ("ai", "garak", "fixed-probes")), ("mcp_servers", "mcp_server", MCP, ("mcp", "mcp-fuzz", "protocol")),
    ("api_definitions", "api_definition", API, ("web", "zap", "api"))])
def test_a_signed_endpoint_no_test_named_is_on_the_map_and_keeps_its_target_from_reading_tested(home, tmp_path, keys, listed, field, entry, by):
    signed = signed_for(tmp_path, keys, **{listed: [entry]})
    port, (lane, tool, profile) = entry["port"], by
    probed()
    doc = doc_of(signed)
    assert (box(doc, port)["word"], box(doc, port)["tests"], the_target(doc)["word"]) == ("not_tried", [], "tested_in_part")
    (left,) = box(doc, port)["signed_not_tested"]
    assert left.endswith(entry["id"]) and f"{left}: signed, and no test named it" in coverage().page(mapped(signed)).decode()
    # A call to its port that names another id, or none, or a tool that looks for no weakness, does not speak for it.
    on(TARGET, "o1", lane="web", tool="smugglex", profile="scan", inputs={"port": port}, address=APPROVED, requests=FULL)
    on(TARGET, "o2", lane="ai", tool="canary-plant", profile="plant", address=APPROVED, given={"egress_port": port, field: entry["id"]})
    doc = doc_of(signed)
    assert (box(doc, port)["word"], box(doc, port)["signed_not_tested"]) == ("tested_in_part", [left])
    on(TARGET, "o3", lane=lane, tool=tool, profile=profile, address=APPROVED, given={"egress_port": port, field: entry["id"]}, requests=FULL)
    assert box(doc_of(signed), port)["signed_not_tested"] == []


def test_a_signed_endpoint_a_scan_found_open_is_found_and_not_tested(home, tmp_path, keys):
    signed = signed_for(tmp_path, keys, ai_endpoints=[AI])
    asked_of("n1", assets=[{**OPEN_PORT, "port": 8000}], requests=FULL)
    assert [(b["port"], b["address"], b["word"]) for b in the_target(doc_of(signed))["places"]] == [(None, APPROVED, "scanned"), (8000, APPROVED, "found_not_tested")]


def test_a_call_that_finished_on_a_target_that_never_answered_is_not_tested(home, signed):
    # The plan's own rule, a finished call whose record the chain vouches for, called this one tested.
    asked_of("n1", requests=NONE)
    doc = doc_of(signed)
    assert (the_target(doc)["word"], box(doc, None)["word"]) == ("no_answer", "no_answer")


def test_an_older_record_that_holds_no_count_is_never_tested(home, signed):
    asked_of("n1", assets=[OPEN_PORT])
    assert box(doc_of(signed), None)["word"] == "scanned_in_part"


def test_a_scope_target_with_no_call_is_not_tried_and_one_whose_calls_all_ended_early_is_not_finished(home, tmp_path, keys):
    signed = signed_for(tmp_path, keys, targets=[TARGET, "other.lab.test"])
    refused_call()
    doc = doc_of(signed)
    assert the_target(doc, "other.lab.test")["word"] == "not_tried" and the_target(doc, "other.lab.test")["places"] == []
    assert the_target(doc)["word"] == "not_finished"
    # Section 7's line on a target stands at the target, whatever chain entry its claim happens to rest on.
    for name in (TARGET, "other.lab.test"):
        (n,) = the_target(doc, name)["gaps"]
        assert doc["gaps"][n]["says"] == f"Target {name}: no call ran to completion."


def ran(status="done", body=None, **data):
    given = {"lane": "scout", "tool": "nmap", "profile": None, "target": TARGET, "status": status, **data}
    return coverage()._Call(7, given, ({"requests": FULL, **(body or {})}) if status in ("done", "failed") else None)


def test_the_word_of_a_place_comes_from_its_calls_and_never_from_the_gaps_alone(home):
    word = coverage()._word
    weak = {"lane": "web", "tool": "smugglex", "profile": "scan"}
    assert word([ran(**weak)], {}) == "tested" and word([ran()], {}) == "scanned" and word([ran(), ran(**weak)], {}) == "tested"
    assert (word([ran()], {7: [0]}), word([ran(**weak)], {7: [0]})) == ("scanned_in_part", "tested_in_part")
    # A tool nobody has judged yet leaves no place green.
    assert word([ran(lane="web", tool="nuclei", profile="tomorrow")], {}) == "scanned"
    # A call that did not finish keeps the place from reading tested even if no line of section 7 named it.
    for status in ("failed", "refused", "halted", "abandoned", "started"):
        assert word([ran(**weak), ran(status)], {}) == "tested_in_part", status
        assert word([ran(status)], {}) == "not_finished", status
        assert word([ran(), ran(status)], {}) == "scanned_in_part", status
        # A test that was refused never ran. One that ended early ran, and may have looked at the place.
        assert word([ran(), ran(status, **weak)], {}) == ("scanned_in_part" if status == "refused" else "tested_in_part"), status
    assert word([], {}) == "found_not_tested"
    # Section 7 names an MCP server's unread tools in a line of its own, so asked.looks leaves the scan out; it looks all the same.
    assert word([ran(lane="mcp", tool="mcp-scan", profile="inspect")], {}) == "tested"


def test_a_call_stands_at_its_port_input_or_the_port_the_run_loop_opened_for_it(home):
    port = coverage()._port
    assert port({"call": {"inputs": {"port": 8443}, "egress_port": 3000}}) == 8443
    assert port({"call": {"inputs": {}, "egress_port": 3000}}) == 3000
    for body in (None, {}, {"call": None}, {"call": {"inputs": None}}, {"call": {"inputs": {"port": True}}}, {"call": {"inputs": {"ports": "80"}}}):
        assert port(body) is None, body


def test_a_started_call_with_no_outcome_stands_on_the_map(home, signed):
    asked_of("n1", requests=FULL)
    started = audit.append(ENGAGEMENT, "call_started", {"call_id": "c" * 32, "run_id": "s1", "lane": "scout", "tool": "naabu", "plan": None,
                                                        "daemon": {}, "target": TARGET, "address": APPROVED})
    doc = doc_of(signed)
    assert box(doc, None)["word"] == "scanned_in_part" and doc["calls"] == 2
    (row,) = [t for t in box(doc, None)["tests"] if started["seq"] in t["entries"]]
    assert row["word"] == "not_finished" and doc["gaps"][row["gaps"][0]]["says"].startswith("Started, no outcome recorded at this head: ")


def test_a_refused_call_with_no_address_joins_its_targets_one_address(home, signed):
    asked_of("n1", requests=FULL)
    refused_call()
    assert [(b["address"], b["port"]) for b in the_target(doc_of(signed))["places"]] == [(APPROVED, None)]
    # With two addresses known nobody can say which it was, so it stands at neither.
    asked_of("n2", address="172.18.0.3", requests=FULL)
    assert [b["address"] for b in the_target(doc_of(signed))["places"]] == [None, APPROVED, "172.18.0.3"]


def test_a_gap_that_rests_on_no_call_is_listed_apart(home, signed):
    asked_of("n1", requests=FULL)
    audit.append(ENGAGEMENT, "osint_query", {"run_id": "o1", "source": "crtsh", "subject_kind": "domain", "subject": "example.com", "status": "failed",
                                             "reasons": ["no reply"]})
    doc = doc_of(signed)
    (n,) = doc["elsewhere"]
    assert doc["gaps"][n]["says"].startswith("OSINT query failed: source crtsh") and the_target(doc)["word"] == "scanned"


def test_an_open_port_no_test_named_is_found_and_keeps_its_target_from_reading_tested(home, signed):
    asked_of("n1", assets=[OPEN_PORT, {**OPEN_PORT, "port": 22, "state": "closed"}], requests=FULL)
    doc = doc_of(signed)
    assert box(doc, 3000)["word"] == "found_not_tested" and box(doc, 3000)["tests"] == []
    assert the_target(doc)["word"] == "scanned_in_part"
    # A closed port is an answer and no place to test.
    assert [b["port"] for b in the_target(doc)["places"]] == [None, 3000]


def test_an_open_udp_port_is_a_place_of_its_own_that_no_tcp_test_colors(home, signed):
    asked_of("n1", assets=[{**OPEN_PORT, "port": 53}, {**OPEN_PORT, "port": 53, "protocol": "udp"}], requests=FULL)
    probed(port=53)
    places = {b["protocol"]: b["word"] for b in the_target(doc_of(signed))["places"] if b["port"] == 53}
    assert places == {"tcp": "tested", "udp": "found_not_tested"}
    assert "port 53/udp" in coverage().page(mapped(signed)).decode()


def test_a_call_that_names_a_port_stands_at_that_port_alone(home, signed):
    asked_of("n1", assets=[OPEN_PORT], requests=FULL)
    probed()
    doc = doc_of(signed)
    assert box(doc, 3000)["word"] == "tested" and [t["calls"] for t in box(doc, 3000)["tests"]] == [1]
    assert [t["calls"] for t in box(doc, None)["tests"]] == [1]
    assert the_target(doc)["word"] == "tested"


def test_a_tool_that_looks_for_nothing_never_makes_a_port_read_as_tested(home, signed):
    asked_of("n1", assets=[OPEN_PORT], requests=FULL)
    asked_of("l1", tool="signin", lane="web", profile="account", inputs={"port": 3000})
    doc = doc_of(signed)
    assert box(doc, 3000)["word"] == "found_not_tested" and [t["calls"] for t in box(doc, 3000)["tests"]] == [1]


def test_every_call_stands_in_one_place_and_none_is_counted_twice(home, signed):
    verified_csp()
    asked_of("n1", assets=[OPEN_PORT], requests=SOME)
    asked_of("n2", assets=[{**OPEN_PORT, "address": "172.18.0.3"}], address="172.18.0.3", requests=FULL)
    refused_call()
    refused_call(target="offscope.lab.test", run_id="off")
    doc = doc_of(signed)
    held = [seq for b in boxes(doc) for t in b["tests"] for seq in t["entries"]]
    calls = [e["seq"] for e in audit.entries(ENGAGEMENT) if e["kind"] == "call"]
    assert sorted(held) == calls and len(set(held)) == len(held)
    assert sum(t["calls"] for b in boxes(doc) for t in b["tests"]) == len(calls) == doc["calls"]


def test_the_map_holds_every_line_of_section_7_once_and_no_other_gap(home, tmp_path, keys):
    signed = signed_for(tmp_path, keys, targets=[TARGET, "other.lab.test"])
    asked_of("n1", assets=[OPEN_PORT], requests=SOME)
    probed(requests=NONE)
    refused_call()
    model = model_of(signed)
    ids = report.claim_ids(model)
    said = ["".join(p if isinstance(p, str) else p.text or "(empty)" for p in line.parts) for line in section_7(signed)]
    doc = doc_of(signed)
    assert [g["says"] for g in doc["gaps"]] == said and len(said) >= 4
    assert [g["claim"] for g in doc["gaps"]] == [ids[line.claim] for line in section_7(signed)]
    # Each gap is reached from a place, a target or the list of what stands nowhere.
    cited = {n for b in boxes(doc) for t in b["tests"] for n in t["gaps"]} | {n for t in doc["targets"] for n in t["gaps"]} | set(doc["elsewhere"])
    assert cited == set(range(len(said)))


def test_a_place_with_a_gap_never_reads_as_tested_and_one_that_reads_tested_has_none(home, signed):
    asked_of("n1", assets=[OPEN_PORT], requests=SOME)
    probed()
    refused_call()
    places = boxes(doc_of(signed))
    assert [b["word"] for b in places] == ["scanned_in_part", "tested"]
    for b in places:
        assert (b["word"] == "tested") == (not any(t["gaps"] for t in b["tests"])), b


def test_a_later_whole_run_of_the_same_job_makes_the_place_read_as_tested(home, signed):
    probed("s1", requests=SOME)
    assert box(doc_of(signed), 3000)["word"] == "tested_in_part"
    probed("s2", requests=FULL)
    assert box(doc_of(signed), 3000)["word"] == "tested"


def test_one_address_of_a_range_never_makes_the_range_read_as_tested(home, tmp_path, keys):
    signed = signed_for(tmp_path, keys, targets=["192.0.2.0/24"])
    on("192.0.2.7", "n1", lane="web", tool="smugglex", profile="scan", inputs={"port": 80}, requests=FULL)
    doc = doc_of(signed)
    one = the_target(doc, "192.0.2.0/24")
    # The range's own line of section 7 stands at the range, and the client's map says it as the client's report does.
    assert [doc["gaps"][n]["says"].partition(" in scope")[0] for n in one["gaps"]] == ["Called in part: target 192.0.2.0/24: of its 256 addresses"]
    (hidden,) = coverage().document(clean_of(signed))["gaps"]
    assert hidden["says"].endswith(": not every address in scope is shown to have answered, so nothing is shown of the others.")
    assert one["word"] == "tested_in_part" and one["addresses"] == {"called": 1, "of": 256}
    assert [b["word"] for b in one["places"]] == ["tested"]


def test_a_range_reads_as_tested_once_every_address_the_scope_leaves_in_it_was(home, tmp_path, keys):
    signed = signed_for(tmp_path, keys, targets=["192.0.2.0/31"], excluded=["192.0.2.1"])
    on("192.0.2.0", "n1", lane="web", tool="smugglex", profile="scan", inputs={"port": 80}, requests=FULL)
    one = the_target(doc_of(signed), "192.0.2.0/31")
    assert (one["word"], one["addresses"], one["gaps"]) == ("tested", {"called": 1, "of": 1}, [])


def test_a_place_two_scope_entries_cover_stands_under_the_narrower_and_counts_for_both(home, tmp_path, keys):
    signed = signed_for(tmp_path, keys, targets=["192.0.2.0/24", "192.0.2.7"])
    on("192.0.2.7", "n1", lane="web", tool="smugglex", profile="scan", inputs={"port": 80}, requests=FULL)
    doc = doc_of(signed)
    assert [len(the_target(doc, name)["places"]) for name in ("192.0.2.0/24", "192.0.2.7")] == [0, 1]
    assert [the_target(doc, name)["word"] for name in ("192.0.2.0/24", "192.0.2.7")] == ["tested_in_part", "tested"]


def test_a_call_to_a_name_the_scope_does_not_hold_stands_apart_and_colors_no_target(home, signed):
    probed()
    refused_call(target="offscope.lab.test", run_id="off")
    doc = doc_of(signed)
    assert the_target(doc)["word"] == "tested"
    (apart,) = [t for t in doc["targets"] if not t["in_scope"]]
    assert apart["word"] == "not_finished" and [b["name"] for b in apart["places"]] == ["offscope.lab.test"]


def test_a_finding_is_a_mark_beside_the_word_and_each_is_counted_at_one_place(home, signed):
    scan()
    f = csp_at_root()
    doc = doc_of(signed)
    candidates = sum(b["findings"]["candidates"] for b in boxes(doc))
    assert candidates > 1 and sum(b["findings"]["verified"] for b in boxes(doc)) == 0
    verdict("finding_replayed", f, replay(f, "10038-positive.jsonl"))
    doc = doc_of(signed)
    marked = box(doc, 3000)
    assert marked["findings"] == {"verified": 1, "not_shown_fixed": 0, "candidates": candidates - 1}
    # ZAP's baseline leaves no count in this older record, so a proven finding does not make its port read as tested.
    assert marked["word"] == "tested_in_part"
    summary = "".join(str(p) for line in model_of(signed).sections[0].lines for p in line.parts)
    assert "Verified findings: 1." in summary and f": {candidates - 1}." in summary


def test_a_blind_probe_nobody_confirmed_is_no_mark(home, signed):
    probe_scan(("/ftp", "q", "d8f3f63c-b203-4f4d-8deb-d958cb8d2ae3"))  # gitleaks:allow (a stand-in callback token that opens nothing)
    assert sum(sum(b["findings"].values()) for b in boxes(doc_of(signed))) == 0


def test_a_finding_called_fixed_and_not_shown_fixed_is_a_mark_of_its_own(home, signed, monkeypatch, tmp_path):
    older_fixed(monkeypatch, tmp_path)
    assert box(doc_of(signed), 3000)["findings"]["not_shown_fixed"] == 1


def test_the_words_are_a_closed_set_and_the_page_explains_each(home, signed):
    assert set(coverage().WORDS) == WORDS
    asked_of("n1", assets=[OPEN_PORT], requests=SOME)
    page = coverage().page(mapped(signed)).decode()
    for _word, (shown, meaning) in coverage().WORDS.items():
        assert shown in page and output.html(meaning) in page


def test_the_same_head_gives_the_same_bytes_whatever_came_after_it(home, signed):
    asked_of("n1", assets=[OPEN_PORT], requests=SOME)
    head = audit.entries(ENGAGEMENT)[-1]["seq"]
    before = mapped(signed, head)
    kept = coverage().page(before), coverage().ledger(before)
    asked_of("n2", requests=FULL)
    after = mapped(signed, head)
    assert (coverage().page(after), coverage().ledger(after)) == kept
    assert json.loads(kept[1])["head"] == {"seq": head, "hash": audit.entries(ENGAGEMENT)[head - audit.entries(ENGAGEMENT)[0]["seq"]]["hash"]}


def test_making_a_map_writes_nothing_to_the_chain(home, signed):
    asked_of("n1", requests=FULL)
    before = audit.entries(ENGAGEMENT)
    coverage().page(clean_of(signed))
    assert audit.entries(ENGAGEMENT) == before


# --- the sanitized tier ----------------------------------------------------------------


def test_the_sanitized_map_holds_no_name_or_address_and_every_handle_is_the_reports_own(home, tmp_path, keys):
    signed = signed_for(tmp_path, keys, targets=[TARGET, "other.lab.test"], excluded=["secret.lab.test"], resolved={TARGET: [APPROVED], "secret.lab.test": []})
    asked_of("n1", assets=[{**OPEN_PORT, "service": "http", "product": "Juice Shop"}], requests=SOME)
    refused_call(reasons=(f"target {TARGET} at {APPROVED} was refused",))
    clean = clean_of(signed)
    handles = report._Handles(ENGAGEMENT)
    for raw in (coverage().page(clean).decode(), coverage().ledger(clean).decode()):
        for value in (TARGET, "other.lab.test", "secret.lab.test", APPROVED, "Juice Shop"):
            assert value not in raw, value
        assert handles.host(TARGET) in raw and handles.host("other.lab.test") in raw
    rendered = report.render(report.sanitize(model_of(signed), ENGAGEMENT), "sanitized").decode()
    assert handles.host(TARGET).replace("-", "\\-") in rendered or handles.host(TARGET) in rendered
    full, held = doc_of(signed), coverage().document(clean)
    assert [t["word"] for t in held["targets"]] == [t["word"] for t in full["targets"]] and held["calls"] == full["calls"]
    assert (full["out_of_scope"], held["out_of_scope"]) == ({"count": 1, "names": ["secret.lab.test"]}, {"count": 1, "names": []})
    assert (full["tier"], held["tier"]) == ("full", "sanitized")


def every_value(doc):
    """Each name, address, port, protocol, kind, service and count the full map's rows hold beside its words and its entry numbers."""
    for t in doc["targets"]:
        yield from [t["name"], *(t["addresses"] or {}).values()]
        for b in t["places"]:
            yield from [b["name"], b["address"], b["port"], b["service"], *b["stands"], *b["signed_not_tested"], *(one["asked"] for one in b["tests"])]


def said_in(raw, value):
    """Whether a text holds a value as a word of its own; Markdown escapes are taken out first."""
    return re.search(rf"(?<![A-Za-z0-9]){re.escape(str(value))}(?![A-Za-z0-9])", raw.replace("\\", "")) is not None


# The client's map drew each open port under its host's handle, and the client's report named none.
def test_the_clients_map_keeps_back_whatever_the_clients_report_keeps_back(home, tmp_path, keys):
    signed = signed_for(tmp_path, keys, targets=[TARGET, "192.0.2.0/21"], excluded=["secret.lab.test"], resolved={TARGET: [APPROVED, "172.18.0.9"], "secret.lab.test": []},
                        ai_endpoints=[{**AI, "port": 48000}])
    open_ports = [{**OPEN_PORT, "port": 43000, "service": "dc01-payroll", "product": "Acme Payroll"}, {**OPEN_PORT, "port": 48443, "service": "db.corp.example.com"}]
    asked_of("n1", assets=open_ports, requests={"asked": 7331, "unanswered": 0})
    probed(port=43000, requests={"asked": 7411, "unanswered": 0})
    asked_of("f1", tool="agent-probe", profile="fingerprint", inputs={"port": 48443}, requests={"asked": 7517, "unanswered": 0})
    on("192.0.2.77", "r1", requests={"asked": 7621, "unanswered": 0})
    refused_call(target="intranet.lab.test", run_id="off")
    verified_csp()
    model = model_of(signed)
    clean = coverage().sanitize(coverage().make(model, scope.verify(*signed)), model)
    reports = report.render(report.sanitize(model, ENGAGEMENT), "sanitized").decode()
    maps = coverage().page(clean).decode() + coverage().ledger(clean).decode()
    values = {v for v in every_value(doc_of(signed)) if v is not None and v != ""}
    assert {43000, 48443, 48000, 2048, 7331, 7411, 7517, 7621, TARGET, "192.0.2.77", APPROVED, "dc01-payroll", "db.corp.example.com"} <= values
    # The rule, over every value the full map holds: what the client's report does not say, the client's map does not say.
    kept_back = {v for v in values if not said_in(reports, v)}
    assert {43000, 48443, 48000, 2048, 7331, TARGET, APPROVED} <= kept_back
    small = {v for v in kept_back if type(v) is int and v < 100}
    assert {v for v in kept_back - small if said_in(maps, v)} == set()
    # The small counts, which a chain entry's number can equal, and the shape of what is left: one box a target, with a word and its tests.
    held = coverage().document(clean)
    assert [t["addresses"] for t in held["targets"]] == [None, None, None] and [len(t["places"]) for t in held["targets"]] == [1, 1, 1]
    assert {key for b in boxes(held) for key in b} == {"name", "word", "tests"}
    assert {key for b in boxes(held) for one in b["tests"] for key in one} == {"test", "word", "calls", "entries", "gaps"}
    assert held["findings"] == doc_of(signed)["findings"] and "Verified findings: 1." in reports.replace("\\", "")
    # No handle of an address Knight called either, so nobody can count them, and nothing left out stays behind in the object.
    # The range in the scope is a target, and its own name has a handle of that kind.
    signed_range = next(t["name"] for t in held["targets"] if t["name"].startswith("A-"))
    assert set(re.findall(r"A-[0-9a-f]{12}", maps)) == {signed_range[:14]}
    assert not any(said_in(str(parts), v) for parts in clean.labels for v in kept_back - small)
    assert set(re.findall(r"A-[0-9a-f]{12}", str(clean.labels))) == {signed_range[:14]}
    assert coverage().KEPT_BACK in " ".join(parsed(coverage().page(clean)).words)


def test_the_clients_map_folds_a_targets_places_into_one_box_that_never_says_more_than_the_full_one(home, signed):
    probed("s1", port=3000)
    probed("s2", port=3001, requests=NONE)
    asked_of("n1", requests=FULL)
    full, held = doc_of(signed), coverage().document(clean_of(signed))
    (one,) = the_target(held, held["targets"][0]["name"])["places"]
    assert one["word"] == the_target(full)["word"] == "tested_in_part"
    assert sorted((t["word"], t["calls"]) for t in one["tests"]) == [("scanned", 1), ("tested_in_part", 2)]
    assert sorted(seq for t in one["tests"] for seq in t["entries"]) == sorted(seq for b in boxes(full) for t in b["tests"] for seq in t["entries"])


def test_the_clients_map_never_says_in_part_of_a_tool_nothing_answered(home, signed):
    probed(requests=NONE)
    audit.append(ENGAGEMENT, "call_started", {"call_id": "c" * 32, "run_id": "s2", "lane": "web", "tool": "smugglex", "profile": "scan", "plan": None,
                                              "daemon": {}, "target": TARGET, "address": APPROVED})
    assert sorted(b["word"] for b in boxes(doc_of(signed))) == ["no_answer", "not_finished"]
    (one,) = boxes(coverage().document(clean_of(signed)))
    assert (one["word"], [(t["word"], t["calls"]) for t in one["tests"]]) == ("no_answer", [("no_answer", 2)])


def test_the_clients_map_folds_the_places_of_a_name_the_scope_does_not_hold_by_the_same_rule(home, signed):
    def word():
        (apart,) = [t for t in coverage().document(clean_of(signed))["targets"] if not t["in_scope"]]
        return [b["word"] for b in apart["places"]]
    on("offscope.lab.test", "o1", address="192.0.2.8", assets=[{**OPEN_PORT, "target": "offscope.lab.test", "address": "192.0.2.8"}], requests=FULL)
    assert word() == ["scanned_in_part"]
    on("offscope.lab.test", "o2", lane="web", tool="smugglex", profile="scan", address="192.0.2.8", inputs={"port": 3000}, requests=NONE)
    assert word() == ["tested_in_part"]


def test_a_map_is_made_once_from_the_full_model_and_its_own_scope(home, tmp_path, signed, keys):
    asked_of("n1", requests=FULL)
    model, verified = model_of(signed), scope.verify(*signed)
    with pytest.raises(coverage().CoverageError, match="full model"):
        coverage().make(report.sanitize(model, ENGAGEMENT), verified)
    other = scope.verify(*signed_for(tmp_path, keys, targets=["other.lab.test"]))
    with pytest.raises(coverage().CoverageError, match="not the one"):
        coverage().make(model, other)
    older = report.build(ENGAGEMENT, verified, None, report.load_notes(NOTES), "knight.report/12")
    with pytest.raises(coverage().CoverageError, match=r"knight\.report/12"):
        coverage().make(older, verified)
    moved = dataclasses.replace(model, head={**model.head, "hash": "0" * 64})
    with pytest.raises(coverage().CoverageError, match="changed under the map"):
        coverage().make(moved, verified)
    made = coverage().make(model, verified)
    clean = coverage().sanitize(made, model)
    for wrong, of in ((clean, model), (made, moved), (made, dataclasses.replace(model, engagement="another-1"))):
        with pytest.raises(coverage().CoverageError, match="the full map and the model"):
            coverage().sanitize(wrong, of)


# --- the page --------------------------------------------------------------------------


class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags, self.held, self.words = [], [], []

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        self.held += [(tag, name, value) for name, value in attrs]

    def handle_data(self, data):
        self.words.append(data)


def parsed(raw):
    page = Page()
    page.feed(raw.decode())
    return page


def test_html_escapes_every_markup_character_and_every_control_character():
    assert output.html("<b a=\"1\" c='2'>&") == "&lt;b a=&quot;1&quot; c=&#x27;2&#x27;&gt;&amp;"
    assert output.html("a\x1b[2J\u202eb\n") == "a\\x1b[2J\\u202eb\\x0a"
    assert output.html(None) == "" and output.html(3000) == "3000"


def test_a_service_name_that_holds_a_script_tag_reaches_the_page_as_text(home, signed):
    hostile = "<script>alert(1)</script>\x1b[2J"
    asked_of("n1", assets=[{**OPEN_PORT, "service": hostile}], requests=FULL)
    # Text of a call that was refused reaches the page too: the name it asked for and the reason it got.
    refused_call(target="<script>alert(2)</script>", run_id="off", reasons=("<script>alert(3)</script>",))
    raw = coverage().page(mapped(signed))
    shown = " ".join(parsed(raw).words)
    assert "alert(2)" in shown and "alert(3)" in shown
    # The rows for a machine show a control character as the page does, so a program that prints one moves no terminal.
    assert box(doc_of(signed), 3000)["service"] == hostile.replace("\x1b", "\\x1b")
    assert b"<script" not in raw and b"\x1b" not in raw
    assert "script" not in parsed(raw).tags and any("<script>" in w for w in parsed(raw).words)


def test_the_page_has_no_script_no_form_no_link_and_nothing_from_outside(home, signed):
    scan()
    refused_call()
    page = parsed(coverage().page(mapped(signed)))
    assert not {"script", "form", "iframe", "object", "embed", "link", "img", "a", "use", "image", "foreignobject", "base", "audio", "video"} & set(page.tags)
    names = {name for _tag, name, _value in page.held}
    assert not {n for n in names if n.startswith("on") or n in ("href", "src", "xlink:href", "action", "srcset", "data", "ping")}
    assert ("meta", "content", "default-src 'none'; style-src 'unsafe-inline'") in page.held
    urls = [v for _t, n, v in page.held if v and "://" in v and n != "xmlns"]
    assert urls == [] and "svg" in page.tags


def test_each_place_on_the_picture_says_its_word_and_not_by_color_alone(home, signed):
    asked_of("n1", assets=[OPEN_PORT], requests=SOME)
    raw = coverage().page(mapped(signed)).decode()
    svg = re.findall(r"<svg.*?</svg>", raw, re.S)[0]
    for word in ("scanned_in_part", "found_not_tested"):
        assert coverage().WORDS[word][0] in svg
    assert "port 3000" in svg
    # A box names the tools that ran, so a port scan alone does not pass for more.
    assert f"{coverage().WORDS['scanned_in_part'][0]}: nmap" in svg


def test_the_page_says_what_it_does_not_prove(home, signed):
    asked_of("n1", requests=FULL)
    words = " ".join(" ".join(parsed(coverage().page(mapped(signed))).words).split())
    assert coverage().NOT_PROVED in words and "A test Knight did not run is not in the word" in coverage().NOT_PROVED
    assert "not signed" in coverage().NOT_PROVED
    assert coverage().TESTERS_OWN in words
    for area, _reason in report.by_design(report.RENDERER)[0]:
        assert area in words


# --- the command -----------------------------------------------------------------------


def command(signed, out, *more):
    return ["report", "coverage", ENGAGEMENT, "--scope", str(signed[0]), "--pub", str(signed[1]), "--notes", str(NOTES), "--out", str(out), *more]


def test_a_person_types_one_command_and_gets_the_map(home, tmp_path, signed, capsys):
    asked_of("n1", assets=[OPEN_PORT], requests=SOME)
    folder = tmp_path / "out"
    chain = audit.entries(ENGAGEMENT)
    assert cli.main(command(signed, folder / "map.html")) == 0
    said = capsys.readouterr()
    assert "1 target: 1 scanned in part" in said.out and str(folder / "map.html") in said.out
    assert (folder / "map.html").read_bytes() == coverage().page(mapped(signed))
    assert (folder / "map.html").stat().st_mode & 0o777 == 0o600
    assert cli.main(command(signed, folder / "map.json", "--format", "json")) == 0
    assert (folder / "map.json").read_bytes() == coverage().ledger(mapped(signed))
    capsys.readouterr()
    assert cli.main(command(signed, folder / "client.html", "--tier", "sanitized")) == 0
    assert TARGET not in (folder / "client.html").read_text() and cli.SANITIZED_WARNING in capsys.readouterr().err
    assert audit.entries(ENGAGEMENT) == chain


def test_the_command_refuses_a_file_in_the_knight_home_and_another_engagements_scope(home, tmp_path, signed, capsys):
    asked_of("n1", requests=FULL)
    assert cli.main(command(signed, records.home() / "map.html")) == 2
    wrong = command(signed, tmp_path / "out" / "map.html")
    wrong[2] = "another-1"
    assert cli.main(wrong) == 2
    assert not (tmp_path / "out" / "map.html").exists()


def test_no_planning_module_imports_the_map():
    # What a person is shown reaches no planner. The map is a leaf that the command alone imports.
    assert (ROOT / "src" / "knight" / "coverage.py").is_file()
    for path in sorted((ROOT / "src" / "knight").rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        named = {a.name for node in ast.walk(tree) if isinstance(node, ast.Import | ast.ImportFrom) for a in node.names}
        assert "coverage" not in named and "knight.coverage" not in named or path.name == "cli.py", path
