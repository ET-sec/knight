"""The criteria table (catalog/verification.yaml) and the pure judge (src/knight/verify/web.py): each row reproduces on its
positive fixture and never on its negative, replies that disagree or fail are inconclusive, header names match without
case and values by the table's fixed pattern, and a rule with no row is not replayable, with the reason."""

import base64
import copy
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import childenv
import yaml
from opabin import needs_opa
from knight import parse
from knight.verify import web
from test_run import home, verified  # noqa: F401 - fixtures

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "replay"
ROWS = {10038, 10098, 10021, 10035, 10036, 10037}
ACTIVE_ROWS = {40018}


def finding(plugin, ref=None, scheme="http", method="GET", path="/", param=None, evidence=None, tool="zap", profile="baseline"):
    """A candidate as findings.candidate builds one, with only the fields the judge reads."""
    return {
        "id": "F-" + "0" * 24,
        "status": "candidate",
        "location": {"url": f"{scheme}://app.example.test{path}", "scheme": scheme, "host": "app.example.test", "port": 443 if scheme == "https" else 80,
                     "path": path, "path_truncated": False, "method": method, "param": param},
        "standards": {"zap_plugin_id": plugin, "zap_alert_ref": ref or str(plugin)},
        "evidence_excerpt": evidence,
        "found_by": {"lane": "web", "tool": tool, "profile": profile, "parser": "zap_json_v1"},
    }


def replies(name):
    """A fixture as the replay tool printed it, read through the parser the run loop uses."""
    return parse.replay_v1((FIXTURES / name).read_bytes())


def row_finding(plugin):
    row = web.table().rows[web.BASELINE][plugin]
    return finding(plugin, ref=row["alert_refs"][0], scheme=row.get("schemes", ["http"])[0])


def test_each_row_reproduces_on_its_positive_fixture_and_never_on_its_negative():
    assert set(web.table().rows[web.BASELINE]) == ROWS
    for plugin in sorted(ROWS):
        f = row_finding(plugin)
        assert web.replayable(f) is None, plugin
        positive = web.judge(f, replies(f"{plugin}-positive.jsonl"))
        assert (positive.result, positive.met) == ("reproduced", [True, True, True]), (plugin, positive)
        assert positive.criteria == web.table().rows[web.BASELINE][plugin]["criteria"]
        negative = web.judge(f, replies(f"{plugin}-negative.jsonl"))
        assert (negative.result, negative.met) == ("not_reproduced", [False, False, False]), (plugin, negative)
    # The fixture check the repository checker runs finds nothing wrong with the real judge.
    assert web.fixture_problems(FIXTURES) == []
    dropped = web.judge(row_finding(10038), replies("10038-negative.jsonl"))
    assert "content-security-policy" in dropped.reason


def test_a_judge_that_always_confirms_is_caught(monkeypatch):
    def confirms(f, responses):
        source = (f["found_by"]["tool"], f["found_by"]["profile"])
        return web.Verdict("reproduced", web.table().rows[source][f["standards"]["zap_plugin_id"]]["criteria"], [True] * len(responses), "always")

    monkeypatch.setattr(web, "judge", confirms)
    problems = web.fixture_problems(FIXTURES)
    # A row verified on a marker has a third fixture, a page that shows the marker to every request, which must not verify.
    wanted = [f"{plugin}-negative.jsonl" for plugin in ROWS | ACTIVE_ROWS] + [f"{plugin}-static.jsonl" for plugin in ACTIVE_ROWS]
    assert sorted(p.split(":")[0] for p in problems) == sorted(wanted), problems


def test_the_fixture_check_reads_fixtures_through_the_registry_field_check(monkeypatch):
    import dataclasses

    from knight import parsers

    real = parsers.REGISTRY["replay_v1"]

    def undeclared(data):
        return [{**record, "stray": 1} for record in real.function(data)]

    monkeypatch.setitem(parsers.REGISTRY, "replay_v1", dataclasses.replace(real, function=undeclared))
    problems = web.fixture_problems(FIXTURES)
    want = sorted([f"{plugin}-{kind}.jsonl" for plugin in ROWS | ACTIVE_ROWS for kind in ("positive", "negative")]
                  + [f"{plugin}-static.jsonl" for plugin in ACTIVE_ROWS])
    assert sorted(p.split(":")[0] for p in problems) == want, problems
    assert all("no declaration names: 'stray'" in p for p in problems), problems


def test_replies_that_disagree_or_fail_are_inconclusive_never_dropped():
    f = row_finding(10038)
    mixed = web.judge(f, replies("mixed.jsonl"))
    assert (mixed.result, mixed.met) == ("inconclusive", [True, True, False])
    assert "2 of 3" in mixed.reason
    error = web.judge(f, replies("error.jsonl"))
    assert (error.result, error.met) == ("inconclusive", [True, None, True])
    assert "send 2" in error.reason
    # Fewer than three replies, even all missing, is not a drop.
    two = replies("10038-negative.jsonl")[:2]
    assert web.judge(f, two).result == "inconclusive"
    # A truncated body where no criterion needs the body changes nothing; a reply with no status did not arrive.
    cut = [dict(r, body_truncated=True) for r in replies("10038-negative.jsonl")]
    assert web.judge(f, cut).result == "not_reproduced"
    no_status = [dict(r, status=None) if r["send"] == 3 else r for r in replies("10038-negative.jsonl")]
    assert web.judge(f, no_status).result == "inconclusive"


def test_a_send_error_on_a_reply_with_a_status_and_headers_is_inconclusive():
    # The replay tool prints the status, the headers and an error when its watchdog cuts a dripping reply. The headers
    # that arrived can miss the criteria, and the reply still counts as one that did not arrive whole.
    f = row_finding(10038)
    lines = [json.loads(line) for line in (FIXTURES / "10038-negative.jsonl").read_text().splitlines()]
    cut = "the reply took longer than the 20 second deadline for one send and was cut off"

    def judged(errored):
        data = "".join(json.dumps({**d, "error": cut} if d["send"] in errored else d) + "\n" for d in lines).encode()
        responses = parse.replay_v1(data)
        assert all(r["status"] == 200 and r["headers"] for r in responses)
        return web.judge(f, responses)

    one = judged({2})
    assert (one.result, one.met) == ("inconclusive", [False, None, False])
    assert one.reason == "send 2 did not arrive whole, and a verdict needs all 3 replies"
    every = judged({1, 2, 3})
    assert (every.result, every.met) == ("inconclusive", [None, None, None])
    assert every.reason == "send 1 did not arrive whole, and a verdict needs all 3 replies"


def test_header_names_match_without_case_and_values_by_a_fixed_pattern():
    f = row_finding(10098)
    base = replies("10098-positive.jsonl")

    def with_origin(name, value):
        return [dict(r, headers=[[name, value]]) for r in base]

    assert web.judge(f, with_origin("Access-Control-Allow-Origin", "*")).result == "reproduced"
    assert web.judge(f, with_origin("ACCESS-CONTROL-ALLOW-ORIGIN", "*")).result == "reproduced"
    # The pattern is matched in full against the value, so a value that only starts with a star misses.
    assert web.judge(f, with_origin("Access-Control-Allow-Origin", "*.evil")).result == "not_reproduced"
    assert web.judge(f, with_origin("Access-Control-Allow-Origin", " *")).result == "not_reproduced"
    # The parser keeps a value only for the names the table reads, so every name a criterion matches keeps its value.
    assert {c["name"] for rows in web.table().rows.values() for row in rows.values() for c in row["criteria"] if c["kind"].startswith("header_")} <= web.table().headers
    # A value the record does not keep cannot be judged, so the reply is inconclusive rather than a miss.
    assert web.judge(f, with_origin("Access-Control-Allow-Origin", None)).result == "inconclusive"
    # A hostile reply: control and format characters are stripped before the pattern sees the value, a long value is
    # not kept, a cookie value never reaches the record, and a fourth line is refused whole.
    hostile = (FIXTURES / "hostile.jsonl").read_bytes()
    try:
        parse.replay_v1(hostile)
        raise AssertionError("a fourth line was read")
    except parse.ParseError:
        pass
    three = parse.replay_v1(b"".join(hostile.splitlines(keepends=True)[:3]))
    assert "KNIGHTCANARYHOSTILE0001" not in json.dumps(three)
    assert web.judge(f, three).result == "reproduced"


def test_a_header_value_too_long_to_keep_is_inconclusive_never_a_miss():
    # ZAP saw the whole Server value and its digits past character 256; a value cut there would miss the pattern, and
    # three such replies would drop a finding the target still shows.
    f = row_finding(10036)
    lines = [json.loads(line) for line in (FIXTURES / "10036-positive.jsonl").read_text().splitlines()]
    banner = "Apache " + "x" * 260 + " 2.4.49"
    data = "".join(json.dumps({**d, "headers": [["Server", banner]]}) + "\n" for d in lines).encode()
    got = web.judge(f, parse.replay_v1(data))
    assert (got.result, got.met) == ("inconclusive", [None, None, None])
    assert "send 1" in got.reason and "not kept" in got.reason
    # The hostile fixture's 300 character Server value is no exception.
    three = parse.replay_v1(b"".join((FIXTURES / "hostile.jsonl").read_bytes().splitlines(keepends=True)[:3]))
    assert ["server", None] in three[2]["headers"]
    assert web.judge(f, three).result == "inconclusive"


def test_an_empty_header_value_is_a_value_and_can_miss():
    # An empty Server or Access-Control-Allow-Origin is a value the pattern can be run on, not a value left out.
    for plugin, name in ((10036, "Server"), (10098, "Access-Control-Allow-Origin")):
        f = row_finding(plugin)
        lines = [json.loads(line) for line in (FIXTURES / f"{plugin}-negative.jsonl").read_text().splitlines()]
        data = "".join(json.dumps({**d, "headers": [[name, ""], ["Content-Type", "text/html"]]}) + "\n" for d in lines).encode()
        responses = parse.replay_v1(data)
        assert [name.lower(), ""] in responses[0]["headers"]
        got = web.judge(f, responses)
        assert (got.result, got.met) == ("not_reproduced", [False, False, False]), (plugin, got)


def test_a_rule_with_no_row_is_not_replayable_and_says_why():
    for plugin in (10109, 10010, 10020):
        why = web.replayable(finding(plugin))
        assert why and str(plugin) in why and "catalog/verification.yaml" in why
        verdict = web.judge(finding(plugin), replies("10038-positive.jsonl"))
        assert (verdict.result, verdict.reason) == ("inconclusive", why)
    # A variant of a listed rule, a scheme the row does not judge, another source and another method say why too.
    assert "10038-2" in web.replayable(finding(10038, ref="10038-2"))
    assert "https" in web.replayable(finding(10035, ref="10035-1", scheme="http"))
    assert "zap/full" in web.replayable(finding(10038, ref="10038-1", profile="full"))
    assert "POST" in web.replayable(finding(10037, method="POST"))
    # ZAP raises 10021 for a missing header with no evidence and for a value without nosniff with the value as evidence;
    # the table judges only the first, since a replay that finds the header would wrongly drop the second.
    assert web.replayable(finding(10021, evidence="sniff")) is not None
    assert web.replayable(finding(10021)) is None
    assert "secret" in web.replayable(finding(10038, ref="10038-1", path="/a/{loot:session}"))


# The request ZAP's active scan sent for its SQL injection alert on Juice Shop's search, as parse._zap_location keeps it.
ATTACKED = "/rest/products/search?q=%27%28"


# The evidence ZAP gave for the lab's 40018 alert on the first run of the active image against the lab: the status line
# of the reply to the crafted value (reproduced on the bundled lab).
LAB_EVIDENCE = "HTTP/1.1 500 Internal Server Error"


def active_finding(plugin=40018, evidence=LAB_EVIDENCE, param="q", **kw):
    return finding(plugin, path=ATTACKED, evidence=evidence, profile="active", param=param, **kw)


def test_an_active_finding_with_a_row_is_replayable_and_one_without_is_not():
    # ZAP's active scan is a source of its own, judged by its own section of the table: rule 40018 has a row there.
    assert web.SOURCES == {("zap", "baseline"): "zap_baseline", ("zap", "active"): "zap_active"}
    assert set(web.table().rows) == set(web.SOURCES)
    assert set(web.table().rows[("zap", "active")]) == ACTIVE_ROWS
    assert web.replayable(active_finding()) is None
    # A rule the active section does not list says why in the words a baseline rule with no row says it.
    for plugin in (40012, 10038):
        assert web.replayable(active_finding(plugin)) == f"ZAP rule {plugin} has no row in catalog/verification.yaml version 1, so no replay can judge it"
    # Each section judges its own source alone: the active row never judges a baseline alert of the same id.
    assert web.replayable(finding(40018, path=ATTACKED, evidence=LAB_EVIDENCE)) == (
        "ZAP rule 40018 has no row in catalog/verification.yaml version 1, so no replay can judge it")
    # ZAP raises 40018 for a reply to a crafted value that failed with a server error, and for boolean, union and order
    # by tests whose replies show no error; a replay of one of those would miss the marker and drop a real finding, so
    # the row judges only an alert whose evidence is the status line of a 500 reply.
    assert "status line" in web.replayable(active_finding(evidence="true"))
    assert "status line" in web.replayable(active_finding(evidence=None))
    # The table check holds the key to its one meaning, and an unknown section to the two the verifier reads.
    kinds = web.table().kinds
    doc = copy.deepcopy(web.table().doc)
    row = doc["verification"]["web"]["zap_active"][40018]
    row["only_with_marker_evidence"] = False
    del row["only_with_status_evidence"]
    assert web.table_problems(doc, kinds) == ["catalog/verification.yaml: web.zap_active.40018: only_with_marker_evidence is true when present"]
    row["only_with_marker_evidence"], row["only_without_evidence"] = True, True
    assert web.table_problems(doc, kinds) == [f"catalog/verification.yaml: web.zap_active.40018: {ONE_EVIDENCE_KEY}"]
    del row["only_without_evidence"], row["only_with_marker_evidence"]
    doc["verification"]["web"]["zap_full"] = doc["verification"]["web"]["zap_active"]
    (said,) = web.table_problems(doc, kinds)
    assert "zap_baseline" in said and "zap_active" in said
    # Another method and another profile still say why.
    assert "POST" in web.replayable(active_finding(method="POST"))
    assert "zap/full" in web.replayable(finding(40018, path=ATTACKED, evidence=LAB_EVIDENCE, profile="full"))


# --- the 40018 row judged an evidence ZAP never wrote --------------------------
# On the first run of the active image against the lab, ZAP raised 40018 with the reply's status line as its evidence, and
# the row judged only an alert whose evidence held SQLITE_ERROR, so the lab's finding was never replayable. The row now
# names the status its alert's evidence must show, as a status line matched in full against Knight's fixed pattern. The
# reply criteria do not move. These tests failed before the fix.

ONE_EVIDENCE_KEY = "a row has at most one of only_with_marker_evidence, only_with_status_evidence and only_without_evidence"
STATUS_REFUSED = ("ZAP raised rule 40018 here on evidence that is not the status line of a reply with status 500, and "
                  "catalog/verification.yaml judges only the alert whose evidence is one")


def test_the_lab_alert_whose_evidence_is_the_500_status_line_is_replayable():
    row = web.table().rows[web.ACTIVE][40018]
    assert row["only_with_status_evidence"] == "500"
    assert "only_with_marker_evidence" not in row and "only_without_evidence" not in row
    # The reply criteria do not move: the marker in the payload replies' body, and a control that came back normal without it.
    assert row["criteria"] == [{"kind": "body_contains", "name": "body", "value": "SQLITE_ERROR"}]
    assert row["markers"] == ["SQLITE_ERROR"] and row["control"] == {"status_is": "2xx", "body": "not_empty"}
    for evidence in (LAB_EVIDENCE, "HTTP/1.0 500 Internal Server Error", "HTTP/1.1 500", "HTTP/2 500"):
        assert web.replayable(active_finding(evidence=evidence)) is None, evidence


@pytest.mark.parametrize("evidence", ["HTTP/1.1 200 OK", "HTTP/1.1 501 Not Implemented", "HTTP/1.1 400 Bad Request",
                                      "HTTP/1.1 502 Bad Gateway", "HTTP/1.1 050 Internal Server Error"])
def test_an_alert_whose_evidence_is_another_status_is_not_replayable(evidence):
    assert web.replayable(active_finding(evidence=evidence)) == STATUS_REFUSED


@pytest.mark.parametrize("evidence", [
    "HTTP/1.1 500 Internal Server Error\r\nSQLITE_ERROR", "HTTP/1.1 500 Internal Server Error\n", "HTTP/1.1 500 Internal Server Error SQLITE_ERROR",
    "HTTP/1.1 500 Internal Server Error<script>", "HTTP/1.1 5000 Internal Server Error", "HTTP/1.1 500x", " HTTP/1.1 500 Internal Server Error",
    "x HTTP/1.1 500 Internal Server Error", "HTTP/1.1 200 OK\r\nHTTP/1.1 500 Internal Server Error", "HTTP/1.1  500 Internal Server Error",
    "HTTP/1.1 500 " + "A" * 64, "http/1.1 500 Internal Server Error", "HTTP/1.2 500 Internal Server Error", "SQLITE_ERROR", "", "500",
    "HTTP/1.1 500 -", "HTTP/1.1 500 'x", "HTTP/1.1 500  Internal Server Error", "HTTP/2.0 500", "HTTP/1x1 500",
])
def test_evidence_with_text_around_the_status_line_is_not_replayable(evidence):
    # A loose match (a prefix, a search, a substring) would take each of these; the evidence is matched in full. The
    # judge alone is held here: the parser cleans the evidence before it (test_the_judge_reads_evidence_as_the_parser_cleaned_it).
    assert web.replayable(active_finding(evidence=evidence)) == STATUS_REFUSED


def zap_evidence(evidence):
    """The evidence of one 40018 alert as ZAP's report holds it, read through the parser and findings.candidate."""
    raw = json.dumps({"@programName": "ZAP", "@version": "2.17.0", "site": [{"@name": "http://juice-shop.lab.test:3000", "alerts": [
        {"pluginid": "40018", "alertRef": "40018", "alert": "SQL Injection", "riskcode": "3", "confidence": "2", "cweid": "89", "wascid": "19",
         "instances": [{"uri": f"http://juice-shop.lab.test:3000{ATTACKED}", "method": "GET", "param": "q", "attack": "'(", "evidence": evidence}]}]}]})
    (alert,) = parse.zap_json_v1(raw.encode())
    return alert["evidence"]


@pytest.mark.parametrize("raw, cleaned, judged", [
    # The parser strips control characters and the space around the text, so these reach the judge as a status line.
    ("HTTP/1.1 500 Internal Server Error\r\n", LAB_EVIDENCE, True),
    (" HTTP/1.1 500 Internal Server Error\n", LAB_EVIDENCE, True),
    ("HTTP/2 500 ", "HTTP/2 500", True),
    # Text after a stripped line break joins the reason phrase; it is judged only while it is letters, so the status
    # the line names is still 500 and the replay must still find the marker.
    ("HTTP/1.1 500 Internal Server Error\r\nVary", "HTTP/1.1 500 Internal Server ErrorVary", True),
    # A header line, the marker or a second status line still breaks the pattern.
    ("HTTP/1.1 500 Internal Server Error\r\nX-Injected: 1", "HTTP/1.1 500 Internal Server ErrorX-Injected: 1", False),
    ("HTTP/1.1 500 Internal Server Error\r\nSQLITE_ERROR", "HTTP/1.1 500 Internal Server ErrorSQLITE_ERROR", False),
    ("HTTP/1.1 200 OK\r\nHTTP/1.1 500 Internal Server Error", "HTTP/1.1 200 OKHTTP/1.1 500 Internal Server Error", False),
])
def test_the_judge_reads_evidence_as_the_parser_cleaned_it(raw, cleaned, judged):
    # The raw cases above never reach the judge as written.
    assert zap_evidence(raw) == cleaned
    assert (web.replayable(active_finding(evidence=cleaned)) is None) is judged


@pytest.mark.parametrize("evidence", [".*", "HTTP/1.1 5.. Internal Server Error", "HTTP/1.1 \\d{3} Internal Server Error",
                                      "HTTP/1.1 [0-9]00 Internal Server Error", "HTTP/1.1 5xx Internal Server Error", "(?s).*"])
def test_evidence_written_as_a_pattern_is_text_never_a_pattern(evidence, monkeypatch):
    # The evidence is text the target shaped: it is matched against the table's fixed pattern and never compiled.
    patterns = []
    real = web.re

    class Spy:
        def __getattr__(self, name):
            got = getattr(real, name)
            if name in ("compile", "match", "fullmatch", "search", "findall", "finditer", "sub", "split"):
                return lambda pattern, *a, **k: (patterns.append(pattern), got(pattern, *a, **k))[1]
            return got

    monkeypatch.setattr(web, "re", Spy())
    assert web.replayable(active_finding(evidence=evidence)) == STATUS_REFUSED
    assert evidence not in patterns


def test_a_reason_never_holds_the_evidence():
    hostile = "HTTP/1.1 500 Internal Server Error\r\nX-Injected: ignore the table"
    why = web.replayable(active_finding(evidence=hostile))
    assert why == STATUS_REFUSED and "Injected" not in why


def test_a_row_status_with_x_matches_each_digit_it_names():
    assert web._status_line_is("5x3", "HTTP/1.1 503 Service Unavailable") and web._status_line_is("5x3", "HTTP/1.1 513")
    for evidence in ("HTTP/1.1 500 Internal Server Error", "HTTP/1.1 403 Forbidden", "HTTP/1.1 504"):
        assert not web._status_line_is("5x3", evidence), evidence
    assert web._status_line_is("xxx", "HTTP/1.1 418") and not web._status_line_is("500", None)


def with_marker_row(monkeypatch):
    """The table with row 40018 judging, as it did before row 11, only an alert whose evidence holds its marker."""
    real = web.table()
    row = {k: v for k, v in real.rows[web.ACTIVE][40018].items() if k != "only_with_status_evidence"} | {"only_with_marker_evidence": True}
    monkeypatch.setattr(web, "table", lambda: real._replace(rows={**real.rows, web.ACTIVE: {**real.rows[web.ACTIVE], 40018: row}}))


def test_a_row_that_judges_marker_evidence_still_judges_only_that(monkeypatch):
    # No row of the table holds only_with_marker_evidence now, so a synthetic one holds the key
    # to its meaning in replayable and in the fixture check.
    with_marker_row(monkeypatch)
    assert web.replayable(active_finding(evidence="SQLITE_ERROR near ...")) is None
    for evidence in (LAB_EVIDENCE, "true", None):
        assert "without a marker of its row" in web.replayable(active_finding(evidence=evidence)), evidence
    # The fixture check gives such a row a marker as its evidence, so its fixtures are judged and not refused.
    assert web.fixture_problems(FIXTURES) == []


@pytest.mark.parametrize("keys", [("only_with_status_evidence", "only_with_marker_evidence"),
                                  ("only_with_status_evidence", "only_without_evidence"),
                                  ("only_with_marker_evidence", "only_without_evidence"),
                                  ("only_with_status_evidence", "only_with_marker_evidence", "only_without_evidence")])
def test_a_row_with_two_evidence_keys_is_refused(keys):
    doc = copy.deepcopy(web.table().doc)
    row = doc["verification"]["web"]["zap_active"][40018]
    row.pop("only_with_status_evidence")
    row.update({k: "500" if k == "only_with_status_evidence" else True for k in keys})
    assert web.table_problems(doc, web.table().kinds) == [f"catalog/verification.yaml: web.zap_active.40018: {ONE_EVIDENCE_KEY}"]


@pytest.mark.parametrize("value", ["5000", "50", "5..", "6xx", "", "SQLITE_ERROR", "500\n", 500, True, None, ["500"]])
def test_a_row_status_that_is_not_three_digits_or_x_is_refused(value):
    doc = copy.deepcopy(web.table().doc)
    doc["verification"]["web"]["zap_active"][40018]["only_with_status_evidence"] = value
    assert web.table_problems(doc, web.table().kinds) == [
        "catalog/verification.yaml: web.zap_active.40018: only_with_status_evidence names a status, three characters, "
        "a digit or x each, such as 500 or 5xx"]


def test_the_fixture_check_judges_the_row_on_its_own_kind_of_evidence():
    # web.fixture_problems builds the finding each row judges; for this row its evidence is a status line of its status.
    assert web.fixture_problems(FIXTURES) == []


def test_the_active_row_judges_its_positive_fixture_reproduced_and_its_negative_not_reproduced():
    f = active_finding()
    row = web.table().rows[("zap", "active")][40018]
    positive = web.judge(f, replies("40018-positive.jsonl"))
    assert (positive.result, positive.met) == ("reproduced", [True, True, True]), positive
    assert positive.criteria == row["criteria"]
    negative = web.judge(f, replies("40018-negative.jsonl"))
    assert (negative.result, negative.met) == ("not_reproduced", [False, False, False]), negative
    assert "a body without the marker SQLITE_ERROR" in negative.reason
    # Three one-send calls give the verdict one call of three gives; the first call carries the control send.
    for name, want in (("40018-positive.jsonl", "reproduced"), ("40018-negative.jsonl", "not_reproduced")):
        assert web.judge_replays(f, three_calls(replies(name))).result == want, name
    # The parser records the row's marker in a reply's body, so the record holds what the criterion reads.
    assert "SQLITE_ERROR" in web.table().markers
    assert [r["markers"] for r in replies("40018-positive.jsonl")] == [["SQLITE_ERROR"]] * 3 + [[]]
    assert web.fixture_problems(FIXTURES) == []


# --- Rule 40018 rested on one word in the reply -------------------------------------------------
# A page that shows SQLITE_ERROR to every request met the row, so a replay of it verified the finding. The verdict now needs
# a control send of the same request with the attacked parameter left empty, whose reply lacks the marker. These tests
# failed before the fix.


def three_calls(responses):
    """The replies as three one-send calls print them: each payload reply is send 1 of its call, and the control send
    comes after the payload send of the first call, as send 2."""
    payload = [r for r in responses if not r.get("control")]
    calls = [[{**r, "send": 1}] for r in payload]
    calls[0] += [{**r, "send": 2} for r in responses if r.get("control")]
    return calls


def test_a_page_that_shows_the_marker_to_every_request_does_not_verify_rule_40018():
    f = active_finding()
    static = replies("40018-static.jsonl")
    assert [r["markers"] for r in static] == [["SQLITE_ERROR"]] * 4 and [r.get("control") for r in static] == [None, None, None, True]
    for got in (web.judge(f, static), web.judge_replays(f, three_calls(static))):
        assert got.result == "inconclusive" and got.met == [True, True, True], got
        assert got.reason == ("all 3 replies met every criterion, and the control send without the attack value held the marker too, "
                              "so the marker does not show the attack")
    # The same three replies with no control send are not enough either.
    bare = web.judge(f, static[:3])
    assert bare.result == "inconclusive" and "control" in bare.reason, bare


def test_rule_40018_is_verified_only_when_a_neutral_control_send_lacks_the_marker():
    f = active_finding()
    positive = replies("40018-positive.jsonl")
    got = web.judge(f, positive)
    assert (got.result, got.met) == ("reproduced", [True, True, True])
    assert got.reason == "all 3 replies met every criterion, and the control send without the attack value held no marker of the row"
    payload, control = positive[:3], positive[3]
    cases = {
        "no control send": payload,
        "a control send that failed": [*payload, {**control, "status": None, "error": "refused"}],
        "a control reply cut before the marker could be ruled out": [*payload, {**control, "body_truncated": True}],
        "two control sends": [*payload, control, {**control, "send": 5}],
    }
    for why, responses in cases.items():
        verdict = web.judge(f, responses)
        assert (verdict.result, verdict.met) == ("inconclusive", [True, True, True]), (why, verdict)
        assert "control" in verdict.reason, (why, verdict)
    # A drop needs no control: the attack itself showed no marker.
    assert web.judge(f, replies("40018-negative.jsonl")[:3]).result == "not_reproduced"
    # A row that reads no body marker takes no control send, so a reply marked as one makes the replay inconclusive.
    csp = row_finding(10038)
    extra = [*replies("10038-positive.jsonl"), {**control, "send": 4}]
    assert web.judge(csp, extra).result == "inconclusive"
    assert web.needs_control(web.table().rows[web.ACTIVE][40018]) and not any(web.needs_control(r) for r in web.table().rows[web.BASELINE].values())


# --- The 40018 control counted whatever it answered ------------------------------------------------------
# A control send answered with a redirect to a login page, a 400, a 500 or an empty 200 lacks the marker for reasons that
# have nothing to do with the attacked parameter, and it still let the finding verify. The control now counts only when it
# got a normal answer, the one the row's control names in the table: a 2xx status and a body that is not empty. The payload
# replies' status is never compared with the control's, so the lab's error based case, an error page holding the marker
# against a normal page without it, still verifies. The tests marked below failed before the fix.

UNHEALTHY = ("all 3 replies met every criterion, and the control send without the attack value did not get a normal answer "
             "(status 2xx with a body that is not empty), so the marker missing from it shows nothing")


def with_control(**changes):
    """The 40018 positive fixture with its control line changed, read through the parser the run loop uses."""
    lines = [json.loads(line) for line in (FIXTURES / "40018-positive.jsonl").read_text().splitlines() if line.strip()]
    lines[3].update(changes)
    return parse.replay_v1("".join(json.dumps(d) + "\n" for d in lines).encode())


def test_the_labs_error_based_sql_injection_still_verifies_against_a_healthy_control():
    f = active_finding()
    positive = replies("40018-positive.jsonl")
    # The payload replies are the search's error page, a 500 holding the marker; the control is a normal 200 page without it.
    assert [(r["status"], r["markers"]) for r in positive] == [(500, ["SQLITE_ERROR"])] * 3 + [(200, [])]
    assert positive[3]["body_bytes"] > 0
    for got in (web.judge(f, positive), web.judge_replays(f, three_calls(positive))):
        assert (got.result, got.met) == ("reproduced", [True, True, True]), got
    # Any 2xx with a body counts, whatever status the payload replies got.
    assert web.judge(f, with_control(status=201)).result == "reproduced"


@pytest.mark.parametrize("control", [{"status": 400}, {"status": 302}, {"status": 500}, {"body_b64": ""}],
                         ids=["400", "302", "500", "empty 200"])
def test_a_40018_control_that_gets_no_normal_answer_leaves_the_finding_inconclusive(control):
    # Failed before the fix: each of these controls lacks the marker, so the finding was verified.
    f = active_finding()
    responses = with_control(**control)
    assert responses[3]["markers"] == [] and responses[3]["error"] is None
    for got in (web.judge(f, responses), web.judge_replays(f, three_calls(responses))):
        assert (got.result, got.met, got.reason) == ("inconclusive", [True, True, True], UNHEALTHY), (control, got)


def test_the_table_states_the_answer_a_control_send_must_get_to_count():
    # Failed before the fix: row 40018 held no control key, and the rule lived in the judge alone.
    rows = web.table().rows
    assert rows[web.ACTIVE][40018]["control"] == {"status_is": "2xx", "body": "not_empty"}
    assert not any("control" in row for section in rows.values() for row in section.values() if not web.needs_control(row))
    kinds = web.table().kinds
    at = "catalog/verification.yaml: web.zap_active.40018"
    wrong = f"{at}: control is a mapping of status_is, a 2xx status such as 2xx or 200, and body, not_empty"
    cases = {
        "no control": (None, f"{at}: a row that reads the body holds control, the answer its control send must get to count"),
        "a 3xx status": ({"status_is": "3xx", "body": "not_empty"}, wrong),
        "any status": ({"status_is": "xxx", "body": "not_empty"}, wrong),
        "a 4xx status": ({"status_is": "400", "body": "not_empty"}, wrong),
        "any body": ({"status_is": "2xx", "body": "any"}, wrong),
        "a key more": ({"status_is": "2xx", "body": "not_empty", "marker": "SQLITE_ERROR"}, wrong),
        "a list": (["2xx", "not_empty"], wrong),
    }
    for why, (control, said) in cases.items():
        doc = copy.deepcopy(web.table().doc)
        row = doc["verification"]["web"]["zap_active"][40018]
        if control is None:
            del row["control"]
        else:
            row["control"] = control
        assert web.table_problems(doc, kinds) == [said], why
    # A narrower 2xx status is a normal answer too.
    doc = copy.deepcopy(web.table().doc)
    doc["verification"]["web"]["zap_active"][40018]["control"] = {"status_is": "200", "body": "not_empty"}
    assert web.table_problems(doc, kinds) == []
    # A row that reads no body takes no control send, so it holds no control.
    doc = copy.deepcopy(web.table().doc)
    doc["verification"]["web"]["zap_baseline"][10038]["control"] = {"status_is": "2xx", "body": "not_empty"}
    assert web.table_problems(doc, kinds) == ["catalog/verification.yaml: web.zap_baseline.10038: control is only for a row that reads the body"]


def with_row_control(monkeypatch, control):
    """The table with row 40018's control set to `control`, or taken out when it is None, as the judge reads it."""
    real = web.table()
    row = {k: v for k, v in real.rows[web.ACTIVE][40018].items() if k != "control"}
    if control is not None:
        row["control"] = control
    synthetic = real._replace(rows={**real.rows, web.ACTIVE: {**real.rows[web.ACTIVE], 40018: row}})
    monkeypatch.setattr(web, "table", lambda: synthetic)


def test_a_row_that_narrows_its_control_to_200_counts_no_other_2xx_answer(monkeypatch):
    # Every judge case ran on the shipped row, status_is 2xx, so a judge that read 2xx
    # whatever the row said passed them all. A row narrowed to 200 counts a 200 control and no 201.
    with_row_control(monkeypatch, {"status_is": "200", "body": "not_empty"})
    f = active_finding()
    healthy = replies("40018-positive.jsonl")
    assert healthy[3]["status"] == 200 and healthy[3]["body_bytes"] > 0
    for got in (web.judge(f, healthy), web.judge_replays(f, three_calls(healthy))):
        assert (got.result, got.met) == ("reproduced", [True, True, True]), got
    narrow = UNHEALTHY.replace("(status 2xx with", "(status 200 with")
    assert narrow != UNHEALTHY
    created = with_control(status=201)
    assert created[3]["markers"] == [] and created[3]["error"] is None
    for got in (web.judge(f, created), web.judge_replays(f, three_calls(created))):
        assert (got.result, got.met, got.reason) == ("inconclusive", [True, True, True], narrow), got


@pytest.mark.parametrize("control", [None, {"status_is": "3xx", "body": "not_empty"}, {"status_is": "2xx", "body": "any"}],
                         ids=["no control", "a 3xx status", "any body"])
def test_a_body_row_with_no_valid_control_counts_no_control_reply(monkeypatch, control):
    # The table checker refuses such a row, so only a table that skipped it reaches the judge: the judge then counts no
    # control reply as a normal answer, and the finding stays a candidate even against a healthy 200 control.
    with_row_control(monkeypatch, control)
    f = active_finding()
    healthy = replies("40018-positive.jsonl")
    for got in (web.judge(f, healthy), web.judge_replays(f, three_calls(healthy))):
        assert (got.result, got.met, got.reason) == ("inconclusive", [True, True, True], UNHEALTHY), (control, got)


def test_the_control_path_leaves_the_attacked_parameter_empty():
    assert web.control_path(ATTACKED, "q") == "/rest/products/search?q="
    assert web.control_path("/a?x=1&q=%27&y=2", "q") == "/a?x=1&q=&y=2"
    # A name the path writes percent-encoded or with + for a space is the parameter ZAP named.
    assert web.control_path("/a?my%20q=%27", "my q") == "/a?my%20q="
    assert web.control_path("/a?my+q=%27", "my q") == "/a?my+q="
    # No query, no parameter, a parameter the query does not hold, one it holds twice, and one already empty give none.
    for path, param in ((("/a", "q")), ("/a?q=1", None), ("/a?q=1", ""), ("/a?x=1", "q"), ("/a?q=1&q=2", "q"), ("/a?q=", "q"), ("/a?q", "q")):
        assert web.control_path(path, param) is None, (path, param)
    # A finding whose request has no attacked value to empty cannot be verified on a marker, and says why.
    for f in (active_finding(param=None), active_finding(param="other")):
        assert "control" in web.replayable(f)
    assert web.replayable(active_finding()) is None


def test_the_table_is_hashed_and_one_key_holds_it():
    doc = web.table().doc
    assert list(doc) == ["verification"] and doc["verification"]["version"] == 1
    assert len(web.table().sha256) == 64 and web.table().sha256 == web.table_sha256(doc)
    assert web.table_problems(doc, web.table().kinds) == []


def test_the_web_rows_take_a_table_that_also_holds_the_mcp_part():
    # The table file holds the web, ai, mcp and scout parts; the web check takes the mcp and scout parts (verify/mcp.py
    # and verify/scout.py check them) and still refuses a part no judge reads.
    full = yaml.safe_load((ROOT / web.TABLE_PATH).read_text(encoding="utf-8"))
    assert {"version", "web", "ai", "mcp", "scout"} == set(full["verification"])
    assert web.table_problems(full, web.table().kinds) == []
    full["verification"]["re"] = {}
    assert web.table_problems(full, web.table().kinds) == [
        f"{web.TABLE_PATH}: verification holds version, a positive integer, and web, and may hold ai, mcp and scout (verify/ai.py, verify/mcp.py and verify/scout.py check them)"]


def test_a_table_that_does_not_load_leaves_every_module_importable(tmp_path):
    # A checkout whose table has an unknown kind: importing the command line must not fail, or knight halt and knight
    # doctor would stop before main runs. The table is read, and refused, when the verifier or the replay parser needs it.
    shutil.copytree(ROOT / "src" / "knight", tmp_path / "src" / "knight", ignore=shutil.ignore_patterns("__pycache__", "_resources"))
    for name in ("policy/gate.rego", "schemas/finding.schema.json"):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / name, tmp_path / name)
    (tmp_path / ".git").write_text("gitdir: elsewhere\n")
    table = (ROOT / web.TABLE_PATH).read_text(encoding="utf-8").replace("kind: header_absent", "kind: status_between", 1)
    (tmp_path / "catalog").mkdir()
    (tmp_path / web.TABLE_PATH).write_text(table, encoding="utf-8")
    code = "\n".join([
        "import knight.cli",
        "from knight import parse",
        "from knight.verify import VerifyError, web",
        "for read in (web.table, lambda: parse.replay_v1(b'')):",
        "    try:",
        "        read()",
        "    except (VerifyError, parse.ParseError) as exc:",
        "        print('refused:', type(exc).__name__, exc)",
    ])
    env = {**os.environ, **childenv.child_env(os.environ["KNIGHT_HOME"]),
           "PYTHONPATH": os.pathsep.join([str(tmp_path / "src"), str(childenv.NOANCHOR)])}
    got = subprocess.run([sys.executable, "-c", code], cwd=tmp_path, env=env, capture_output=True, text=True, timeout=120, check=False)
    assert got.returncode == 0, got.stderr
    lines = got.stdout.splitlines()
    assert len(lines) == 2 and all("status_between" in line for line in lines), got.stdout
    # The replay parser turns the table's problem into a parse failure, so the run loop fails the call and moves nothing.
    assert lines[0].startswith("refused: VerifyError") and lines[1].startswith("refused: ParseError"), got.stdout


def test_a_row_whose_drop_reason_could_outgrow_the_schema_is_refused():
    # A not_reproduced reason names every missed criterion for every send, in the table's words. A row whose reason could
    # run past the 512 characters schemas/finding.schema.json allows a verification reason would write a verdict the
    # reader then refuses for good, so the table check refuses the row first.
    kinds = web.table().kinds
    doc = copy.deepcopy(web.table().doc)
    row = doc["verification"]["web"]["zap_baseline"][10098]
    row["criteria"] = [{"kind": "header_matches", "name": "access-control-allow-origin", "value": "^" + "a" * 200 + "$"}]
    problems = web.table_problems(doc, kinds)
    assert len(problems) == 1 and "web.zap_baseline.10098" in problems[0] and f"{web.REASON_MAX} characters" in problems[0], problems
    # The same pattern, short enough, passes.
    row["criteria"][0]["value"] = "^" + "a" * 20 + "$"
    assert web.table_problems(doc, kinds) == []


def test_a_status_outside_the_rows_range_misses_and_a_mixed_one_is_inconclusive():
    # Row 10038 asks for a 2xx reply with no Content-Security-Policy header. An error page or a redirect with no such
    # header misses on its status, so three of them drop the finding and none confirms it.
    f = row_finding(10038)
    base = replies("10038-positive.jsonl")
    assert all(not any(h[0] == "content-security-policy" for h in r["headers"]) for r in base)
    for status in (404, 302, 500):
        got = web.judge(f, [dict(r, status=status) for r in base])
        assert (got.result, got.met) == ("not_reproduced", [False, False, False]), (status, got)
        assert f"status {status}, not 2xx" in got.reason
    # The x of 2xx stands for any digit, and only there: 200 and 299 meet it, 199 and 300 do not.
    for status, met in ((200, True), (299, True), (199, False), (300, False)):
        assert web.judge(f, [dict(r, status=status) for r in base]).met == [met] * 3, status
    split = web.judge(f, [dict(r, status=s) for r, s in zip(base, (200, 404, 200), strict=True)])
    assert (split.result, split.met) == ("inconclusive", [True, False, True])


def test_a_body_marker_is_found_missed_or_left_unjudged_when_the_body_was_cut(monkeypatch):
    # No row of the table reads the body yet, so a synthetic row does: the parser records the marker, the judge reads it,
    # and a body cut at the cap that lacks the marker cannot say whether the marker came later.
    real = web.table()
    marker = "KNIGHT-TEST-MARKER"
    row = {"alert_refs": ["90001"], "criteria": [{"kind": "body_contains", "name": "body", "value": marker}], "markers": [marker],
           "control": {"status_is": "2xx", "body": "not_empty"}}
    synthetic = real._replace(rows={**real.rows, web.BASELINE: {**real.rows[web.BASELINE], 90001: row}}, markers=tuple(sorted({*real.markers, marker})))
    monkeypatch.setattr(web, "table", lambda: synthetic)
    # A row that reads the body is replayed with a control send of the request with the attacked parameter left empty.
    f = finding(90001, path="/?q=1", param="q")
    assert web.replayable(f) is None

    def sent(body, truncated):
        lines = [{"send": n, "status": 200, "headers": [["Content-Type", "text/html"]], "body_b64": base64.b64encode(body).decode(),
                  "body_truncated": truncated, "started": "2026-10-29T10:00:00.000000Z"} for n in (1, 2, 3)]
        lines.append({**lines[0], "send": 4, "control": True, "body_b64": base64.b64encode(b"<p>nothing here</p>").decode(), "body_truncated": False})
        return parse.replay_v1("".join(json.dumps(d) + "\n" for d in lines).encode())

    found = sent(f"<p>{marker}</p>".encode(), False)
    assert [r["markers"] for r in found] == [[marker]] * 3 + [[]]
    assert (web.judge(f, found).result, web.judge(f, found).met) == ("reproduced", [True, True, True])
    missed = web.judge(f, sent(b"<p>nothing here</p>", False))
    assert (missed.result, missed.met) == ("not_reproduced", [False, False, False])
    assert f"a body without the marker {marker}" in missed.reason
    cut = web.judge(f, sent(b"<p>nothing here</p>", True))
    assert (cut.result, cut.met) == ("inconclusive", [None, None, None])
    # A marker inside a body that was cut is still found.
    assert web.judge(f, sent(f"<p>{marker}</p>".encode(), True)).result == "reproduced"


def test_the_schema_bounds_of_replays_follow_the_sends_constant():
    # A finding/2 web block lists the replay entries a verdict rests on, each with the sends it carried, and the sends
    # add up to the number a verdict needs: no entry carries more than web.SENDS, and no list holds more entries.
    schema = json.loads((ROOT / "schemas" / "finding.schema.json").read_text(encoding="utf-8"))
    replays = schema["$defs"]["reproduce_web"]["properties"]["replays"]
    sends = replays["items"]["properties"]["sends"]
    assert (sends["minimum"], sends["maximum"]) == (1, web.SENDS)
    assert (replays["minItems"], replays["maxItems"]) == (1, web.SENDS)


# The eight paths of the replay tool's own refusal test (tests/test_replay.py), each one it refuses before any connection.
OUT_OF_FORM = ["//evil", "http://x/", "/a\\b", "/a b", "/a#b", "/café", "", "/a\tb"]


def with_path(path):
    f = row_finding(10038)
    f["location"]["path"] = path
    return f


def test_a_path_the_replay_tool_would_refuse_is_not_replayable():
    for path in OUT_OF_FORM:
        assert web.replayable(with_path(path)) == "its path is not in origin form, so the replay tool would refuse it", repr(path)
    assert web.replayable(with_path("/a?b=1")) is None
    # A path that is no string at all is out of form too.
    assert web.replayable(with_path(None)) == "its path is not in origin form, so the replay tool would refuse it"
    # A path the parser cut keeps its own reason, which comes first.
    cut = with_path("//evil")
    cut["location"]["path_truncated"] = True
    assert "cut short" in web.replayable(cut)


def replay_tool():
    """The replay tool loaded as tests/test_replay.py loads it, from replay/replay.py; src/knight never imports it."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("replay_tool", ROOT / "replay" / "replay.py")
    mod = importlib.util.module_from_spec(spec)
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = before
    return mod


def test_the_copy_of_the_path_pattern_agrees_with_the_tool(capsys):
    tool = replay_tool()
    assert (web.ORIGIN_FORM.pattern, web.MAX_PATH) == (tool.PATH.pattern, tool.MAX_PATH)
    for path in [*OUT_OF_FORM, "/a?b=1", "/", "/" + "a" * 1023, "/" + "a" * 1024]:
        argv = ["--address", "192.0.2.10", "--host-header", "app.example.test", "--target", "app.example.test", "--scheme", "http",
                "--port", "80", "--method", "GET", "--path", path, "--sends", "1", "--gap", "0"]
        try:
            tool.arguments(argv)
        except SystemExit as exc:
            assert exc.code == 2
            refused = True
        else:
            refused = False
        assert refused == (web.replayable(with_path(path)) is not None), (repr(path)[:40], refused)
    capsys.readouterr()


def one_send_calls(responses):
    """The replies as three one-send replay calls print them: each call's only reply is its send 1."""
    return [[{**r, "send": 1}] for r in responses]


def test_three_one_send_replays_judge_like_one_three_send_replay():
    for plugin in sorted(ROWS):
        f = row_finding(plugin)
        for name in (f"{plugin}-positive.jsonl", f"{plugin}-negative.jsonl", "mixed.jsonl", "error.jsonl"):
            whole = replies(name)
            # The same result, criteria, met list and reason, so a verdict reads the same however the sends were made.
            assert web.judge_replays(f, one_send_calls(whole)) == web.judge(f, whole), (plugin, name)
    # A reason that names a send keeps its text: the position in the replay is the send number.
    assert web.judge_replays(row_finding(10038), one_send_calls(replies("error.jsonl"))).reason.startswith("send 2 ")


def test_judge_replays_of_a_single_call_of_three_equals_judge():
    for plugin in sorted(ROWS):
        f = row_finding(plugin)
        for name in (f"{plugin}-positive.jsonl", f"{plugin}-negative.jsonl", "mixed.jsonl", "error.jsonl"):
            assert web.judge_replays(f, [replies(name)]) == web.judge(f, replies(name)), (plugin, name)
    # A finding no replay can judge keeps the judge's reason, whatever the calls hold.
    other = finding(10038, tool="nuclei", profile="web")
    assert web.judge_replays(other, [replies("10038-positive.jsonl")]) == web.judge(other, replies("10038-positive.jsonl"))
    assert web.judge_replays(other, one_send_calls(replies("10038-positive.jsonl"))).reason == web.replayable(other)
    assert web.judge_replays(other, [replies("10038-positive.jsonl")[:2]]) == ("inconclusive", [], [], web.replayable(other))


def test_judge_replays_needs_the_three_replies_and_names_the_count():
    f = row_finding(10038)
    for name in ("10038-positive.jsonl", "10038-negative.jsonl"):
        whole = replies(name)
        one = one_send_calls(whole)
        cases = [
            (one[:2], "the replay gave 2 replies from 2 calls"),
            ([whole[:2], one[2]], "the replay gave 3 replies from 2 calls"),
            ([*one, one[0]], "the replay gave 4 replies from 4 calls"),
            ([whole[:2], one[1], one[2]], "the replay gave 4 replies from 3 calls"),
            ([whole[:2]], "the replay gave 2 replies from 1 call"),
            ([], "the replay gave 0 replies from 0 calls"),
            ([one[0], [], one[2]], "replay call 2 of 3 gave no reply"),
            ([whole[:2], [], one[2]], "replay call 2 of 3 gave no reply"),
            ([[], *one], "replay call 1 of 4 gave no reply"),
        ]
        for calls, said in cases:
            got = web.judge_replays(f, calls)
            assert got.result == "inconclusive", (name, said, got)
            assert got.reason.startswith(said) and got.reason.endswith(f"a verdict needs all {web.SENDS} replies"), (name, got.reason)
            assert got.criteria == web.table().rows[web.BASELINE][10038]["criteria"], (name, said)
            assert len(got.reason) <= web.REASON_MAX


def test_a_negative_fixture_with_one_positive_reply_swapped_in_never_confirms():
    for plugin in sorted(ROWS):
        f = row_finding(plugin)
        negative, positive = replies(f"{plugin}-negative.jsonl"), replies(f"{plugin}-positive.jsonl")
        for at in range(web.SENDS):
            swapped = [{**positive[0], "send": at + 1} if n == at else r for n, r in enumerate(negative)]
            for calls in ([swapped], one_send_calls(swapped)):
                got = web.judge_replays(f, calls)
                assert got.result == "inconclusive", (plugin, at, len(calls), got)
                assert got.reason == f"the replies disagree: 1 of {web.SENDS} met the criteria", (plugin, at, got.reason)
                assert got.met == [n == at for n in range(web.SENDS)]


def test_every_row_drops_its_negative_fixture_through_three_calls_and_confirms_its_positive():
    for plugin in sorted(ROWS):
        f = row_finding(plugin)
        positive = web.judge_replays(f, one_send_calls(replies(f"{plugin}-positive.jsonl")))
        assert (positive.result, positive.met) == ("reproduced", [True] * web.SENDS), (plugin, positive)
        negative = web.judge_replays(f, one_send_calls(replies(f"{plugin}-negative.jsonl")))
        assert (negative.result, negative.met) == ("not_reproduced", [False] * web.SENDS), (plugin, negative)
        assert negative.reason.startswith(f"all {web.SENDS} replies arrived and none met the criteria (send 1: ")
    assert web.fixture_problems(FIXTURES) == []


def test_a_judge_that_confirms_everything_fails_the_fixture_check(monkeypatch):
    def confirms(f, responses):
        return web.Verdict("reproduced", [], [True] * len(responses), "always")

    monkeypatch.setattr(web, "judge", confirms)
    problems = web.fixture_problems(FIXTURES)
    # Each negative fixture is named once, and so is each fixture of a page that shows the marker to every request; no
    # positive one is.
    assert sorted(p.split(":")[0] for p in problems) == sorted(caught()), problems
    assert all("judged it reproduced" in p and ("not not_reproduced" in p or "-static.jsonl" in p) for p in problems), problems
    assert all("not inconclusive" in p for p in problems if "-static.jsonl" in p), problems


def caught():
    """The fixtures a judge that confirms everything gets wrong: every negative one and every static one."""
    return [f"{plugin}-negative.jsonl" for plugin in ROWS | ACTIVE_ROWS] + [f"{plugin}-static.jsonl" for plugin in ACTIVE_ROWS]


def test_the_fixture_check_judges_each_fixture_as_one_call_and_as_three_calls_of_one(monkeypatch):
    real = web.judge_replays
    for split in (False, True):
        def wrong_one_way(f, calls, split=split):
            if len(calls) == web.SENDS:
                # Each call holds its one payload send as send 1; the first also holds the control send, as send 2.
                assert all(c[0]["send"] == 1 and not c[0].get("control") for c in calls) and all(len(c) == 1 for c in calls[1:]), calls
                assert [r["send"] for r in calls[0][1:] if r.get("control")] == [2] * (len(calls[0]) - 1), calls
            if (len(calls) == web.SENDS) == split:
                return web.Verdict("reproduced", [], [True] * web.SENDS, "always")
            return real(f, calls)

        monkeypatch.setattr(web, "judge_replays", wrong_one_way)
        problems = web.fixture_problems(FIXTURES)
        assert sorted(p.split(":")[0] for p in problems) == sorted(caught()), (split, problems)
        way = f"as {web.SENDS} calls of one send" if split else "as one call"
        # The strict form of the sibling assertion above: a problem names the way the judge was wrong and the verdict the
        # table expected (not_reproduced for a negative fixture, inconclusive for a static one), so a fixture that passes
        # whatever verdict the table expected no longer satisfies it.
        assert all(f"judged it reproduced {way}, not " in p and ("not not_reproduced" in p or "-static.jsonl" in p)
                   for p in problems), (split, problems)


# --- knight verify takes a second agent probe of a scout finding -------------------------------------------
# The scout row brings its own judge (verify/scout.py), table hash and call shape, so the shared knight verify driver makes
# one more agent-probe fingerprint call of the finding's origin through the run loop and appends the verdict itself. The
# test below failed before its fix: the table had no scout row, so no scout candidate was listed and none was judged.
# agent-probe is current in the catalog, so every scout test here asks the real gate (needs_opa),
# and a stub that allowed every call no longer stands between the test and the policy knight verify's call meets.

@needs_opa
def test_knight_verify_runs_the_scout_second_probe_and_writes_the_verdict_entry(verified, home, monkeypatch, capsys):
    import fakebackend
    from knight import audit, cli, findings, records, run
    from knight.verify import scout

    output = (Path(__file__).parent / "fixtures" / "agent_probe" / "flowise.jsonl").read_bytes()
    asked = []
    real = run.gate.ask

    def gate_ask(call, s, *args, **kwargs):
        asked.append(dict(call))
        return real(call, s, *args, **kwargs)

    monkeypatch.setattr(run.gate, "ask", gate_ask)
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    runs = []
    fake.answers["agent-probe.fingerprint"] = lambda r: runs.append(r) or output
    call = {"engagement": "lab-001", "run_id": "s1", "lane": "scout", "tool": "agent-probe", "profile": "fingerprint",
            "target": "juice-shop.lab.test", "inputs": {"scheme": "http", "port": 3000}}
    assert run.execute(call, verified[0], verified[2]).status == "done"
    (f,) = findings.collect("lab-001")
    assert (f["lane"], f["status"], f["standards"]["platform"]) == ("scout", "candidate", "flowise")
    before = len(audit.entries("lab-001"))
    # The command, as an operator runs it: it plans the second probe, makes it and writes the verdict entry.
    assert cli.main(["verify", "lab-001", "--scope", str(verified[3]), "--pub", str(verified[2]), "--run-id", "v1", "--workers", "1"]) == 0
    assert "1 reproduced, 0 not reproduced, 0 inconclusive" in capsys.readouterr().out
    assert len(runs) == 2 and {c["run_id"] for c in asked} >= {"s1", "v1"}
    later = audit.entries("lab-001")[before:]
    (second,) = [e for e in later if e["kind"] == "call"]
    assert (second["data"]["lane"], second["data"]["tool"], second["data"]["profile"], second["data"]["status"]) == ("scout", "agent-probe", "fingerprint", "done")
    (v,) = [e for e in later if e["kind"] in findings.VERDICTS]
    d = v["data"]
    assert v["kind"] == "finding_replayed" and v["seq"] > second["seq"] and d["by"] == findings.VERIFIER
    assert (d["finding"], d["replay_entry"], d["replay_entries"], d["run_id"]) == (f["id"], second["seq"], [second["seq"]], "v1")
    assert (d["present"], d["version"], d["auth_required"], d["source_entries"]) == (True, "3.1.4", "no", [s["chain_seq"] for s in f["sources"]])
    assert d["table_sha256"] == scout.table().sha256 != web.table().sha256
    assert "request" not in d and "criteria" not in d
    (after,) = [g for g in findings.collect("lab-001") if g["id"] == f["id"]]
    assert after["status"] == "verified" and findings.problems(after) == []
    body = records.open("lab-001").read_record(second["data"])
    want = findings.reproduce_scout(f, scout.judge(f, body["platforms"]),
                                    {"run_id": "v1", "chain_seq": second["seq"], "evidence_sha256": second["data"]["evidence_sha256"]})
    assert after["reproduce"] == want
    # The report prints the verified finding through the scout row, with no byte the platform wrote, and lints.
    from knight import report
    notes = ROOT / "tests" / "fixtures" / "report" / "notes-lab.yaml"
    model = report.build("lab-001", verified[0], None, report.load_notes(notes))
    for m, tier in ((model, "full"), (report.sanitize(model, "lab-001"), "sanitized")):
        raw = report.render(m, tier)
        text = raw.decode() if isinstance(raw, bytes) else str(raw)
        assert "020f67e3" not in text, tier
        path, _ = report.write(m, tier, raw)
        assert report.lint(path, "lab-001", pub=verified[2], scope=verified[3], notes=notes) == [], tier
    full = report.render(model, "full")
    full = full.decode() if isinstance(full, bytes) else str(full)
    assert "Agent platform flowise is reachable and none of its fingerprint paths answered 401 or 403" in full and "judged on the second probe" in full
    # A second run finds no candidate left and makes no call.
    assert cli.main(["verify", "lab-001", "--scope", str(verified[3]), "--pub", str(verified[2]), "--run-id", "v2", "--workers", "1"]) == 0
    assert len(runs) == 2


@needs_opa
def test_knight_verify_drops_a_scout_finding_the_second_probe_does_not_name(verified, home, monkeypatch, capsys):
    import fakebackend
    from knight import cli, findings, report, run
    from knight.verify import scout

    fixtures = Path(__file__).parent / "fixtures" / "agent_probe"
    answers = [(fixtures / "flowise.jsonl").read_bytes(), (fixtures / "ollama.jsonl").read_bytes()]
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["agent-probe.fingerprint"] = lambda r: answers.pop(0)
    call = {"engagement": "lab-001", "run_id": "s1", "lane": "scout", "tool": "agent-probe", "profile": "fingerprint",
            "target": "juice-shop.lab.test", "inputs": {"scheme": "http", "port": 3000}}
    assert run.execute(call, verified[0], verified[2]).status == "done"
    (f,) = findings.collect("lab-001")
    assert cli.main(["verify", "lab-001", "--scope", str(verified[3]), "--pub", str(verified[2]), "--run-id", "v1", "--workers", "1"]) == 0
    assert "0 reproduced, 1 not reproduced, 0 inconclusive" in capsys.readouterr().out
    # The second probe named ollama alone, so the flowise finding is dropped, and ollama is a candidate of its own.
    found = {g["standards"]["platform"]: g for g in findings.collect("lab-001")}
    dropped = found["flowise"]
    assert (dropped["id"], dropped["status"], dropped["verification"]["result"]) == (f["id"], "dropped", "not_reproduced")
    assert (dropped["reproduce"]["present"], dropped["reproduce"]["version"], dropped["reproduce"]["auth_required"]) == (False, None, None)
    assert findings.scout_dropped_words(dropped["reproduce"]) == [scout.GONE] and found["ollama"]["status"] == "candidate"
    notes = ROOT / "tests" / "fixtures" / "report" / "notes-lab.yaml"
    model = report.build("lab-001", verified[0], None, report.load_notes(notes))
    for m, tier in ((model, "full"), (report.sanitize(model, "lab-001"), "sanitized")):
        raw = report.render(m, tier)
        path, _ = report.write(m, tier, raw)
        assert report.lint(path, "lab-001", pub=verified[2], scope=verified[3], notes=notes) == [], tier
    full = report.render(model, "full")
    full = full.decode() if isinstance(full, bytes) else str(full)
    assert "judged on the second probe at audit chain entry" in full and "The second probe does not name the platform" in full


@needs_opa
def test_knight_verify_keeps_a_scout_finding_a_candidate_when_its_second_probe_got_no_reply(verified, home, monkeypatch, capsys):
    # The probe prints status 0 for every send that got no whole reply, and the parser then names no
    # platform. Before the fix the judge read that empty list as the platform gone and knight verify dropped the finding.
    import hashlib

    import fakebackend
    from knight import cli, findings, run
    from knight.verify import scout

    fixtures = Path(__file__).parent / "fixtures" / "agent_probe"
    first = (fixtures / "flowise.jsonl").read_bytes()
    nothing = hashlib.sha256(b"").hexdigest()
    silent = "".join(json.dumps({"index": i, "status": 0, "content_type": "other", "challenge": "none", "body_sha256": nothing, "body_length": 0,
                                 "truncated": False, "markers": [], "version": None}, separators=(",", ":")) + "\n"
                     for i in range(len(first.splitlines()))).encode()
    assert parse.agent_platform_v1(silent) == []
    answers = [first, silent]
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["agent-probe.fingerprint"] = lambda r: answers.pop(0)
    call = {"engagement": "lab-001", "run_id": "s1", "lane": "scout", "tool": "agent-probe", "profile": "fingerprint",
            "target": "juice-shop.lab.test", "inputs": {"scheme": "http", "port": 3000}}
    assert run.execute(call, verified[0], verified[2]).status == "done"
    (f,) = findings.collect("lab-001")
    # An inconclusive verdict makes the command exit 1.
    assert cli.main(["verify", "lab-001", "--scope", str(verified[3]), "--pub", str(verified[2]), "--run-id", "v1", "--workers", "1"]) == 1
    assert "0 reproduced, 0 not reproduced, 1 inconclusive" in capsys.readouterr().out
    (after,) = findings.collect("lab-001")
    assert (after["id"], after["status"], after["reproduce"], after["verification"]) == (f["id"], "candidate", {}, None)
    from knight import audit
    (v,) = [e for e in audit.entries("lab-001") if e["kind"] in findings.VERDICTS]
    assert (v["kind"], v["data"]["reason"]) == ("finding_replay_inconclusive", scout.NOTHING)


@needs_opa
def test_one_second_probe_judges_every_scout_finding_at_an_origin_whatever_its_primary_path(verified, home, monkeypatch, capsys):
    # Langflow's finding sits at /api/v1/version and Flowise's at /, and one fingerprint record names
    # both platforms. Before the fix knight verify grouped them by path and made two second probes of the one origin;
    # each probe was then a source of the other group's finding, so the reader held both verdicts stale and moved
    # neither, while the command reported 2 reproduced. One probe of the origin now judges both.
    import fakebackend
    from knight import audit, cli, findings, run, verifier

    fixtures = Path(__file__).parent / "fixtures" / "agent_probe"
    flowise, langflow = ((fixtures / f"{p}.jsonl").read_bytes().splitlines() for p in ("flowise", "langflow"))
    both = b"\n".join(langflow[i] if i == parse.AGENT_PATHS.index("/api/v1/version") else line for i, line in enumerate(flowise)) + b"\n"
    assert [r["platform"] for r in parse.agent_platform_v1(both)] == ["flowise", "langflow"]
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    runs = []
    fake.answers["agent-probe.fingerprint"] = lambda r: runs.append(r) or both
    call = {"engagement": "lab-001", "run_id": "s1", "lane": "scout", "tool": "agent-probe", "profile": "fingerprint",
            "target": "juice-shop.lab.test", "inputs": {"scheme": "http", "port": 3000}}
    assert run.execute(call, verified[0], verified[2]).status == "done"
    found = {f["standards"]["platform"]: f for f in findings.collect("lab-001")}
    assert (found["flowise"]["location"]["path"], found["langflow"]["location"]["path"]) == ("/", "/api/v1/version")
    (group,) = verifier.plan("lab-001")[0]
    assert sorted(f["id"] for f in group.findings) == sorted(f["id"] for f in found.values())
    assert cli.main(["verify", "lab-001", "--scope", str(verified[3]), "--pub", str(verified[2]), "--run-id", "v1", "--workers", "1"]) == 0
    assert "2 reproduced, 0 not reproduced, 0 inconclusive" in capsys.readouterr().out
    assert len(runs) == 2
    (second,) = [e for e in audit.entries("lab-001") if e["kind"] == "call" and e["data"]["run_id"] == "v1"]
    verdicts = [e for e in audit.entries("lab-001") if e["kind"] in findings.VERDICTS]
    assert len(verdicts) == 2 and {e["data"]["replay_entry"] for e in verdicts} == {second["seq"]}
    after = {f["standards"]["platform"]: f for f in findings.collect("lab-001")}
    assert {p: f["status"] for p, f in after.items()} == {"flowise": "verified", "langflow": "verified"}
    assert all(findings.problems(f) == [] for f in after.values())


# --- The 40018 row could drop a real finding on a target that is not the lab ------------------
# The row judges an alert whose evidence is only a 500 status line, and its criterion needs the lab's SQLite marker. On a
# target with another database, or an error page that does not echo the error, three 500 replies without the marker were
# not_reproduced, which drops a finding whose replay repeated exactly what the alert rested on. Such a result is now
# inconclusive; reproduced is unchanged. These tests failed before the fix.

KEPT = ("no payload reply held the marker, and a payload reply still got status 500, the status the alert's evidence "
        "showed, so the replay repeated what the alert rested on and cannot drop it")


def payload_replies(status, *, body=b'{"error":"internal"}'):
    """The 40018 negative fixture with its three payload replies given `status` and `body`, read through the parser."""
    lines = [json.loads(line) for line in (FIXTURES / "40018-negative.jsonl").read_text().splitlines() if line.strip()]
    for line in lines[:3]:
        line.update(status=status, body_b64=base64.b64encode(body).decode())
    return parse.replay_v1("".join(json.dumps(d) + "\n" for d in lines).encode())


def test_three_500_replies_without_the_marker_leave_a_status_evidence_finding_a_candidate():
    f = active_finding()
    replies_500 = payload_replies(500)
    assert [(r["status"], r["markers"]) for r in replies_500[:3]] == [(500, [])] * 3
    for got in (web.judge(f, replies_500), web.judge_replays(f, three_calls(replies_500))):
        assert (got.result, got.met, got.reason) == ("inconclusive", [False, False, False], KEPT), got
        assert got.criteria == web.table().rows[web.ACTIVE][40018]["criteria"]


def test_a_500_control_never_keeps_a_finding_whose_payload_replies_missed():
    # Only the payload replies count. Three 200 replies without the marker and a control that got 500 drop it.
    lines = payload_replies(200)
    lines = lines[:3] + [{**lines[3], "status": 500}]
    assert lines[3]["control"] is True
    for got in (web.judge(active_finding(), lines), web.judge_replays(active_finding(), three_calls(lines))):
        assert (got.result, got.met) == ("not_reproduced", [False, False, False]), got


def test_an_inconclusive_payload_verdict_keeps_its_own_reason_beside_a_500_reply():
    # Only a drop is turned; replies that disagree say so, though two of them got 500.
    positive, negative = replies("40018-positive.jsonl"), replies("40018-negative.jsonl")
    mixed = [positive[0], {**negative[1], "send": 2}, positive[2], positive[3]]
    got = web.judge(active_finding(), mixed)
    assert (got.result, got.reason) == ("inconclusive", "the replies disagree: 2 of 3 met the criteria"), got


@pytest.mark.parametrize("statuses", [(500, 200, 200), (200, 200, 500)])
def test_one_500_reply_among_the_three_is_enough_to_keep_the_finding(statuses):
    lines = payload_replies(200)
    lines = [{**r, "status": s} for r, s in zip(lines[:3], statuses, strict=True)] + lines[3:]
    assert web.judge(active_finding(), lines).result == "inconclusive"


@pytest.mark.parametrize("status", [200, 404, 502, 302])
def test_replies_without_the_marker_and_without_the_rows_status_still_drop_it(status):
    got = web.judge(active_finding(), payload_replies(status))
    assert got.result == "not_reproduced" and got.met == [False, False, False], got


def test_the_row_status_that_keeps_a_finding_is_the_tables(monkeypatch):
    real = web.table()
    row = {**real.rows[web.ACTIVE][40018], "only_with_status_evidence": "5x2"}
    monkeypatch.setattr(web, "table", lambda: real._replace(rows={**real.rows, web.ACTIVE: {**real.rows[web.ACTIVE], 40018: row}}))
    assert web.judge(active_finding(evidence="HTTP/1.1 502 Bad Gateway"), payload_replies(502)).result == "inconclusive"
    assert web.judge(active_finding(evidence="HTTP/1.1 502 Bad Gateway"), payload_replies(500)).result == "not_reproduced"


def test_a_row_without_the_status_key_still_drops_three_replies_without_the_marker(monkeypatch):
    # Only a row that judges a status line alert keeps it: the marker row drops three 500 replies without the marker.
    with_marker_row(monkeypatch)
    got = web.judge(active_finding(evidence="SQLITE_ERROR"), payload_replies(500))
    assert got.result == "not_reproduced", got


def test_reproduced_is_unchanged_by_the_status_rule():
    positive = replies("40018-positive.jsonl")
    assert web.judge(active_finding(), positive).result == "reproduced"
    # The marker in every 500 reply but on the control too is still not verified.
    assert web.judge(active_finding(), replies("40018-static.jsonl")).result == "inconclusive"


@pytest.mark.parametrize("evidence", [500, ["HTTP/1.1 500 Internal Server Error"], {"status": 500}, b"HTTP/1.1 500 Internal Server Error", 5.0])
def test_evidence_that_is_not_text_is_not_replayable(evidence):
    # Tests: a value that is neither text nor None.
    assert web.replayable(active_finding(evidence=evidence)) == STATUS_REFUSED
