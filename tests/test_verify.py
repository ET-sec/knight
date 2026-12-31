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
from test_run import docker, home, verified  # noqa: F401 - fixtures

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
    def confirms(f, responses, **_kw):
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
    assert all("has 1 field no declaration names" in p and "stray" not in p for p in problems), problems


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
    # ZAP's API scan is judged by the active section's rows, which the table keeps once, under zap/active.
    assert web.SOURCES == {("zap", "baseline"): "zap_baseline", ("zap", "active"): "zap_active", ("zap", "api"): "zap_active"}
    assert web.JUDGED_AS == {("zap", "api"): ("zap", "active")}
    assert set(web.table().rows) == set(web.SOURCES) - set(web.JUDGED_AS)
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
    # The fixture check gives such a row a marker as its evidence, so its fixtures are judged and not refused. This row names
    # no status, so the marker on the positive fixture's 500 is no proof for it.
    [only] = web.fixture_problems(FIXTURES)
    assert only.startswith("40018-positive.jsonl: row 40018 judged it inconclusive") and "only a 2xx shows a page the application sends" in only, only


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
    # A drop needs the control too (below); with it, the attack that showed no marker drops the finding.
    assert web.judge(f, replies("40018-negative.jsonl")).result == "not_reproduced"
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
    # The table file holds the web, ai, mcp, mcp_fuzz, scout, infra, identity and race parts; the web check takes the mcp,
    # mcp_fuzz, scout, infra and identity parts (verify/mcp.py, verify/mcp_fuzz.py, verify/scout.py, verify/infra.py and
    # verify/identity.py check them) and still refuses a part no judge reads.
    full = yaml.safe_load((ROOT / web.TABLE_PATH).read_text(encoding="utf-8"))
    assert {"version", "web", "ai", "mcp", "mcp_fuzz", "scout", "infra", "identity", "capture", "cloud", "web_checks", "race"} == set(full["verification"])
    assert web.table_problems(full, web.table().kinds) == []
    full["verification"]["re"] = {}
    assert web.table_problems(full, web.table().kinds) == [
        f"{web.TABLE_PATH}: verification holds version, a positive integer, and web, and may hold ai, mcp, mcp_fuzz, scout, web_checks, infra, identity, capture, cloud and race "
        "(verify/ai.py, verify/mcp.py, verify/mcp_fuzz.py, verify/scout.py, verify/web_checks.py, verify/infra.py, verify/identity.py, verify/capture.py and verify/cloud.py check the first nine, race_problems below the last)"]


def test_a_table_that_does_not_load_leaves_every_module_importable(tmp_path):
    # A checkout whose table has an unknown kind: importing the command line must not fail, or knight halt and knight
    # doctor would stop before main runs. The table is read, and refused, when the verifier or the replay parser needs it.
    shutil.copytree(ROOT / "src" / "knight", tmp_path / "src" / "knight", ignore=shutil.ignore_patterns("__pycache__", "_resources"))
    for name in ("policy/gate.rego", "config/schemas/finding.schema.json"):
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
    # run past the 512 characters config/schemas/finding.schema.json allows a verification reason would write a verdict the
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
    # header misses on its status, so three of them drop the finding and none confirms it. A 302 and a 5xx did too in
    # an older Knight (test_a_reply_that_settles_nothing_never_drops_a_finding).
    f = row_finding(10038)
    base = replies("10038-positive.jsonl")
    assert all(not any(h[0] == "content-security-policy" for h in r["headers"]) for r in base)
    for status in (404, 410):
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
    # The attack's page is another page than the control's: four like pages say nothing and drop nothing.
    missed = web.judge(f, sent(b"<p>no such word</p>", False))
    assert (missed.result, missed.met) == ("not_reproduced", [False, False, False])
    assert f"a body without the marker {marker}" in missed.reason
    cut = web.judge(f, sent(b"<p>nothing here</p>", True))
    assert (cut.result, cut.met) == ("inconclusive", [None, None, None])
    # A marker inside a body that was cut is still found.
    assert web.judge(f, sent(f"<p>{marker}</p>".encode(), True)).result == "reproduced"


def test_the_schema_bounds_of_replays_follow_the_sends_constant():
    # A finding/2 web block lists the replay entries a verdict rests on, each with the sends it carried, and the sends
    # add up to the number a verdict needs: no entry carries more than web.SENDS, and no list holds more entries.
    schema = json.loads((ROOT / "config/schemas" / "finding.schema.json").read_text(encoding="utf-8"))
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
    """The replay tool loaded as tests/test_replay.py loads it, from containers/replay/replay.py; src/knight never imports it."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("replay_tool", ROOT / "containers/replay" / "replay.py")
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
    def confirms(f, responses, **_kw):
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
@pytest.mark.parametrize("status", [0, 403, 503])
def test_knight_verify_keeps_a_scout_finding_whose_own_paths_the_target_blocks(status, verified, home, monkeypatch, capsys):
    # End to end: a filter refuses every path of Flowise while the MCP endpoint beside it still answers.
    # Before the fix the verdict was not_reproduced and the finding was dropped.
    import fakebackend
    from knight import audit, cli, findings, run
    from knight.verify import scout

    fixtures = Path(__file__).parent / "fixtures" / "agent_probe"
    first = (fixtures / "flowise.jsonl").read_bytes()
    lines = [json.loads(line) for line in (fixtures / "mcp-endpoint.jsonl").read_text().splitlines()]
    for line in lines[:9]:
        line.update(status=status, content_type="other", challenge="none")
    answers = [first, "".join(json.dumps(line, separators=(",", ":")) + "\n" for line in lines).encode()]
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["agent-probe.fingerprint"] = lambda r: answers.pop(0)
    call = {"engagement": "lab-001", "run_id": "s1", "lane": "scout", "tool": "agent-probe", "profile": "fingerprint",
            "target": "juice-shop.lab.test", "inputs": {"scheme": "http", "port": 3000}}
    assert run.execute(call, verified[0], verified[2]).status == "done"
    assert cli.main(["verify", "lab-001", "--scope", str(verified[3]), "--pub", str(verified[2]), "--run-id", "v1", "--workers", "1"]) == 1
    assert "0 reproduced, 0 not reproduced, 1 inconclusive" in capsys.readouterr().out
    (f,) = [f for f in findings.collect("lab-001") if f["standards"]["platform"] == "flowise"]
    assert (f["status"], f["verification"]) == ("candidate", None)
    (v,) = [e for e in audit.entries("lab-001") if e["kind"] in findings.VERDICTS]
    assert (v["kind"], v["data"]["reason"]) == ("finding_replay_inconclusive", scout.UNSEEN)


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


@needs_opa
def test_findings_of_one_origin_last_seen_over_two_families_are_asked_apart(verified, home, monkeypatch):
    # A row's part may say which address family its fresh calls go over (Verifying.family). The group was made by origin
    # and source alone and its calls took the family of the finding with the lowest id, so the other one was asked at the wrong
    # address, again at every knight verify. Failed before: a part had no family, and one group held both.
    import dataclasses

    import fakebackend
    from knight import findings, run, verifier

    fixtures = Path(__file__).parent / "fixtures" / "agent_probe"
    flowise, langflow = ((fixtures / f"{p}.jsonl").read_bytes().splitlines() for p in ("flowise", "langflow"))
    both = b"\n".join(langflow[i] if i == parse.AGENT_PATHS.index("/api/v1/version") else line for i, line in enumerate(flowise)) + b"\n"
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["agent-probe.fingerprint"] = lambda r: both
    call = {"engagement": "lab-001", "run_id": "s1", "lane": "scout", "tool": "agent-probe", "profile": "fingerprint",
            "target": "juice-shop.lab.test", "inputs": {"scheme": "http", "port": 3000}}
    assert run.execute(call, verified[0], verified[2]).status == "done"
    row = findings.LANES["scout"]

    def asked(family):
        monkeypatch.setitem(findings.LANES, "scout", dataclasses.replace(row, verify=dataclasses.replace(row.verify, family=family)))
        return {g.findings[0]["standards"]["platform"]: [c.get("address_family") for c in g.calls("lab-001", "v1")] for g in verifier.plan("lab-001")[0]}

    assert asked(lambda f: 6 if f["standards"]["platform"] == "langflow" else None) == {"langflow": [6], "flowise": [None]}
    # Two findings seen over one family share their call, as before, and a row that names no family writes none.
    assert list(asked(lambda f: 6).values()) == [[6]] and list(asked(None).values()) == [[None]]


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


def test_a_500_control_keeps_a_finding_whose_payload_replies_missed():
    # Turned: a target that does not answer the request without the attack value shows nothing by a
    # marker its other replies lack. An older Knight dropped the finding here, and a verdict written then still reads.
    lines = payload_replies(200)
    lines = lines[:3] + [{**lines[3], "status": 500}]
    assert lines[3]["control"] is True
    for got in (web.judge(active_finding(), lines), web.judge_replays(active_finding(), three_calls(lines))):
        assert (got.result, got.met) == ("inconclusive", [False, False, False]) and "did not get a normal answer" in got.reason, got
    assert web.judge(active_finding(), lines, settled_only=False).result == "not_reproduced"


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


@pytest.mark.parametrize("status", [200, 404, 410, 204])
def test_replies_without_the_marker_and_without_the_rows_status_still_drop_it(status):
    got = web.judge(active_finding(), payload_replies(status))
    assert got.result == "not_reproduced" and got.met == [False, False, False], got


def test_the_row_status_that_keeps_a_finding_is_the_tables(monkeypatch):
    real = web.table()
    row = {**real.rows[web.ACTIVE][40018], "only_with_status_evidence": "5x2"}
    monkeypatch.setattr(web, "table", lambda: real._replace(rows={**real.rows, web.ACTIVE: {**real.rows[web.ACTIVE], 40018: row}}))
    assert web.judge(active_finding(evidence="HTTP/1.1 502 Bad Gateway"), payload_replies(502)).reason == KEPT.replace("500", "5x2")
    # Another 5xx is not the row's status, and it is a blocked reply, which drops nothing either.
    got = web.judge(active_finding(evidence="HTTP/1.1 502 Bad Gateway"), payload_replies(500))
    assert (got.result, got.reason) == ("inconclusive", blocked(1, 500))


def test_a_row_without_the_status_key_still_drops_three_replies_without_the_marker(monkeypatch):
    # Only a row that judges a status line alert keeps it for that status: the marker row drops three 404 replies without
    # the marker. Three 500 replies did the same in an older Knight.
    with_marker_row(monkeypatch)
    assert web.judge(active_finding(evidence="SQLITE_ERROR"), payload_replies(500)).reason == blocked(1, 500)
    got = web.judge(active_finding(evidence="SQLITE_ERROR"), payload_replies(404))
    assert got.result == "not_reproduced", got


# --- A target that blocks the replay read as one without the finding ----------------------------
# Three 403s from a web filter, or three redirects to a sign-in page, lack the header or the marker a row looks for whether
# or not the weakness is there, and dropped the finding. Each case below was not_reproduced (a retest: fixed) before.


def blocked(n, status):
    return f"send {n} got status {status}, and only a 2xx, a 404 or a 410 can say the finding is gone, so the replies cannot drop it"


BLOCKING = (401, 403, 407, 429, 500, 502, 503, 504, 599)
UNSETTLED = (*BLOCKING, 100, 300, 301, 302, 304, 400, 402, 405, 406, 408, 409, 411, 418, 422, 451, 499)


@pytest.mark.parametrize("status", UNSETTLED)
@pytest.mark.parametrize("plugin", sorted(ROWS))
def test_a_reply_that_settles_nothing_never_drops_a_finding(plugin, status):
    # 10038 asks for a 2xx; no other row of the baseline names a status, so there only a header was read.
    f = row_finding(plugin)
    missed = [dict(r, status=status) for r in replies(f"{plugin}-negative.jsonl")]
    for got in (web.judge(f, missed), web.judge_replays(f, three_calls(missed))):
        assert (got.result, got.met, got.reason) == ("inconclusive", [False, False, False], blocked(1, status)), got
    # The rule before, which only the chain reader asks for.
    assert web.judge(f, missed, settled_only=False).result == "not_reproduced"
    assert web.judge_replays(f, three_calls(missed), settled_only=False).result == "not_reproduced"


@pytest.mark.parametrize("status", [200, 204, 299, 404, 410])
def test_a_reply_that_settles_it_still_drops_a_finding_it_misses(status):
    f = row_finding(10098)
    assert web.judge(f, [dict(r, status=status) for r in replies("10098-negative.jsonl")]).result == "not_reproduced"


@pytest.mark.parametrize("n", [1, 2, 3])
def test_one_blocked_reply_among_three_misses_keeps_the_finding_and_the_reason_names_it(n):
    f = row_finding(10038)
    missed = [dict(r, status=403 if r["send"] == n else 200) for r in replies("10038-negative.jsonl")]
    got = web.judge(f, missed)
    assert (got.result, got.reason) == ("inconclusive", blocked(n, 403)), got


def test_a_blocked_status_a_row_asks_for_is_its_answer_and_no_block(monkeypatch):
    real = web.table()
    row = {**real.rows[web.BASELINE][10098], "criteria": [{"kind": "status_is", "name": "status", "value": "5xx"},
                                                         *real.rows[web.BASELINE][10098]["criteria"]]}
    monkeypatch.setattr(web, "table", lambda: real._replace(rows={**real.rows, web.BASELINE: {**real.rows[web.BASELINE], 10098: row}}))
    f, missed = row_finding(10098), replies("10098-negative.jsonl")
    assert web.judge(f, [dict(r, status=503) for r in missed]).result == "not_reproduced"
    assert web.judge(f, [dict(r, status=403) for r in missed]).reason == blocked(1, 403)


@pytest.mark.parametrize("status", [*UNSETTLED, 404, 410])
@pytest.mark.parametrize("plugin", [10021, 10035])
def test_only_the_applications_own_page_confirms_a_header_that_is_missing(plugin, status):
    # Both rows ask only that a header is absent, and a web filter's own page lacks it whether or not the site sends it.
    # Before the fix three 403s verified the finding. A 2xx alone confirms 10021; a redirect over https is to carry the
    # Strict-Transport-Security header too, so 10035 takes a 3xx beside it.
    f = row_finding(plugin)
    lacking = [dict(r, status=status) for r in replies(f"{plugin}-positive.jsonl")]
    if plugin == 10035 and 300 <= status <= 399:
        assert web.judge(f, lacking).result == "reproduced"
        return
    shows = "a 2xx or a 3xx shows" if plugin == 10035 else "a 2xx shows"
    reason = f"send 1 got status {status}, and only {shows} what the application sends, so a header the reply lacks cannot confirm the finding"
    for got in (web.judge(f, lacking), web.judge_replays(f, three_calls(lacking))):
        assert (got.result, got.met, got.reason) == ("inconclusive", [True, True, True], reason), got
    assert (web.judge_retest(f, lacking).result, web.judge_retest(f, lacking).reason) == ("cannot_confirm", reason)
    assert web.judge(f, lacking, settled_only=False).result == "reproduced"
    # One such reply of the three is enough, and three pages confirm.
    one = [dict(r, status=status if r["send"] == 2 else 200) for r in lacking]
    assert web.judge(f, one).reason.startswith(f"send 2 got status {status}, ")
    assert {web.judge(f, [dict(r, status=s) for r in lacking]).result for s in (200, 203, 299)} == {"reproduced"}


# --- A gateway's page, a sign-in page and a refusal are no answer of the application ---------


# The statuses a web filter, a sign-in or a fault answers with, beside the ones a gateway or a proxy sends (web.IN_PLACE).
REFUSING = (400, 401, 403, 404, 405, 406, 410, 418, 422, 451, 500, 501, 520)


@pytest.mark.parametrize("status", REFUSING)
@pytest.mark.parametrize("plugin", [10098, 10036, 10037])
def test_a_header_on_an_error_page_confirms_nothing_since_a_filter_may_have_sent_it(plugin, status):
    # Which turned this round: a header seen was a header seen, whoever sent the page. Failed before:
    # reproduced, and the retest said still open.
    f = row_finding(plugin)
    held = [dict(r, status=status) for r in replies(f"{plugin}-positive.jsonl")]
    reason = (f"send 1 got status {status}, and only a 2xx or a 3xx shows a header the application sends, so the header the reply holds may be "
              "a filter's own and cannot confirm the finding")
    for got in (web.judge(f, held), web.judge_replays(f, three_calls(held))):
        assert (got.result, got.met, got.reason) == ("inconclusive", [True, True, True], reason), got
    for got in (web.judge_retest(f, held), web.judge_retest_replays(f, three_calls(held))):
        assert (got.result, got.reason) == ("cannot_confirm", reason), got
    # A verdict written before it reads by the rule it was judged by.
    assert web.judge(f, held, settled_only=False).result == web.judge_retest(f, held, settled_only=False).result == "reproduced"
    one = [dict(r, status=status if r["send"] == 3 else 200) for r in held]
    assert web.judge(f, one).reason.startswith(f"send 3 got status {status}, ")


@pytest.mark.parametrize("plugin", [10098, 10036, 10037])
def test_a_header_on_a_page_or_a_redirect_still_confirms(plugin):
    f = row_finding(plugin)
    for status in (200, 204, 299, 301, 302, 308):
        held = [dict(r, status=status) for r in replies(f"{plugin}-positive.jsonl")]
        assert web.judge(f, held).result == web.judge_retest(f, held).result == "reproduced", status


def test_a_web_filters_own_block_page_neither_confirms_a_finding_nor_tells_a_client_it_is_still_open():
    """A filter in front answers all three replays with its own 403 page and its
    own Server header, which names the filter's version. Failed before, twice: the finding read as reproduced, and the
    retest of a client who had mended the header read as reproduced too."""
    page = base64.b64encode(b"<html><title>403 Forbidden</title><p>Request blocked.</p></html>").decode()
    lines = [{"send": n, "request_sha256": "a" * 64, "status": 403, "headers": [["Content-Type", "text/html"], ["Server", "BlockWall/9.4"]],
              "body_b64": page, "body_truncated": False, "started": f"2026-12-25T10:00:0{n}.000000Z"} for n in (1, 2, 3)]
    blocked_by_filter = parse.replay_v1("".join(json.dumps(line) + "\n" for line in lines).encode())
    assert [[h[1] for h in r["headers"] if h[0].lower() == "server"] for r in blocked_by_filter] == [["BlockWall/9.4"]] * 3
    f = row_finding(10036)
    assert (web.judge(f, blocked_by_filter).result, web.judge_retest(f, blocked_by_filter).result) == ("inconclusive", "cannot_confirm")


@pytest.mark.parametrize("status", [301, 302, *(s for s in REFUSING if s != 500)])
def test_a_marker_on_an_error_page_the_alert_did_not_show_confirms_nothing(status):
    # Rule 40018's alert rests on a 500, so its marker counts on a 500 or on a 2xx. Failed before:
    # reproduced, by the word on any page.
    f = active_finding()
    lines = [{**r, "status": status} if r["send"] < 4 else r for r in replies("40018-positive.jsonl")]
    reason = (f"send 1 got status {status}, and only a 2xx or the status 500 the alert's evidence names shows a page the application sends, so "
              "the marker the reply holds may be a filter's own and cannot confirm the finding")
    assert len(reason) <= web.REASON_MAX
    for got in (web.judge(f, lines), web.judge_replays(f, three_calls(lines))):
        assert (got.result, got.met, got.reason) == ("inconclusive", [True, True, True], reason), got
    for got in (web.judge_retest(f, lines), web.judge_retest_replays(f, three_calls(lines))):
        assert (got.result, got.reason) == ("cannot_confirm", reason), got
    assert web.judge(f, lines, settled_only=False).result == web.judge_retest(f, lines, settled_only=False).result == "reproduced"


@pytest.mark.parametrize("status", [200, 203, 500])
def test_a_marker_on_a_page_or_on_the_status_the_alert_showed_still_confirms(status):
    f = active_finding()
    lines = [{**r, "status": status} if r["send"] < 4 else r for r in replies("40018-positive.jsonl")]
    assert web.judge(f, lines).result == web.judge_retest(f, lines).result == "reproduced"


def test_a_marker_of_a_row_that_names_no_status_counts_on_a_2xx_alone(monkeypatch):
    real = web.table()
    row = {k: v for k, v in real.rows[web.ACTIVE][40018].items() if k != "only_with_status_evidence"}
    monkeypatch.setattr(web, "table", lambda: real._replace(rows={**real.rows, web.ACTIVE: {40018: row}}))
    lines = replies("40018-positive.jsonl")
    got = web.judge(active_finding(), lines)
    assert lines[0]["status"] == 500 and got.result == "inconclusive" and "only a 2xx shows a page the application sends" in got.reason, got
    assert web.judge(active_finding(), [{**r, "status": 200} for r in lines]).result == "reproduced"


@pytest.mark.parametrize("status", [407, 429, 502, 503, 504])
@pytest.mark.parametrize("plugin", [10098, 10036, 10037])
def test_a_gateways_own_header_never_confirms_a_finding(plugin, status):
    # A 502 page with Server: nginx/1.18.0 is the gateway's, and the version it names is not the application's.
    assert web.GATEWAY == {429, 502, 503, 504} and web.IN_PLACE == {407, *web.GATEWAY}
    f = row_finding(plugin)
    held = [dict(r, status=status) for r in replies(f"{plugin}-positive.jsonl")]
    reason = (f"send 1 got status {status}, which a gateway or a proxy in front of the application sends in its place, so what the reply "
              "holds may not be the application's and cannot confirm the finding")
    for got in (web.judge(f, held), web.judge_replays(f, three_calls(held))):
        assert (got.result, got.met, got.reason) == ("inconclusive", [True, True, True], reason), got
    assert (web.judge_retest(f, held).result, web.judge_retest(f, held).reason) == ("cannot_confirm", reason)
    assert web.judge(f, held, settled_only=False).result == "reproduced"
    one = [dict(r, status=status if r["send"] == 3 else 200) for r in held]
    assert web.judge(f, one).reason.startswith(f"send 3 got status {status}, ")


@pytest.mark.parametrize("status", [502, 503, 504])
def test_the_marker_on_a_gateways_page_proves_nothing_either(status):
    lines = [{**r, "status": status} if r["send"] < 4 else r for r in replies("40018-positive.jsonl")]
    got = web.judge(active_finding(), lines)
    assert got.result == "inconclusive" and f"send 1 got status {status}, which a gateway" in got.reason, got


def test_a_gateway_status_a_row_asks_for_is_its_answer(monkeypatch):
    real = web.table()
    row = {**real.rows[web.BASELINE][10098], "criteria": [{"kind": "status_is", "name": "status", "value": "503"},
                                                         *real.rows[web.BASELINE][10098]["criteria"]]}
    monkeypatch.setattr(web, "table", lambda: real._replace(rows={**real.rows, web.BASELINE: {**real.rows[web.BASELINE], 10098: row}}))
    assert web.judge(row_finding(10098), [dict(r, status=503) for r in replies("10098-positive.jsonl")]).result == "reproduced"


@pytest.mark.parametrize(("control", "said"), [
    (None, "no control send without the attack value came back"),
    ({"status": 302}, "did not get a normal answer"),
    ({"status": 503}, "did not get a normal answer"),
    ({"body_b64": ""}, "did not get a normal answer"),
    ({"status": None, "error": "refused"}, "did not arrive whole"),
    ({"body_truncated": True}, "did not arrive whole"),
], ids=["absent", "redirect", "gateway", "empty body", "failed", "cut short"])
def test_a_rule_that_reads_the_page_drops_nothing_without_a_normal_answer_beside_it(control, said):
    f = active_finding()
    lines = replies("40018-negative.jsonl")[:3] if control is None else edited("40018-negative.jsonl", {3: control})
    got = web.judge(f, lines)
    assert (got.result, got.met) == ("inconclusive", [False, False, False]) and said in got.reason, got
    assert web.judge(f, lines, settled_only=False).result == "not_reproduced"
    # With the normal answer it drops as it did, and a rule that reads no page needs none.
    assert web.judge(f, replies("40018-negative.jsonl")).result == "not_reproduced"
    assert web.judge(row_finding(10098), replies("10098-negative.jsonl")).result == "not_reproduced"


def page(body: bytes) -> str:
    return base64.b64encode(body).decode()


SIGN_IN = b"<html><title>Sign in</title><form action=/login method=post><input name=user><input name=password></form></html>"


def on_all(*bodies):
    """The negative fixture with each of its four replies' body set, the last the control's; one body is all four's."""
    bodies = bodies * 4 if len(bodies) == 1 else bodies
    return edited("40018-negative.jsonl", {n: {"body_b64": page(body)} for n, body in enumerate(bodies)})


@pytest.mark.parametrize("lines", [
    lambda: on_all(SIGN_IN),
    lambda: on_all(*(SIGN_IN + b"<!-- token=%dabcDEF%d -->" % (n, n * 7919) for n in range(4))),
], ids=["one page", "a page with a token of its own each time"])
def test_a_rule_that_reads_the_page_drops_nothing_when_every_request_got_one_page(lines):
    # The scan saw a 500 on this very request, and now it gets the page everybody gets: a changed target, no cleared finding.
    f = active_finding()
    for got in (web.judge(f, lines()), web.judge_replays(f, three_calls(lines()))):
        assert (got.result, got.met) == ("inconclusive", [False, False, False]), got
        assert "every request got one page, the one without the attack value too" in got.reason, got.reason
    assert web.judge(f, lines(), settled_only=False).result == "not_reproduced"


def test_a_json_refusal_with_a_new_id_each_time_drops_nothing_and_is_never_a_fix():
    # Each reply's id is its own, so the four read as four pages and the finding was dropped.
    walls = [b'{"error":"sign in first","id":"%s"}' % i for i in (b"3f9a1c7e-abcd-4e5f-beef-0123456789ab", b"9f86d081-dead-4c7d-a2fe-aa0c55ad015b",
                                                                 b"00000000-face-4c7d-a2fe-aa0c55ad015b", b"11111111-cafe-4c7d-a2fe-aa0c55ad015b")]
    f, lines = active_finding(), on_all(*walls)
    for got in (web.judge(f, lines), web.judge_replays(f, three_calls(lines))):
        assert got.result == "inconclusive" and "every request got one page" in got.reason, got
    # An answer with other words still drops it, and a retest is held to the proof's own page: the words alone never fix.
    assert web.judge(f, on_all(b'{"data":[]}', b'{"data":[]}', b'{"data":[]}', walls[3])).result == "not_reproduced"
    got = web.judge_retest(f, on_all(b'{"data":[]}', b'{"data":[]}', b'{"data":[]}', walls[3]), first=first(walls[0]))
    assert got.result == "cannot_confirm" and OTHER in got.reason, got


def asked_all(value, *bodies):
    """on_all's records of a replay whose tool names the path of each request, with `value` in the attacked parameter."""
    return edited("40018-negative.jsonl", {n: {"sent": f"/s?q={value if n < 3 else ''}", "body_b64": page(body)} for n, body in enumerate(bodies)})


def test_a_sign_in_page_that_repeats_the_value_sent_drops_nothing():
    f, wall = active_finding(), SIGN_IN + b"<a href='/s?q=%s'>back</a>"
    lines = asked_all("apple%27", *[wall % b"apple%27"] * 3, wall % b"")
    for got in (web.judge(f, lines), web.judge_replays(f, three_calls(lines))):
        assert got.result == "inconclusive" and "every request got one page" in got.reason, got


@pytest.mark.parametrize("bodies", [
    (b'{"error":"sign in first"}', b'{"data":[]}', b'{"data":[]}', b'{"error":"sign in first"}'),
    (b"<p>Sort by apple1</p>", b"<p>Sort by apple1</p>", b"<p>Sort by apple1</p>", b"<p>Sort by apple2</p>"),
], ids=["one JSON reply like the control and two of other words", "a page with the value and one with a near value"])
def test_leaving_the_value_out_never_drops_a_finding_the_page_alone_keeps_open(bodies):
    # The digest of the words is asked beside the page's own and never in its place, so it can only make more replies one.
    f = active_finding()
    assert web.judge(f, on_all(*bodies)).result == "inconclusive"
    got = web.judge(f, asked_all("apple1", *bodies))
    assert got.result == "inconclusive" and "every request got one page" in got.reason, got


def test_a_retest_is_held_to_the_whole_page_the_value_included():
    # Both pages answer the request without the value, so the value on one of them is the page's own word.
    f, empty = active_finding(), b'{"data":[]}'
    before = asked_all("apple", empty, empty, empty, b"<p>Sort by apple</p>")[3]
    got = web.judge_retest(f, asked_all("apple", empty, empty, empty, b"<p>Sort by </p>"), first=before)
    assert got.result == "cannot_confirm" and OTHER in got.reason, got
    assert web.judge_retest(f, asked_all("apple", empty, empty, empty, b"<p>Sort by apple</p>"), first=before).result == "fixed"


def test_one_page_is_told_by_the_first_call_when_the_later_calls_hold_no_second_digest():
    # Only the call that carries the control holds the second digest, so of three one-send calls the first alone tells.
    lines = on_all(*(SIGN_IN + b"<!-- %d -->" % n for n in range(4)))
    split = [lines[0], *({k: v for k, v in r.items() if k != "page_sha256"} for r in lines[1:3]), lines[3]]
    assert web.judge_replays(active_finding(), three_calls(split)).result == "inconclusive"
    # One attack reply that is another page is enough to drop on, a JSON one with no second digest of its own included.
    other = [lines[0], replies("40018-negative.jsonl")[1], *lines[2:]]
    assert web.judge(active_finding(), other).result == "not_reproduced"


@pytest.mark.parametrize("n", [0, 1, 2])
def test_an_empty_reply_drops_nothing_on_a_rule_that_reads_the_page(n):
    got = web.judge(active_finding(), edited("40018-negative.jsonl", {n: {"body_b64": ""}}))
    assert got.result == "inconclusive" and f"send {n + 1} got an empty page" in got.reason, got


@pytest.mark.parametrize("status", [404, 410])
def test_a_drop_on_a_page_that_is_not_there_names_the_status(status):
    for f, lines, more in ((active_finding(), payload_replies(status), web.HIDES),
                           (row_finding(10098), [dict(r, status=status) for r in replies("10098-negative.jsonl")], "")):
        got = web.judge(f, lines)
        assert got.result == "not_reproduced" and got.reason.endswith(f"; it rests on status {status}{more}"), got
        assert "rests on status" not in web.judge(f, lines, settled_only=False).reason
    assert "rests on status" not in web.judge(active_finding(), replies("40018-negative.jsonl")).reason


def test_a_drop_on_a_rule_that_reads_the_page_says_what_can_hide_the_finding():
    # A sign-in page that repeats the address it was asked for still drops a first candidate, since no
    # first page is there to compare with. The drop is as it was, and its reason now says so.
    asked = on_all(*(SIGN_IN + b"<a href='?returnUrl=" + url + b"'>" for url in (b"/search?q=%27%28", b"/search?q=%27%28", b"/search?q=%27%28", b"/search?q=")))
    for lines in (asked, replies("40018-negative.jsonl")):
        got = web.judge(active_finding(), lines)
        assert got.result == "not_reproduced" and got.reason.endswith("; a page that repeats the request can hide the finding"), got
        assert web.HIDES not in web.judge(active_finding(), lines, settled_only=False).reason
    assert web.HIDES not in web.judge(row_finding(10098), replies("10098-negative.jsonl")).reason


OTHER = "did not get the page the first proof got"
LISTED = b'<html><title>Shop</title><script src=/main.3f9a1c7e.js></script><p>Apple Juice, 12 left</p><!-- 03:25:11 csrf=aB3dE5fG7hJ9kL1mN3pQ5r --></html>'


def first(body=None):
    """The page the first proof got: the positive fixture's control, or one with `body`."""
    return first_page() if body is None else edited("40018-positive.jsonl", {3: {"body_b64": page(body)}})[3]


@pytest.mark.parametrize("wall", [
    SIGN_IN,
    # Within a tenth of the first page's length, and even its very length: the length says nothing now.
    b"<html><title>Sign in</title>" + b"x" * (len(LISTED) - 35) + b"</html>",
], ids=["a sign-in page", "one of the first page's length"])
@pytest.mark.parametrize("token", [b"", b"<!-- %d -->"], ids=["the same each time", "with a number of its own each time"])
def test_a_page_put_in_front_of_the_application_is_no_fix(wall, token):
    f, lines = active_finding(), on_all(*(wall + (token % n if token else b"") for n in range(4)))
    for got in (web.judge_retest(f, lines, first=first(LISTED)), web.judge_retest_replays(f, three_calls(lines), first=first(LISTED))):
        assert (got.result, got.met) == ("cannot_confirm", [False, False, False]) and OTHER in got.reason, got
    assert web.judge_retest(f, lines, settled_only=False).result == "fixed"


@pytest.mark.parametrize(("before", "now"), [
    (b'{"code":200,"data":[]}', b'{"code":403,"data":[]}'),
    (b"<script>location='/Portal/Home2/MainPage/Index'</script>", b"<script>location='/Portal/Login2FA/SignInPage'</script>"),
], ids=["a refusal in a number", "an address with a number in it"])
def test_a_short_page_that_refuses_with_another_number_or_address_is_no_fix(before, now):
    # Each pair had one second digest, and the retest said fixed.
    f, lines = active_finding(), on_all(now)
    for got in (web.judge_retest(f, lines, first=first(before)), web.judge_retest_replays(f, three_calls(lines), first=first(before))):
        assert (got.result, got.met) == ("cannot_confirm", [False, False, False]) and OTHER in got.reason, got
    assert web.judge_retest(f, on_all(before), first=first(before)).result == "fixed"


@pytest.mark.parametrize("none", [None, {}, {"send": 4, "control": True, "status": None, "error": "refused"}])
def test_a_retest_with_no_first_page_to_hold_the_answer_to_is_never_fixed(none):
    got = web.judge_retest(active_finding(), replies("40018-negative.jsonl"), first=none)
    assert got.result == "cannot_confirm" and "the page the first proof got without the attack value is not known" in got.reason, got


NEXT_DAY = LISTED.replace(b"3f9a1c7e", b"77b0e4d2").replace(b"12 left", b"9 left").replace(b"03:25:11", b"14:02:59").replace(b"aB3dE5fG7hJ9kL1mN3pQ5r", b"Zz9yX8wV7uT6sR5qP4oN3m")


@pytest.mark.parametrize(("attack", "harmless", "before"), [
    (b'{"data":[]}', LISTED, LISTED), (LISTED, LISTED, LISTED), (b'{"data":[]}', NEXT_DAY, LISTED), (NEXT_DAY, NEXT_DAY, LISTED),
], ids=["no result", "the value is ignored", "a page with new numbers and tokens", "the value ignored on such a page"])
def test_a_true_fix_reads_fixed(attack, harmless, before):
    # Every attack reply is a page with a 2xx, and the request without the attack value gets the page the proof got.
    f, lines = active_finding(), on_all(attack, attack, attack, harmless)
    for got in (web.judge_retest(f, lines, first=first(before)), web.judge_retest_replays(f, three_calls(lines), first=first(before))):
        assert (got.result, got.met) == ("fixed", [False, False, False]) and got.reason.endswith(web.FIXED_LIMIT), got


def test_an_older_proof_with_no_second_digest_is_held_to_its_hash_alone():
    f, older = active_finding(), {k: v for k, v in first(LISTED).items() if k != "page_sha256"}
    assert web.judge_retest(f, on_all(b"[]", b"[]", b"[]", LISTED), first=older).result == "fixed"
    got = web.judge_retest(f, on_all(b"[]", b"[]", b"[]", NEXT_DAY), first=older)
    assert got.result == "cannot_confirm" and OTHER in got.reason, got


@pytest.mark.parametrize("changes", [
    {n: {"status": 400} for n in range(3)}, {n: {"status": 404} for n in range(3)}, {n: {"status": 410} for n in range(3)},
    {n: {"status": 422} for n in range(3)}, {1: {"status": 400}, 2: {"status": 422}}, {2: {"status": 404}},
    {n: {"status": 204, "body_b64": ""} for n in range(3)}, {0: {"body_b64": ""}},
], ids=["400", "404", "410", "422", "one 400 and one 422", "one 404", "204", "one empty 200"])
def test_a_refusal_or_an_empty_reply_is_never_a_fix_and_the_reason_names_it(changes):
    # An application and a filter in front of it send the same statuses.
    lines = edited("40018-negative.jsonl", changes)
    n = min(changes) + 1
    sent = lines[n - 1]
    got = web.judge_retest(active_finding(), lines, first=first_page())
    assert (got.result, got.reason) == ("cannot_confirm", said_no(n, sent["status"], sent["body_bytes"] == 0)), got
    assert web.judge_retest(active_finding(), lines, settled_only=False).result == "fixed"


def test_no_verdicts_reason_is_longer_than_the_entry_holds():
    # A reason past the schema's cap would stop its own entry. Every row, every status, every page of the control.
    bodies = [{}, {"body_b64": ""}, {"status": 599}, {"status": None, "error": "refused"}, {"body_truncated": True}, {"body_b64": page(SIGN_IN)}]
    cases = [(active_finding(), "40018", [edited("40018-negative.jsonl", {3: c}) for c in bodies] + [on_all(SIGN_IN), replies("40018-positive.jsonl")])]
    cases += [(row_finding(plugin), str(plugin), [replies(f"{plugin}-{kind}.jsonl") for kind in ("negative", "positive")]) for plugin in ROWS]
    longest = 0
    for f, _name, sets in cases:
        for lines in sets:
            for status in (200, 204, 302, 400, 404, 410, 429, 500, 503, 599):
                sent = [r if r.get("control") else {**r, "status": status} for r in lines]
                for got in (web.judge(f, sent), web.judge_retest(f, sent, first=first_page()), web.judge_retest(f, sent)):
                    longest = max(longest, len(got.reason))
    assert 0 < longest <= web.REASON_MAX, longest


def test_the_first_proofs_page_is_its_one_control_reply():
    positive = replies("40018-positive.jsonl")
    assert web.proof_page([positive]) == positive[3] and web.proof_page(three_calls(positive)) == {**positive[3], "send": 2}
    assert web.proof_page([]) is None and web.proof_page([positive[:3]]) is None
    assert web.proof_page([positive, positive]) is None
    assert web.proof_page([[*positive[:3], {**positive[3], "status": None, "error": "refused"}]]) is None


def test_only_a_verdict_todays_rule_does_not_give_is_named_older():
    # A retest is asked again by the retest's judge: one that shows the finding on a page that shows the marker to every
    # request is reproduced by it and inconclusive by a verify's, and is no older verdict.
    from knight import findings

    def named(kind, result, lines, f, at="172.18.0.2", seen=(("172.18.0.2", 0),)):
        # The proof's own calls, at entries 1 to 3, hold the page a retest's answer is held to.
        replays = {n: ({}, {"responses": call, "call": {"resolved_address": at}}) for start, of in ((1, replies("40018-positive.jsonl")), (5, lines)) for n, call in enumerate(three_calls(of), start)}
        f = {**f, "reproduce": {"replays": [{"chain_seq": n} for n in (1, 2, 3)]}, "sources": [{"chain_seq": n, "resolved_address": a} for a, n in seen]}
        return findings._unsettled_before(f, {"kind": kind, "data": {"result": result, "replay_entry": 7, "replay_entries": [5, 6, 7]}}, replays)

    f, static = active_finding(), replies("40018-static.jsonl")
    assert web.judge_replays(f, three_calls(static)).result == "inconclusive"
    assert named("finding_retest_reproduced", "reproduced", static, f) is False
    assert named("finding_retest_fixed", "fixed", replies("40018-negative.jsonl"), f) is False
    assert named("finding_retest_fixed", "fixed", payload_replies(403), f) is True
    # A fixed result on four like sign-in pages is one only the rule before gives.
    signed_out = edited("40018-negative.jsonl", {n: {"body_b64": page(SIGN_IN)} for n in range(4)})
    assert named("finding_retest_fixed", "fixed", signed_out, f) is True
    assert named("finding_dropped", "not_reproduced", payload_replies(403), f) is True
    assert named("finding_dropped", "not_reproduced", payload_replies(404), f) is False
    # So is any verdict on replies from an address no scan before its first replay, entry 5, saw the finding at.
    gone = replies("40018-negative.jsonl")
    for kind, result, lines in (("finding_dropped", "not_reproduced", gone), ("finding_retest_fixed", "fixed", gone), ("finding_replayed", "reproduced", replies("40018-positive.jsonl"))):
        assert named(kind, result, lines, f, at="172.18.0.9") is True, kind
        assert named(kind, result, lines, f, at="172.18.0.9", seen=(("172.18.0.2", 0), ("172.18.0.9", 4))) is False, kind
        assert named(kind, result, lines, f, at="172.18.0.9", seen=(("172.18.0.2", 0), ("172.18.0.9", 5))) is True, kind
    # A retest that shows the finding again counts from any address, so it is no older verdict.
    assert named("finding_retest_reproduced", "reproduced", static, f, at="172.18.0.9") is False


def first_page():
    """The reply the first proof got for the request without the attack value: the control of the row's positive fixture."""
    return replies("40018-positive.jsonl")[3]


def said_no(n, status, empty=False):
    got = "an empty reply with status" if empty else "status"
    return (f"send {n} got {got} {status}, which the application or something in front of it may have sent, so this shows no fix; ask the "
            "client which of the two said no")


@pytest.mark.parametrize("status", sorted({*UNSETTLED, 404, 410} - {500}))
def test_a_retest_the_target_blocks_is_never_fixed(status):
    # The control send got its normal page, so only the attack was blocked: a filter in front is not a fix. A 500 is the
    # status the alert rested on, which has words of its own.
    f = active_finding()
    lines = payload_replies(status)
    for got in (web.judge_retest(f, lines, first=first_page()), web.judge_retest_replays(f, three_calls(lines), first=first_page())):
        assert (got.result, got.reason) == ("cannot_confirm", said_no(1, status)), got
    assert web.judge_retest(f, lines, settled_only=False).result == "fixed"
    assert web.judge_retest_replays(f, three_calls(lines), settled_only=False).result == "fixed"


def test_a_fixed_result_says_what_a_page_sent_with_200_could_hide_and_an_older_one_still_reads():
    f, lines = active_finding(), replies("40018-negative.jsonl")
    today, older = web.judge_retest(f, lines, first=first_page()), web.judge_retest(f, lines, settled_only=False)
    assert today.result == older.result == "fixed" and today.reason == older.reason + web.FIXED_LIMIT
    assert today.reason.endswith("status 200 would read the same") and len(today.reason) <= web.REASON_MAX


def test_reproduced_is_unchanged_by_the_status_rule():
    positive = replies("40018-positive.jsonl")
    assert web.judge(active_finding(), positive).result == "reproduced"
    # The marker in every 500 reply but on the control too is still not verified.
    assert web.judge(active_finding(), replies("40018-static.jsonl")).result == "inconclusive"


@pytest.mark.parametrize("evidence", [500, ["HTTP/1.1 500 Internal Server Error"], {"status": 500}, b"HTTP/1.1 500 Internal Server Error", 5.0])
def test_evidence_that_is_not_text_is_not_replayable(evidence):
    # Tests: a value that is neither text nor None.
    assert web.replayable(active_finding(evidence=evidence)) == STATUS_REFUSED


# The replay tool also resends the four state-changing methods, for the signed send profile alone.
# knight verify keeps judging GET and HEAD findings only: no free replay ever sends a request that changes state.
# Failed before web named the four methods.
def test_knight_verify_still_replays_only_get_and_head():
    from knight import findings

    assert web.METHODS == findings.REPLAY_METHODS == ("GET", "HEAD")
    assert web.STATE_METHODS == ("POST", "PUT", "PATCH", "DELETE") and not set(web.STATE_METHODS) & set(web.METHODS)
    assert web.replayable(row_finding(10038)) is None
    for method in web.STATE_METHODS:
        seen = {**row_finding(10038), "location": {**row_finding(10038)["location"], "method": method}}
        assert web.replayable(seen) == f"it was seen with method {method}, and only GET and HEAD are replayed"


# Failed before findings.request_bytes took a content type and a body.
def test_request_bytes_with_a_body_bind_the_content_type_and_length():
    import hashlib

    from knight import findings

    bare, bare_sha256 = findings.request_bytes("POST", "/a?b=1", "app.example.test")
    assert bare.endswith(b"Connection: close\r\n\r\n") and bare_sha256 == hashlib.sha256(bare).hexdigest()
    # An empty body writes neither body header, whatever type is named, so a request with no body has one spelling.
    assert findings.request_bytes("POST", "/a?b=1", "app.example.test", "text/plain", b"") == (bare, bare_sha256)
    body = b'{"quantity": 1}'
    data, sha256 = findings.request_bytes("POST", "/a?b=1", "app.example.test", "application/json", body)
    assert data == bare[:-2] + b"Content-Type: application/json\r\nContent-Length: 15\r\n\r\n" + body
    assert sha256 == hashlib.sha256(data).hexdigest()
    # The hash binds the type, the length and every byte of the body.
    others = [
        findings.request_bytes("POST", "/a?b=1", "app.example.test", "text/plain", body),
        findings.request_bytes("POST", "/a?b=1", "app.example.test", "application/json", b'{"quantity": 2}'),
        findings.request_bytes("POST", "/a?b=1", "app.example.test", "application/json", body + b" "),
        findings.request_bytes("PUT", "/a?b=1", "app.example.test", "application/json", body),
    ]
    assert len({sha256, bare_sha256, *(other[1] for other in others)}) == 6
    # A body goes out with one of the three types and never over the cap; each refusal is in fixed words.
    at_cap = b"x" * findings.REPLAY_BODY_MAX
    assert findings.request_bytes("POST", "/", "app.example.test", "text/plain", at_cap)[0].endswith(b"Content-Length: 8192\r\n\r\n" + at_cap)
    for kind, sent, why in [
        (None, body, "a request body is sent with one of Knight's content types, and this one names none of them"),
        ("text/html", body, "a request body is sent with one of Knight's content types, and this one names none of them"),
        ("text/plain\r\nX-Added: 1", body, "a request body is sent with one of Knight's content types, and this one names none of them"),
        ("text/plain", at_cap + b"x", "a request body is at most 8192 bytes, and this one is longer"),
    ]:
        with pytest.raises(findings.FindingError) as refused:
            findings.request_bytes("POST", "/", "app.example.test", kind, sent)
        assert str(refused.value) == why
    # A method that takes no body is refused one, and a body is never built for a GET, a HEAD or a DELETE.
    for method in ("GET", "HEAD", "DELETE"):
        with pytest.raises(findings.FindingError) as refused:
            findings.request_bytes(method, "/", "app.example.test", "text/plain", body)
        assert str(refused.value) == "a request body is sent only with POST, PUT or PATCH"


# --- A blind finding confirmed by an out-of-band application security testing (OAST) callback -------
# A blind-class ZAP active alert (web.callback in the table) carries no reply a replay could read; it is confirmed only
# when the lab application calls back to Knight's own listener (containers/oast/listener.py) carrying the call's own token, and the
# confirmed verdict cites the audit chain entry that recorded the interaction. An interaction whose token matches no live
# call, a stray or a spoofed callback, is recorded by the listener and never confirms a finding (hazard C). The real
# wiring of ZAP's correlation id into Knight's per-call token, and the harness that hands the listener's interactions to
# the verifier, are deferred; these tests supply the call token and the interaction records, parsed by
# parse.callback_v1, directly, through the real record and chain writers.
CALLBACK_FIXTURES = ROOT / "tests" / "fixtures" / "verify"
CALLBACK_ROWS = {40046}
CALL_TOKEN = "cafecafe-cafe-cafe-cafe-cafecafecafe"  # gitleaks:allow (a stand-in UUID call token that opens nothing)


def callback_finding(plugin=40046, ref=None, profile="active", tool="zap"):
    row = web.table().callbacks[plugin]
    return finding(plugin, ref=ref or row["alert_refs"][0], profile=profile, tool=tool)


def interactions(name, chain_seq=0):
    """A callback fixture as the listener printed it, read through callback_v1, each record tagged with the audit chain
    entry the harness would record it in (the tests supply that seq; the harness is wired elsewhere)."""
    records = parse.callback_v1((CALLBACK_FIXTURES / name).read_bytes())
    return [{**r, "chain_seq": chain_seq} for r in records]


def test_the_callback_token_shape_is_the_scanners_uuid_and_the_homes_agree():
    # The token is the scanner's one shape, a canonical UUID of 8-4-4-4-12 lowercase hexadecimal characters
    # joined by four hyphens. The verifier's mirror equals the parser's, and both the listener's and the beacon's
    # token_of read the same shape; the hyphen-free run of 32 is refused everywhere now.
    import importlib.util

    def load(path):
        spec = importlib.util.spec_from_file_location(f"shape_{abs(hash(path))}", ROOT / path)
        mod = importlib.util.module_from_spec(spec)
        # No bytecode beside the source: both files sit in image build folders, whose hash a __pycache__ fails.
        before = sys.dont_write_bytecode
        sys.dont_write_bytecode = True
        try:
            spec.loader.exec_module(mod)
        finally:
            sys.dont_write_bytecode = before
        return mod

    listener, beacon = load("containers/oast/listener.py"), load("lab/oast/server.py")
    assert not (ROOT / "containers/oast" / "__pycache__").exists() and not (ROOT / "lab" / "oast" / "__pycache__").exists()
    assert web.CALLBACK_TOKEN.pattern == parse.CALLBACK_TOKEN.pattern
    good = "cafecafe-cafe-cafe-cafe-cafecafecafe"  # gitleaks:allow
    assert parse.CALLBACK_TOKEN.fullmatch(good) and web.CALLBACK_TOKEN.fullmatch(good)
    assert listener.token_of(f"/{good} HTTP/1.1".encode()) == good == beacon.token_of(f"GET /{good}".encode())
    # Every refused form of point 1: the 32-in-a-row (no hyphens), upper case, a missing hyphen, an extra hyphen, and a
    # wrong length. None full-matches the parser or the verifier, and neither token_of finds one in a path.
    for bad in ("cafecafecafecafecafecafecafecafe",  # 32 hex, no hyphens
                "CAFECAFE-CAFE-CAFE-CAFE-CAFECAFECAFE",  # upper case
                "cafecafecafe-cafe-cafe-cafecafecafe",  # a missing hyphen (12-4-4-12)
                "cafecafe-cafe-cafe-cafe-cafe-cafecafe",  # an extra hyphen
                "cafecafe-cafe-cafe-cafe-cafecafecaf",  # 11 in the last group, wrong length
                "cafecafe-cafe-cafe-cafe-cafecafecafef"):  # 13 in the last group, wrong length
        assert not parse.CALLBACK_TOKEN.fullmatch(bad) and not web.CALLBACK_TOKEN.fullmatch(bad), bad
        assert listener.token_of(f"/{bad} HTTP/1.1".encode()) != bad, bad
        assert beacon.token_of(f"GET /{bad}".encode()) != bad, bad


def test_a_finding_is_confirmed_only_by_an_interaction_whose_token_matches_the_call():
    assert set(web.table().callbacks) == CALLBACK_ROWS
    for plugin in sorted(CALLBACK_ROWS):
        f = callback_finding(plugin)
        assert web.callback_confirmable(f) is None, plugin
        # The positive log holds one line carrying the call's own token: that interaction confirms the finding.
        positive = web.judge_callback(f, CALL_TOKEN, interactions(f"{plugin}-positive.jsonl", chain_seq=7), observed=True)
        assert positive.result == "reproduced", (plugin, positive)
        assert positive.criteria_sha256 == web.table().sha256
        # The negative log carries only other tokens or null: nothing equals the call, so it never confirms. It drops the
        # finding only when one of those tokens is the same scan's.
        negative = web.judge_callback(f, CALL_TOKEN, interactions(f"{plugin}-negative.jsonl"), observed=True)
        assert (negative.result, negative.reason) == ("inconclusive", web.CALLBACK_SILENT), (plugin, negative)
        assert web.judge_callback(f, CALL_TOKEN, interactions(f"{plugin}-negative.jsonl"), observed=True, scan_tokens=(CALL_TOKEN, STRAY_TOKEN)).result == "not_reproduced"
        # The same positive log judged against another call's token confirms nothing: only the call's own token counts.
        other = web.judge_callback(f, "deadbeef-dead-beef-dead-beefdeadbeef", interactions(f"{plugin}-positive.jsonl"), observed=True)
        assert (other.result, other.reason) == ("inconclusive", web.CALLBACK_SILENT), (plugin, other)
    # The fixture check the repository checker runs finds each callback row's positive and negative fixture in order.
    assert web.callback_fixture_problems(CALLBACK_FIXTURES) == []


STRAY_TOKEN = "beefbeef-beef-beef-beef-beefbeefbeef"  # gitleaks:allow (the token 40046-negative.jsonl carries)


def test_silence_never_drops_a_blind_finding_and_another_callback_of_the_scan_does():
    # A blocked scan, or a target with no route to the listener, records what a
    # target without the weakness does: nothing. Each inconclusive below was not_reproduced before.
    f = callback_finding()
    log = [{**r, "chain_seq": 3} for r in interactions("40046-negative.jsonl")]
    assert [r["token"] for r in log] == [None, STRAY_TOKEN]
    for window, sent in (([], (CALL_TOKEN, STRAY_TOKEN)), (log[:1], (CALL_TOKEN, STRAY_TOKEN)), (log, ()), (log, (CALL_TOKEN,)), (log, (None, CALL_TOKEN))):
        got = web.judge_callback(f, CALL_TOKEN, window, observed=True, scan_tokens=sent)
        assert (got.result, got.reason, got.chain_seq, got.interaction_index) == ("inconclusive", web.CALLBACK_SILENT, None, None), (window, sent, got)
    # A token the same scan sent at another place came back: the target could reach the listener, and this place did not.
    got = web.judge_callback(f, CALL_TOKEN, log, observed=True, scan_tokens=(CALL_TOKEN, STRAY_TOKEN))
    assert (got.result, got.chain_seq, got.interaction_index) == ("not_reproduced", None, None) and "one carried a token the same scan sent at another place" in got.reason, got
    # A listener that was not observed drops nothing, whatever it holds.
    assert web.judge_callback(f, CALL_TOKEN, log, observed=False, scan_tokens=(CALL_TOKEN, STRAY_TOKEN)).result == "inconclusive"
    # The rule before, which only the chain reader asks for, word for word.
    old = web.judge_callback(f, CALL_TOKEN, [], observed=True, silence_drops=True)
    assert (old.result, old.reason) == ("not_reproduced", "the listener recorded 0 interactions after the call began and none carried this call's token, so no "
                                        "callback confirms the finding")


def test_the_scans_tokens_are_every_well_formed_one_its_record_holds_at_any_place():
    first, second = TWO
    assert web.callback_scan_tokens([probe_record(second), probe_record(first, path="/other"), probe_record(first)]) == tuple(sorted(TWO))
    assert web.callback_scan_tokens([probe_record(first.upper()), {"attack": None}, {}, "x", 7]) == ()
    for alerts in (None, "x", b"x", {"a": 1}, 7, []):
        assert web.callback_scan_tokens(alerts) == ()


def test_an_interaction_with_no_matching_token_is_recorded_and_never_confirms():
    f = callback_finding()
    stray = parse.callback_v1((CALLBACK_FIXTURES / "40046-negative.jsonl").read_bytes())
    # The listener recorded each interaction (a stray token and a spoofed one), yet none carries the call's token.
    assert stray and all(r["token"] != CALL_TOKEN for r in stray)
    verdict = web.judge_callback(f, CALL_TOKEN, [{**r, "chain_seq": 3} for r in stray], observed=True)
    assert (verdict.result, verdict.reason) == ("inconclusive", web.CALLBACK_SILENT), verdict
    assert verdict.chain_seq is None and verdict.interaction_index is None
    # No interaction at all is never a confirmation either.
    assert web.judge_callback(f, CALL_TOKEN, [], observed=True).result == "inconclusive"


def test_a_token_one_character_from_the_calls_own_never_confirms():
    # The token is compared whole, character for character: a token that differs from the call's in its last
    # character, in its first, or only in case, or that is the call's with more after it, is another token.
    f = callback_finding()
    (hit,) = [r for r in parse.callback_v1((CALLBACK_FIXTURES / "40046-positive.jsonl").read_bytes()) if r["token"] == CALL_TOKEN]
    near = (CALL_TOKEN[:-1] + "f", "d" + CALL_TOKEN[1:], CALL_TOKEN.upper(), CALL_TOKEN + "0", CALL_TOKEN[:-1])
    assert CALL_TOKEN not in near and len(set(near)) == len(near)
    for token in near:
        verdict = web.judge_callback(f, CALL_TOKEN, [{**hit, "token": token, "chain_seq": 3}], observed=True)
        assert verdict.result == "inconclusive" and verdict.interaction_index is None, (token, verdict)
    # The same record with the call's own token is the one that confirms.
    assert web.judge_callback(f, CALL_TOKEN, [{**hit, "chain_seq": 3}], observed=True).result == "reproduced"


def test_a_listener_outage_reads_inconclusive_not_a_true_negative():
    # The did-not-run state: an absence of a matching callback reads not_reproduced only when
    # the listener was observed for the call's window; when it was not observed, the same absence is inconclusive,
    # since an outage or a listener that never ran records nothing just as a true negative does.
    f = callback_finding()
    sent = (CALL_TOKEN, STRAY_TOKEN)
    assert web.judge_callback(f, CALL_TOKEN, [], observed=False).result == "inconclusive"
    stray = interactions("40046-negative.jsonl", chain_seq=3)
    assert web.judge_callback(f, CALL_TOKEN, stray, observed=True, scan_tokens=sent).result == "not_reproduced"
    assert web.judge_callback(f, CALL_TOKEN, stray, observed=False, scan_tokens=sent).result == "inconclusive"
    assert "not a true negative" in web.judge_callback(f, CALL_TOKEN, [], observed=False).reason
    # observed has no default and takes no place in the line: a caller that does not say it does not judge, and only
    # the value True is observed, so a truthy word that is not it is not.
    with pytest.raises(TypeError):
        web.judge_callback(f, CALL_TOKEN, [])
    with pytest.raises(TypeError):
        web.judge_callback(f, CALL_TOKEN, [], True)
    assert web.judge_callback(f, CALL_TOKEN, interactions("40046-positive.jsonl", chain_seq=7), observed="yes").result == "inconclusive"


def test_a_callback_never_confirms_when_the_listener_was_not_observed():
    # A listener that was made again or started again between the snapshot and the read, or whose index
    # went backwards, is not observed and reads inconclusive, whatever its log holds. A line in another start's log has
    # no place in this call's window, so even one carrying the call's own token does not confirm.
    f = callback_finding()
    log = interactions("40046-positive.jsonl", chain_seq=7)
    assert web.judge_callback(f, CALL_TOKEN, log, observed=True).result == "reproduced"
    got = web.judge_callback(f, CALL_TOKEN, log, observed=False)
    assert got.result == "inconclusive" and got.chain_seq is None and got.interaction_index is None, got


def test_an_interaction_carrying_another_calls_token_never_confirms_and_holds_no_caller_text():
    # Across calls: an interaction carrying call A's token never confirms call B, whose own token differs,
    # so a token that leaked or was replayed to another call's finding confirms nothing. And the record the judge reads
    # holds only its closed fields (index, protocol, method, the hexadecimal token, the hash and the length): no header,
    # path tail or body the caller wrote, so interaction text is untrusted and scrubbed to its shape before it is judged.
    a_token, b_token = CALL_TOKEN, "deadbeef-dead-beef-dead-beefdeadbeef"  # gitleaks:allow (two distinct stand-in call tokens)
    assert web.CALLBACK_TOKEN.fullmatch(b_token)  # a well-formed token, so the miss below is the token and not its shape
    a_log = interactions("40046-positive.jsonl", chain_seq=5)  # the listener recorded call A's callback
    assert any(r["token"] == a_token for r in a_log)
    assert web.judge_callback(callback_finding(), b_token, a_log, observed=True).result == "inconclusive"
    for r in a_log:
        assert set(r) == {"basis", "bytes", "index", "interaction_sha256", "method", "proto", "token", "chain_seq"}


SNAP_CONTAINER = "0a57" * 16
SNAP = {"address": "172.18.0.9", "port": 8888, "network": "172.18.0.0/16", "container": SNAP_CONTAINER, "started_at": "2026-11-29T10:27:01Z", "last_index": 0,
        # The mark of an empty read: every log begins with it, so the tests above judge the window alone.
        "log_bytes": 0, "log_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "end": {"log_bytes": 0, "log_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}}
READ = {"run_id": "v1", "container": SNAP_CONTAINER, "started_at": "2026-11-29T10:27:01Z", "interactions": 2, "evidence_sha256": "e" * 64}


def probe_record(token=CALL_TOKEN, **changes):
    """A probe record as parse.zap_json_v1 reads one, at the place callback_finding names."""
    return {"plugin_id": 40046, "alert_ref": "40046", "scheme": "http", "host": "app.example.test", "port": 80, "method": "GET", "path": "/",
            "param": None, "attack": token, "evidence": None, **changes}


def test_the_snapshot_is_read_only_from_a_listener_block_that_holds_a_container_a_start_and_an_index():
    assert web.callback_snapshot(SNAP) == (SNAP_CONTAINER, "2026-11-29T10:27:01Z", 0)
    assert web.callback_snapshot({**SNAP, "last_index": -1}) == (SNAP_CONTAINER, "2026-11-29T10:27:01Z", -1)
    # A scan that was no out-of-band call keeps no block, and a record written before the snapshot keeps no index.
    wrong = [None, [], "x", {k: v for k, v in SNAP.items() if k != "last_index"}, {**SNAP, "last_index": -2}, {**SNAP, "last_index": True},
             {**SNAP, "last_index": "0"}, {**SNAP, "last_index": 0.0}, {**SNAP, "container": "cid"}, {**SNAP, "container": SNAP_CONTAINER.upper()},
             {**SNAP, "container": None}, {**SNAP, "started_at": ""}, {**SNAP, "started_at": 7}]
    for block in wrong:
        assert web.callback_snapshot(block) is None, block


def test_a_callback_for_one_blanked_place_never_confirms_the_finding_at_another():
    # Two places another alert blanked to one text are two findings, told apart by the digest
    # the record keeps. By the shown place alone each would take the other's token, and one callback would verify both.
    from knight import findings, loot

    other = "deadbeef-dead-beef-dead-beefdeadbeef"  # gitleaks:allow
    blank = {"path": "/shop/{loot:secret}", "param": "q"}
    records = [probe_record(CALL_TOKEN, **blank, **{loot.PLACE_KEY: "a" * 32}), probe_record(other, **blank, **{loot.PLACE_KEY: "b" * 32})]
    base = callback_finding()
    found = []
    for record in records:
        f = {**base, "engagement": "lab-1", "target": "app.example.test", "location": {**base["location"], **blank}}
        found.append({**f, "id": findings.finding_id("lab-1", "app.example.test", record)})
    assert [web.callback_tokens(f, records) for f in found] == [(CALL_TOKEN,), (other,)]
    # A record from before the digest gives the older finding, which keeps every token of its shown place.
    old = [probe_record(CALL_TOKEN, **blank), probe_record(other, **blank)]
    before = {**found[0], "id": findings.finding_id("lab-1", "app.example.test", old[0])}
    assert web.callback_tokens(before, old) == tuple(sorted((CALL_TOKEN, other))) and web.callback_tokens(found[0], old) == ()


def test_the_tokens_are_every_one_the_scans_own_record_holds_at_the_findings_place():
    f = callback_finding()
    other = "deadbeef-dead-beef-dead-beefdeadbeef"  # gitleaks:allow
    assert web.callback_tokens(f, [probe_record()]) == (CALL_TOKEN,)
    # The same token twice is one token; two that differ at the place are both the scan's own, in sorted order
    # whatever order the record holds them in.
    assert web.callback_tokens(f, [probe_record(), probe_record()]) == (CALL_TOKEN,)
    assert web.callback_tokens(f, [probe_record(), probe_record(other)]) == (CALL_TOKEN, other) == tuple(sorted((CALL_TOKEN, other)))
    assert web.callback_tokens(f, [probe_record(other), probe_record()]) == (CALL_TOKEN, other)
    assert web.callback_tokens(f, []) == ()
    # A record at another place, of another rule, or whose attack is not a token alone by a full match, is not counted.
    elsewhere = [probe_record(other, path="/other"), probe_record(other, param="q"), probe_record(other, method="POST"), probe_record(other, port=3001),
                 probe_record(other, scheme="https"), probe_record(other, host="other.example.test"), probe_record(other, plugin_id=40018),
                 probe_record(other, alert_ref="40046-1"), probe_record(f"http://172.18.0.9:8888/{other}"), probe_record(other + "\n"),
                 probe_record(other.upper()), probe_record(None), probe_record(["x"]), "not a record", None]
    assert web.callback_tokens(f, [probe_record(), *elsewhere]) == (CALL_TOKEN,)
    assert web.callback_tokens(f, elsewhere) == ()
    for alerts in (None, "x", b"x", {"a": 1}, 7):
        assert web.callback_tokens(f, alerts) == ()
    # A finding with no place or no rule names no record.
    for broken in ({**f, "location": None}, {**f, "standards": None}):
        assert web.callback_tokens(broken, [probe_record()]) == ()


def test_the_window_is_every_interaction_above_the_snapshot_and_only_while_the_listener_is_observed():
    log = [{"index": n, "token": None} for n in range(4)]
    snap = web.callback_snapshot({**SNAP, "last_index": 1})
    assert web.callback_window(snap, READ, log) == (True, log[2:])
    # A snapshot of a listener that held nothing takes every line, and one at the log's end takes none: both observed.
    assert web.callback_window(web.callback_snapshot({**SNAP, "last_index": -1}), READ, log) == (True, log)
    assert web.callback_window(web.callback_snapshot({**SNAP, "last_index": 3}), READ, log) == (True, [])
    # An index that went backwards: the log holds fewer lines than the snapshot counted.
    assert web.callback_window(web.callback_snapshot({**SNAP, "last_index": 4}), READ, log) == (False, [])
    # A listener made again, or started again in place, is another listener.
    assert web.callback_window(snap, {**READ, "container": "beef" * 16}, log) == (False, [])
    assert web.callback_window(snap, {**READ, "started_at": "2026-11-29T11:00:00Z"}, log) == (False, [])
    for snapshot, read, interactions in ((None, READ, log), (snap, None, log), (snap, READ, None), (snap, READ, "x"), (snap, READ, [{"token": None}]),
                                         (snap, READ, [{"index": "2"}] * 4)):
        assert web.callback_window(snapshot, read, interactions) == (False, [])


def test_one_read_of_the_listener_judges_a_finding_from_the_scans_own_record():
    f = callback_finding()
    log = parse.callback_v1((CALLBACK_FIXTURES / "40046-positive.jsonl").read_bytes())  # index 1 carries the token
    got = web.judge_callback_read(f, [probe_record()], SNAP, READ, log, 9, log=b"")
    assert (got.result, got.chain_seq, got.interaction_index) == ("reproduced", 9, 1), got
    # The same log judged from a snapshot at index 1: the token's line is at the snapshot, before the call began.
    at = web.judge_callback_read(f, [probe_record()], {**SNAP, "last_index": 1}, READ, log, 9, log=b"")
    assert (at.result, at.reason) == ("inconclusive", web.CALLBACK_SILENT), at
    cases = {
        "no snapshot": ([probe_record()], None, READ, log, "no callback listener with a snapshot"),
        "no token at the place": ([probe_record(path="/other")], SNAP, READ, log, "holds no token it sent at this place"),
        "no read": ([probe_record()], SNAP, None, None, "could not be read"),
        "a read with no log": ([probe_record()], SNAP, READ, None, "could not be read"),
        "another start": ([probe_record()], SNAP, {**READ, "started_at": "2026-11-29T11:00:00Z"}, log, "not read as the one start"),
    }
    for name, (alerts, listener, read, interactions, why) in cases.items():
        got = web.judge_callback_read(f, alerts, listener, read, interactions, 9, log=b"")
        assert got.result == "inconclusive" and why in got.reason, (name, got)
    # A finding no callback confirms is inconclusive before anything else is read.
    assert web.judge_callback_read(finding(10038, ref="10038-1"), [probe_record()], SNAP, READ, log, 9, log=b"").result == "inconclusive"


TWO = ("deadbeef-dead-beef-dead-beefdeadbeef", "0badc0de-0bad-c0de-0bad-c0de0badc0de")  # gitleaks:allow (two stand-in tokens of one scan)


def two_token_log(*tokens):
    """A listener's log as the parser reads it: one interaction per token, in order, index 0 first."""
    return [{"index": n, "proto": "http", "method": "GET", "token": token, "interaction_sha256": f"{n:064x}", "bytes": 103} for n, token in enumerate(tokens)]


def test_two_tokens_at_one_place_confirm_when_either_calls_back_and_the_verdict_cites_that_interaction():
    # A finding is one place, and the scan's own vouched record may hold two tokens there (one page
    # linked with two sets of parameters). Each is this scan's own, so any of them in the window confirms, and the
    # verdict cites the interaction that carried it. Before, two tokens at one place read inconclusive for good, even
    # when both called back, and a target could bring that about on purpose.
    f = callback_finding()
    first, second = TWO
    alerts = [probe_record(first), probe_record(second)]
    snap = {**SNAP, "last_index": 0}
    foreign = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
    # Both called back: the first of them in the log's own order is the one cited, whichever token it carries.
    for order in ((first, second), (second, first)):
        log = two_token_log(None, foreign, *order)
        got = web.judge_callback_read(f, alerts, snap, {**READ, "interactions": 4}, log, 9, log=b"")
        assert (got.result, got.chain_seq, got.interaction_index, got.interaction_sha256) == ("reproduced", 9, 2, f"{2:064x}"), (order, got)
        # The record's own order changes nothing.
        assert web.judge_callback_read(f, alerts[::-1], snap, {**READ, "interactions": 4}, log, 9, log=b"") == got
    # One of the two called back, either one.
    for token in TWO:
        got = web.judge_callback_read(f, alerts, snap, {**READ, "interactions": 3}, two_token_log(None, foreign, token), 9, log=b"")
        assert (got.result, got.interaction_index, got.interaction_sha256) == ("reproduced", 2, f"{2:064x}"), (token, got)
    # Neither called back, and nothing else of the scan did: silence, as with one token. A token of another scan in the
    # window confirms nothing and shows nothing of this scan's target.
    got = web.judge_callback_read(f, alerts, snap, {**READ, "interactions": 3}, two_token_log(None, foreign, None), 9, log=b"")
    assert (got.result, got.reason, got.interaction_index) == ("inconclusive", web.CALLBACK_SILENT, None), got
    # A token of the scan's own at or below the snapshot is before the call began, and confirms nothing.
    got = web.judge_callback_read(f, alerts, {**SNAP, "last_index": 1}, {**READ, "interactions": 3}, two_token_log(first, second, None), 9, log=b"")
    assert got.result == "inconclusive", got
    # A record of another place holds a token of the same scan that is not this finding's: it never confirms this one, and
    # in the window it shows the target could reach the listener, so this one is dropped.
    elsewhere = [probe_record(first), probe_record(second, path="/other")]
    got = web.judge_callback_read(f, elsewhere, snap, {**READ, "interactions": 3}, two_token_log(None, foreign, second), 9, log=b"")
    assert got.result == "not_reproduced", got


def test_the_judge_takes_one_token_or_the_tokens_of_one_place_and_refuses_any_that_is_out_of_shape():
    f = callback_finding()
    first, second = TWO
    log = [{**r, "chain_seq": 7} for r in two_token_log(None, second)]
    assert web.judge_callback(f, second, log, observed=True).result == "reproduced"
    for held in ((first, second), [first, second], {first, second}, frozenset((first, second))):
        got = web.judge_callback(f, held, log, observed=True)
        assert (got.result, got.interaction_index) == ("reproduced", 1), (held, got)
    assert web.judge_callback(f, (first,), log, observed=True).result == "inconclusive"
    assert web.judge_callback(f, (first,), log, observed=True, scan_tokens=TWO).result == "not_reproduced"
    # No token, or any token out of shape beside a good one, is no token to match: never a confirmation.
    for held in ((), [], None, 7, b"x", (first, second.upper()), (second, None), (second, ""), [second, 7], {"token": second}):
        got = web.judge_callback(f, held, log, observed=True)
        assert got.result == "inconclusive" and "carries no token" in got.reason, (held, got)


def test_the_confirmed_finding_cites_the_interactions_chain_entry(home):
    import sealed
    from knight import audit, findings, run

    engagement = "lab-001"
    data = (CALLBACK_FIXTURES / "40046-positive.jsonl").read_bytes()
    records = parse.callback_v1(data)
    # The read is written through the real writers, in the one shape knight verify writes it (verifier._read_listener):
    # the listener's whole log to sealed evidence by hash, and a callback_read entry in the audit chain that names the
    # listener by container and start time. That entry is the one the confirmed verdict must cite. The route from
    # knight verify itself is held in tests/test_verifier.py.
    sealed.key(engagement)
    evidence_sha256 = run.store_evidence(engagement, data)
    read = {"run_id": "v1", "container": "0a57" * 16, "started_at": "2026-11-29T10:27:01.123456789Z", "interactions": len(records),
            "evidence_sha256": evidence_sha256}
    assert sorted(read) == sorted(findings.CALLBACK_READ_FIELDS)
    entry = audit.append(engagement, findings.CALLBACK_READ, read)
    f = callback_finding()
    got = web.judge_callback(f, CALL_TOKEN, [{**r, "chain_seq": entry["seq"]} for r in records], observed=True)
    assert got.result == "reproduced", got
    assert got.chain_seq == entry["seq"]
    hit = next(r for r in records if r["token"] == CALL_TOKEN)
    assert (got.interaction_sha256, got.interaction_index) == (hit["interaction_sha256"], hit["index"])
    assert f"audit chain entry {entry['seq']}" in got.reason
    # The verdict says only what is known and names no sender.
    assert got.reason == f"a request carrying this call's token reached Knight's listener after the call began, recorded at audit chain entry {entry['seq']}"
    assert not any(word in got.reason for word in ("application", "target", "fixture", "beacon", "server called"))


# --- The harness keeps what it has read of the listener's log ----------------------------------------
# The log is a file in the listener's own writable layer, so a listener taken over by a target can rewrite a line it
# wrote earlier. The run loop records the byte length and the SHA-256 of what it read, at the snapshot just before the
# call and once more when the call ends, and the verifier counts the listener observed only when its own read begins,
# byte for byte, with the latest of those (the end read's when present, else the snapshot's).
OTHER_TOKEN = "deadbeef-dead-beef-dead-beefdeadbeef"  # gitleaks:allow (another stand-in call token, of the same length)
NO_END = object()
SNAP_MARK_ONLY = {k: v for k, v in SNAP.items() if k != "end"}  # a listener block with the snapshot's mark and no end read


def raw_log(*tokens):
    """A listener's log as containers/oast/listener.py writes it, as bytes: one line per interaction, index 0 first."""
    return b"".join(json.dumps({"v": 1, "index": n, "proto": "http", "method": "GET", "token": token, "interaction_sha256": f"{n:064x}", "bytes": 103},
                               separators=(",", ":")).encode() + b"\n" for n, token in enumerate(tokens))


def mark(data):
    """What the run loop records of one read of the log: its byte length and its SHA-256."""
    import hashlib

    return {"log_bytes": len(data), "log_sha256": hashlib.sha256(data).hexdigest()}


def kept_block(snapshot, last_index, end=NO_END):
    """A scan's listener block that kept `snapshot`'s mark at the snapshot and, when given, `end` as its end read."""
    block = {**SNAP_MARK_ONLY, "last_index": last_index, **mark(snapshot)}
    if end is not NO_END:
        block["end"] = end
    return block


def judged(block, log):
    """The verdict on callback_finding from one read of the listener that returned `log`."""
    return web.judge_callback_read(callback_finding(), [probe_record()], block, {**READ, "interactions": len(parse.callback_v1(log))},
                                   parse.callback_v1(log), 9, log=log)


def test_a_rewritten_earlier_line_reads_inconclusive_never_not_reproduced():
    # The scan: the snapshot read the one line before the call, the target called back during it, and the end read kept
    # both lines. Then a listener taken over rewrites the callback's line before knight verify reads it.
    before, at_end = raw_log(None), raw_log(None, CALL_TOKEN)
    block = kept_block(before, 0, end=mark(at_end))
    assert judged(block, at_end).result == "reproduced"
    for rewritten in (raw_log(None, None), raw_log(None, OTHER_TOKEN), raw_log(OTHER_TOKEN, CALL_TOKEN)):
        assert len(parse.callback_v1(rewritten)) == 2
        got = judged(block, rewritten)
        assert (got.result, got.reason, got.chain_seq, got.interaction_index) == ("inconclusive", web.CALLBACK_REWRITTEN, None, None), (rewritten, got)
    # The same length, one byte changed: the length alone is no proof.
    same = raw_log(None, OTHER_TOKEN)
    assert len(same) == len(at_end) and judged(block, same).reason == web.CALLBACK_REWRITTEN


def test_an_appended_line_still_counts():
    before, at_end = raw_log(None), raw_log(None, None)
    block = kept_block(before, 0, end=mark(at_end))
    # A callback that came after the call's end read is a line appended past what the harness kept: it counts.
    late = raw_log(None, None, CALL_TOKEN)
    got = judged(block, late)
    assert (got.result, got.interaction_index) == ("reproduced", 2), got
    # Exactly the bytes kept, and those bytes with lines after them, are both observed: with no token of the scan, silence.
    assert judged(block, at_end).reason == web.CALLBACK_SILENT
    assert judged(block, raw_log(None, None, OTHER_TOKEN)).reason == web.CALLBACK_SILENT


def test_a_shorter_log_reads_inconclusive():
    # The end read kept three lines; the verifier reads two. The snapshot's last index is 0, so the count alone would
    # say the index never went backwards: the bytes say a line the harness read is gone.
    block = kept_block(raw_log(None), 0, end=mark(raw_log(None, CALL_TOKEN, None)))
    for shorter in (raw_log(None, CALL_TOKEN), raw_log(None)):
        got = judged(block, shorter)
        assert (got.result, got.reason) == ("inconclusive", web.CALLBACK_REWRITTEN), (shorter, got)


def test_the_end_read_is_used_when_present():
    # The callback's line is above the snapshot and inside the end read. A rewrite of it leaves the snapshot's bytes
    # whole, so only the end read's mark catches it: with the end read, inconclusive. The same block with no end read is
    # judged from the snapshot, which does not see the rewrite, so it seals no negative either.
    before, at_end, rewritten = raw_log(None), raw_log(None, CALL_TOKEN), raw_log(None, None)
    assert judged(kept_block(before, 0, end=mark(at_end)), rewritten).reason == web.CALLBACK_REWRITTEN
    got = judged(kept_block(before, 0), rewritten)
    assert (got.result, got.reason) == ("inconclusive", web.CALLBACK_END_UNREAD), got
    # The end read's mark is not the only one: a log that begins with the end read's bytes and not the snapshot's is a
    # log the harness's own two reads say was cut between them (L-C).
    got = judged({**kept_block(raw_log(OTHER_TOKEN), 0), "end": mark(at_end)}, at_end)
    assert (got.result, got.reason) == ("inconclusive", web.CALLBACK_REWRITTEN), got


def test_a_failed_end_read_falls_back_to_the_snapshot():
    # A read that failed at the call's end is recorded as null and the snapshot's mark is the one kept.
    before = raw_log(OTHER_TOKEN)
    block = kept_block(before, 0, end=None)
    assert judged(block, raw_log(OTHER_TOKEN, CALL_TOKEN)).result == "reproduced"
    # With no end read kept, no token in the window is inconclusive, never a true negative.
    got = judged(block, raw_log(OTHER_TOKEN, None))
    assert (got.result, got.reason, got.interaction_index) == ("inconclusive", web.CALLBACK_END_UNREAD, None), got
    # A line the snapshot read, rewritten, is still caught.
    got = judged(block, raw_log(None, CALL_TOKEN))
    assert (got.result, got.reason) == ("inconclusive", web.CALLBACK_REWRITTEN), got


def test_a_record_written_before_the_harness_kept_its_reads_never_reads_as_observed():
    # A run record written by an older Knight keeps no length and no SHA-256 of the log. Nothing shows the log read
    # now begins with what the harness read, so the finding is inconclusive in fixed words, even with the call's token
    # in the window: never observed by default.
    old = {k: v for k, v in SNAP.items() if k not in ("log_bytes", "log_sha256", "end")}
    assert old["last_index"] == 0 and web.callback_snapshot(old) is not None
    for log in (raw_log(None, CALL_TOKEN), raw_log(None, None)):
        got = judged(old, log)
        assert (got.result, got.reason) == ("inconclusive", web.CALLBACK_NOT_KEPT), got
    assert web.callback_kept(old) is None


def test_a_kept_mark_out_of_shape_never_reads_as_observed():
    good = mark(raw_log(None))
    assert web.callback_kept({**SNAP_MARK_ONLY, **good}) == (good["log_bytes"], good["log_sha256"])
    assert web.callback_kept({**SNAP_MARK_ONLY, **good, "end": None}) == (good["log_bytes"], good["log_sha256"])
    end = mark(raw_log(None, None))
    assert web.callback_kept({**SNAP_MARK_ONLY, **good, "end": end}) == (end["log_bytes"], end["log_sha256"])
    wrong = [{"log_bytes": -1}, {"log_bytes": True}, {"log_bytes": "48"}, {"log_bytes": 48.0}, {"log_bytes": None},
             {"log_sha256": good["log_sha256"].upper()}, {"log_sha256": good["log_sha256"][:63]}, {"log_sha256": None}, {"log_sha256": 7},
             {"log_sha256": good["log_sha256"] + "\n"}]
    for change in wrong:
        assert web.callback_kept({**SNAP_MARK_ONLY, **good, **change}) is None, change
        # An end read out of shape is no end read and no snapshot either: the block is not one the harness wrote.
        assert web.callback_kept({**SNAP_MARK_ONLY, **good, "end": {**end, **change}}) is None, change
    for odd in ({}, [], "x", 0, False, {"log_bytes": 3}, {"log_sha256": good["log_sha256"]}):
        assert web.callback_kept({**SNAP_MARK_ONLY, **good, "end": odd}) is None, odd
    assert web.callback_kept(None) is None and web.callback_kept([]) is None
    # With an end read kept, the snapshot's mark must be well formed too (L-C).
    for change in wrong:
        assert web.callback_kept({**SNAP_MARK_ONLY, **good, **change, "end": end}) is None, change


def test_the_judge_needs_the_logs_bytes_by_name():
    log = raw_log(None, CALL_TOKEN)
    block = kept_block(raw_log(None), 0)
    with pytest.raises(TypeError):
        web.judge_callback_read(callback_finding(), [probe_record()], block, READ, parse.callback_v1(log), 9)
    # A read with no bytes is a read that could not be made whole: inconclusive, as a read with no log is.
    got = web.judge_callback_read(callback_finding(), [probe_record()], block, READ, parse.callback_v1(log), 9, log=None)
    assert got.result == "inconclusive" and "could not be read" in got.reason, got


# --- The harness seals no negative over lines it did not keep -------------------------------------------


def test_a_null_end_read_confirms_a_token_but_never_gives_a_true_negative():
    # A taken-over listener can make the end read fail on purpose, and then rewrite any line after the snapshot. With a
    # null end mark the snapshot's bytes must still begin the log, a token in the window still confirms, and no token in
    # the window is inconclusive in words of its own: the lines it would clear were never kept.
    before = raw_log(OTHER_TOKEN)
    for end in (None, NO_END):
        block = kept_block(before, 0, end=end)
        got = judged(block, raw_log(OTHER_TOKEN, None, CALL_TOKEN))
        assert (got.result, got.interaction_index) == ("reproduced", 2), (end, got)
        for log in (raw_log(OTHER_TOKEN), raw_log(OTHER_TOKEN, None), raw_log(OTHER_TOKEN, OTHER_TOKEN, None)):
            got = judged(block, log)
            assert (got.result, got.reason, got.chain_seq, got.interaction_index) == ("inconclusive", web.CALLBACK_END_UNREAD, None, None), (end, log, got)
        # The snapshot's prefix still holds first: a rewrite of a line it read is that refusal, not this one.
        assert judged(block, raw_log(None, None)).reason == web.CALLBACK_REWRITTEN
    # An end mark present, and no token of the scan in the window: silence, in words of its own.
    at_end = raw_log(OTHER_TOKEN, None)
    for log in (at_end, raw_log(OTHER_TOKEN, None, OTHER_TOKEN)):
        got = judged(kept_block(before, 0, end=mark(at_end)), log)
        assert (got.result, got.reason) == ("inconclusive", web.CALLBACK_SILENT), (log, got)
    assert "never kept" in web.CALLBACK_END_UNREAD and "not a true negative" in web.CALLBACK_END_UNREAD


# --- with an end read kept, the log must begin with both marks ---------------------------------------


def test_the_log_must_begin_with_both_marks_and_the_end_read_may_not_be_shorter():
    # The harness's own two reads must agree: an end read shorter than the snapshot's, or one that does not begin with
    # it, is a log cut between them, and the verdict is the fixed words for a rewritten log, never a true negative.
    before, at_end = raw_log(OTHER_TOKEN, None), raw_log(OTHER_TOKEN, None, None)
    assert judged(kept_block(before, 1, end=mark(at_end)), at_end).reason == web.CALLBACK_SILENT
    cases = {
        # the end read is a prefix of the snapshot's bytes: the log begins with both, and only the lengths say it was cut
        "an end read shorter than the snapshot": (raw_log(OTHER_TOKEN, None), raw_log(OTHER_TOKEN), raw_log(OTHER_TOKEN, None, None)),
        # an empty end read, which every log begins with
        "an empty end read": (raw_log(OTHER_TOKEN, None), b"", raw_log(OTHER_TOKEN, None, None)),
        # the end read and the log agree, and the snapshot's line was rewritten in between
        "a snapshot the end read does not begin with": (raw_log(CALL_TOKEN, None), raw_log(OTHER_TOKEN, None, None), raw_log(OTHER_TOKEN, None, None)),
    }
    for name, (snap, end, log) in cases.items():
        got = judged(kept_block(snap, 1, end=mark(end)), log)
        assert (got.result, got.reason) == ("inconclusive", web.CALLBACK_REWRITTEN), (name, got)
    # Equal lengths are no cut: an end read that held no new line is the snapshot's bytes again.
    assert judged(kept_block(before, 1, end=mark(before)), raw_log(OTHER_TOKEN, None, CALL_TOKEN)).result == "reproduced"


# --- For the campaign loop: knight verify --dry-run --json ---------------------------------------------------
# The loop's supervisor sizes its verify step from this object before it reserves the step, and it must never read a
# target's text. So the object holds finding ids, whole numbers and fixed reason codes, and nothing else: no path, host,
# title or reason sentence. The scan and the replays below run as tests/test_verifier.py runs them, on its fake Docker.

def dry_json(verified, capsys, *extra):
    import test_verifier as lab

    capsys.readouterr()
    code = lab.verify(verified, "--dry-run", "--json", *extra)
    got = capsys.readouterr()
    return code, got.out, got.err


def home_files(home):
    """Every file under the Knight home with its bytes, so a test can hold that a command wrote nothing there."""
    return {str(path.relative_to(home)): path.read_bytes() for path in sorted(home.rglob("*")) if path.is_file()}


@needs_opa
def test_the_dry_run_json_names_every_finding_the_real_run_would_replay(verified, home, docker, monkeypatch, capsys):
    import test_verifier as lab
    from knight import profile, verifier

    found = lab.scanned(verified, docker, monkeypatch)
    sent = lab.answer(docker, monkeypatch, lab.OPEN)
    code, out, err = dry_json(verified, capsys)
    assert (code, err, sent) == (0, "", [])
    doc = json.loads(out)
    assert set(doc) == {"groups", "skipped"}
    # One group per distinct request, each naming its findings, its calls and the timeout of each call's profile.
    assert [set(g) for g in doc["groups"]] == [{"findings", "calls", "timeout_seconds"}] * len(lab.REQUESTS)
    timeout = profile.load("web", "replay", catalog_profile="request").timeout_seconds
    assert all(g["calls"] == web.SENDS and g["timeout_seconds"] == [timeout] * web.SENDS for g in doc["groups"])
    planned = [fid for g in doc["groups"] for fid in g["findings"]]
    assert len(planned) == len(set(planned)) == 10
    # Group for group what the verifier plans, in its order, each group's ids in its order.
    groups, _skipped = verifier.plan(lab.ENGAGEMENT)
    assert [g["findings"] for g in doc["groups"]] == [[f["id"] for f in group.findings] for group in groups]
    # Every other candidate is skipped under a fixed code, so each candidate is named exactly once.
    unjudged = sorted(f["id"] for f in found if f["standards"]["zap_plugin_id"] == 10109)
    assert doc["skipped"] == [{"finding": fid, "reason": "not_replayable"} for fid in unjudged] and len(unjudged) == 5
    assert sorted([*planned, *unjudged]) == sorted(f["id"] for f in found)
    # The real run then replays those findings and no other, in that many calls.
    assert lab.verify(verified, "--workers", "1") == 0
    assert sorted(e["data"]["finding"] for e in lab.verdicts()) == sorted(planned)
    assert len(lab.replay_calls()) == len(sent) == sum(g["calls"] for g in doc["groups"])


@needs_opa
def test_the_dry_run_json_names_only_the_findings_asked_for(verified, home, docker, monkeypatch, capsys):
    import test_verifier as lab

    found = lab.scanned(verified, docker, monkeypatch)
    from knight import profile

    csp = lab.by_path(found, 10038)["/"]
    timeout = profile.load("web", "replay", catalog_profile="request").timeout_seconds
    code, out, _err = dry_json(verified, capsys, "--finding", csp["id"])
    assert code == 0 and json.loads(out) == {"groups": [{"findings": [csp["id"]], "calls": 3, "timeout_seconds": [timeout] * 3}], "skipped": []}
    sent = lab.answer(docker, monkeypatch, lab.OPEN)
    assert lab.verify(verified, "--workers", "1", "--finding", csp["id"]) == 0
    assert [e["data"]["finding"] for e in lab.verdicts()] == [csp["id"]] and len(sent) == 3


@needs_opa
def test_the_dry_run_json_holds_no_request_text(verified, home, docker, monkeypatch, capsys, tmp_path):
    import re

    import test_verifier as lab
    from knight import verifier

    found = lab.scanned(verified, docker, monkeypatch)
    active = lab.active_scanned()
    capsys.readouterr()
    # The text dry run names each request's URL and each skip's reason sentence; the JSON must hold neither.
    assert lab.verify(verified, "--dry-run") == 0
    said = capsys.readouterr().out
    assert "http://juice-shop.lab.test:3000/ftp" in said and "has no row in catalog/verification.yaml" in said and "exploit class work" in said
    empty = tmp_path / "approvals"
    empty.mkdir()
    for extra, code in (((), "needs_approval"), (("--approvals", str(empty)), "approval_unreadable")):
        status, out, err = dry_json(verified, capsys, *extra)
        assert (status, err) == (0, "")
        doc = json.loads(out)
        # No slash, so no path and no URL; no host; no word of a reason sentence or of the approvals folder's path.
        for text in ("/", "juice-shop", "http", "catalog", "exploit", "approval for", str(empty), active["location"]["param"] + "=", "SQL"):
            assert text not in out, text
        for f in [*found, active]:
            for text in (f["title"], f["location"]["host"], f["location"]["url"], f["evidence_excerpt"]):
                assert text is None or text not in out, text
        # Every value is a finding id, a whole number or one of the fixed codes.
        ids = [fid for g in doc["groups"] for fid in g["findings"]] + [s["finding"] for s in doc["skipped"]]
        assert all(re.fullmatch(r"F-[0-9a-f]{24}", fid) for fid in ids) and sorted(ids) == sorted(f["id"] for f in [*found, active])
        assert all(type(g["calls"]) is int and all(type(n) is int and n > 0 for n in g["timeout_seconds"]) and len(g["timeout_seconds"]) == g["calls"]
                   for g in doc["groups"])
        assert {s["reason"] for s in doc["skipped"]} == {"not_replayable", code} <= set(verifier.SKIP_CODES)
        assert {s["finding"]: s["reason"] for s in doc["skipped"]}[active["id"]] == code
        # The whole of standard output is the one object, printed as every other --json is.
        assert out == json.dumps(doc, indent=2, sort_keys=True) + "\n"


@needs_opa
def test_the_dry_run_json_writes_nothing_to_the_chain(verified, home, docker, monkeypatch, capsys):
    import test_verifier as lab
    from knight import audit

    lab.scanned(verified, docker, monkeypatch)
    sent = lab.answer(docker, monkeypatch, lab.OPEN)
    # One text dry run first, so anything the first read of a scope records is already there.
    assert lab.verify(verified, "--dry-run") == 0
    chain, files, ran = audit.chain_path(lab.ENGAGEMENT).read_bytes(), home_files(home), len(docker.calls)
    entries = audit.entries(lab.ENGAGEMENT)
    code, out, _err = dry_json(verified, capsys)
    assert code == 0 and json.loads(out)["groups"]
    # No entry, no record, no evidence, no lease and no container: the chain file and every file beside it are the same bytes.
    assert audit.chain_path(lab.ENGAGEMENT).read_bytes() == chain and audit.entries(lab.ENGAGEMENT) == entries
    assert home_files(home) == files and sent == [] and len(docker.calls) == ran
    # The same chain gives the same object.
    assert dry_json(verified, capsys)[1] == out


def test_json_goes_only_with_the_dry_run(verified, home, capsys, tmp_path):
    import test_verifier as lab

    for extra in ((), ("--emit-calls", str(tmp_path / "calls"))):
        capsys.readouterr()
        assert lab.verify(verified, "--json", *extra) == 2
        got = capsys.readouterr()
        assert (got.out, got.err) == ("", "refuse: --json prints the dry run's plan as ids and numbers; give it with --dry-run\n")
    assert not (tmp_path / "calls").exists()


def test_each_way_a_candidate_is_skipped_has_one_fixed_code():
    from knight import verifier

    # one_road_off_lab: an exploit class request after the run's first, off the lab.
    assert verifier.SKIP_CODES == ("no_replay_for_lane", "not_replayable", "needs_approval", "approval_unreadable", "callback_only",
                                   "source_unread", "token_not_ready", "one_road_off_lab")
    why = verifier.Why("ZAP rule 10109 has no row", "not_replayable")
    # The reason reads and compares as the text it always was, and carries its code beside it.
    assert why == "ZAP rule 10109 has no row" and isinstance(why, str) and why.code == "not_replayable"
    assert f"skip F-1: {why}" == "skip F-1: ZAP rule 10109 has no row"
    with pytest.raises(ValueError, match="no skip code"):
        verifier.Why("text", "anything else")
    # A reason with no code, as a caller outside the verifier could hand the report, is refused: its text is never printed.
    report = verifier.Report([], [({"id": "F-" + "0" * 24}, "a sentence a hook wrote")])
    with pytest.raises(verifier.VerifierError, match="carries no fixed code"):
        verifier.dry_json(report, "lab-001", "v1")
    # An id that is not of the minted shape is refused, never printed.
    with pytest.raises(verifier.VerifierError, match="not of the shape Knight mints"):
        verifier.dry_json(verifier.Report([], [({"id": "F-1/../x"}, verifier.Why("text", "not_replayable"))]), "lab-001", "v1")


def test_the_dry_run_json_sizes_a_group_by_its_own_lanes_call_and_profile(verified, home, monkeypatch):
    import test_verifier as lab
    from knight import profile, verifier

    # An mcp finding is looked at again with one mcp-scan inspect call, never three replay calls, and that call's
    # profile has its own timeout: the object must size the group by the call its row shapes.
    f = lab.inventoried(verified, monkeypatch)
    report = verifier.verify(lab.ENGAGEMENT, "v1", lab.mcp_scope(verified), verified[2], dry_run=True)
    inspect = profile.load("mcp", "mcp-scan", catalog_profile="inspect").timeout_seconds
    replay = profile.load("web", "replay", catalog_profile="request").timeout_seconds
    assert inspect != replay
    assert verifier.dry_json(report, lab.ENGAGEMENT, "v1") == {"groups": [{"findings": [f["id"]], "calls": 1, "timeout_seconds": [inspect]}], "skipped": []}


@needs_opa
def test_a_candidate_of_a_lane_with_no_replay_hook_is_skipped_under_its_own_code(verified, home, docker, monkeypatch, capsys):
    import dataclasses

    import test_verifier as lab
    from knight import findings, verifier

    found = lab.scanned(verified, docker, monkeypatch)
    monkeypatch.setitem(findings.LANES, "web", dataclasses.replace(findings.LANES["web"], replayable=None))
    groups, skipped = verifier.plan(lab.ENGAGEMENT)
    assert groups == [] and {why for _f, why in skipped} == {verifier.NO_HOOK.format(lane="web")}
    code, out, _err = dry_json(verified, capsys)
    assert code == 0 and json.loads(out) == {"groups": [], "skipped": [{"finding": f["id"], "reason": "no_replay_for_lane"} for f in found]}


def test_the_dry_run_json_refuses_a_groups_id_that_is_not_of_the_minted_shape():
    from types import SimpleNamespace

    from knight import verifier

    for bad in ("F-1/../x", "F-" + "0" * 24 + "\n", None):
        group = SimpleNamespace(findings=[{"id": "F-" + "0" * 24}, {"id": bad}], calls=lambda engagement, run_id: [])
        with pytest.raises(verifier.VerifierError, match="not of the shape Knight mints"):
            verifier.dry_json(verifier.Report([group], []), "lab-001", "v1")


# --- The retest flow: judge_retest ---------------------------------------------------------------------------
# A retest replays a verified finding after the client says it is fixed, with the same three sends and one control send
# a verify takes, and gives one of three results, all by code: reproduced when all three replies meet every criterion,
# whatever the control says; fixed when none of the three meet them, every reply arrived, and the control send got a
# normal answer (its row's status and a body that is not empty); cannot_confirm for anything else. One failed request
# never means fixed. judge itself is not changed: judge_retest reads the control on a drop, which judge never does.


def edited(name, changes):
    """A replay fixture with lines changed by index (`changes` maps an index to the fields it sets), read through the
    parser the run loop uses."""
    lines = [json.loads(line) for line in (FIXTURES / name).read_text().splitlines() if line.strip()]
    for n, fields in changes.items():
        lines[n].update(fields)
    return parse.replay_v1("".join(json.dumps(d) + "\n" for d in lines).encode())


FIXED = ("all 3 replies arrived and none met the criteria, and the control send without the attack value got a normal "
         "answer (status 2xx with a body that is not empty)")


def test_a_retest_is_fixed_when_no_reply_meets_the_criteria_and_the_control_gets_a_normal_answer():
    f = active_finding()
    negative = replies("40018-negative.jsonl")
    assert [(r["status"], r["markers"], r.get("control")) for r in negative] == [(200, [], None)] * 3 + [(200, [], True)]
    for got in (web.judge_retest(f, negative, first=first_page()), web.judge_retest_replays(f, three_calls(negative), first=first_page())):
        assert (got.result, got.met) == ("fixed", [False, False, False]), got
        assert got.reason.endswith(FIXED.split("criteria", 1)[1] + web.FIXED_LIMIT), got.reason
    assert web.RETEST_RESULTS == ("reproduced", "fixed", "cannot_confirm")


@pytest.mark.parametrize(("control", "said"), [
    (None, "no control send"),
    ({"status": 302}, "did not get a normal answer"),
    ({"status": 500}, "did not get a normal answer"),
    ({"body_b64": ""}, "did not get a normal answer"),
    ({"status": None, "error": "refused"}, "did not arrive whole"),
    ({"body_truncated": True}, "did not arrive whole"),
], ids=["absent", "redirect", "error", "empty body", "failed", "cut short"])
def test_a_retest_with_no_reply_meeting_the_criteria_is_never_fixed_without_a_whole_normal_control(control, said):
    f = active_finding()
    responses = replies("40018-negative.jsonl")[:3] if control is None else edited("40018-negative.jsonl", {3: control})
    got = web.judge_retest(f, responses, first=first_page())
    assert (got.result, got.met) == ("cannot_confirm", [False, False, False]), got
    assert said in got.reason, got.reason


@pytest.mark.parametrize("fixture", ["40018-positive.jsonl", "40018-static.jsonl"])
def test_a_retest_where_every_reply_meets_the_criteria_is_reproduced_whatever_the_control_says(fixture):
    f = active_finding()
    responses = replies(fixture)
    for got in (web.judge_retest(f, responses), web.judge_retest(f, responses[:3]), web.judge_retest_replays(f, three_calls(responses))):
        assert (got.result, got.met) == ("reproduced", [True, True, True]), got
    # Even a control that failed leaves a reproduced retest reproduced: the attack itself showed the finding.
    assert web.judge_retest(f, edited(fixture, {3: {"status": None, "error": "refused"}})).result == "reproduced"


def test_a_retest_whose_replies_disagree_or_did_not_arrive_cannot_confirm():
    f = active_finding()
    # One of three met: the replies disagree.
    one = edited("40018-negative.jsonl", {0: {"status": 500, "body_b64": base64.b64encode(b"SQLITE_ERROR").decode()}})
    assert one[0]["markers"] == ["SQLITE_ERROR"]
    got = web.judge_retest(f, one)
    assert got.result == "cannot_confirm" and "disagree" in got.reason, got
    # A send that did not arrive is never a miss, so never fixed, even with a healthy control.
    lost = edited("40018-negative.jsonl", {1: {"status": None, "error": "refused"}})
    got = web.judge_retest(f, lost)
    assert got.result == "cannot_confirm" and "send 2 did not arrive whole" in got.reason, got
    # Two replies in place of three.
    got = web.judge_retest(f, [*replies("40018-negative.jsonl")[:2], replies("40018-negative.jsonl")[3]])
    assert got.result == "cannot_confirm", got


def test_a_retest_of_a_status_line_row_whose_payload_still_gets_that_status_cannot_confirm():
    # Row 40018 is judged on the status line its alert showed (500). Payload replies that lost the marker but still get
    # 500 repeat what the alert rested on, as _inconclusive_if_status_kept says for a verify: that is no fix.
    f = active_finding()
    kept = edited("40018-negative.jsonl", {0: {"status": 500}, 1: {"status": 500}, 2: {"status": 500}})
    got = web.judge_retest(f, kept)
    assert got.result == "cannot_confirm" and "still got status 500" in got.reason, got


def test_a_retest_with_two_controls_or_a_control_not_last_cannot_confirm():
    f = active_finding()
    negative = replies("40018-negative.jsonl")
    two = [*negative, {**negative[3], "send": 5}]
    early = [negative[0], negative[3], negative[1], negative[2]]
    for responses in (two, early):
        got = web.judge_retest(f, responses, first=first_page())
        assert got.result == "cannot_confirm" and "control" in got.reason, got


def test_a_retest_of_a_row_with_no_control_is_reproduced_or_cannot_confirm_never_fixed():
    # Decision R2: a row that reads no body takes no control send, so nothing shows the target answered normally; such a
    # finding can be shown still there, never fixed, until a retest control is added to its row.
    csp = row_finding(10038)
    assert not web.needs_control(web.table().rows[web.BASELINE][10038])
    assert web.judge_retest(csp, replies("10038-positive.jsonl")).result == "reproduced"
    got = web.judge_retest(csp, replies("10038-negative.jsonl"))
    assert got.result == "cannot_confirm" and "never shows it fixed" in got.reason, got


def test_a_retest_of_a_finding_no_replay_can_judge_cannot_confirm_and_says_why():
    got = web.judge_retest(finding(99999), replies("40018-negative.jsonl"))
    assert got.result == "cannot_confirm" and "has no row" in got.reason, got


def test_judge_retest_never_says_fixed_for_a_reply_set_judge_reproduces_or_cannot_judge():
    # The two judges agree wherever judge is sure: a verify that reproduces is a retest that reproduces, and a retest is
    # fixed only where judge would drop.
    f = active_finding()
    for name in ("40018-positive.jsonl", "40018-negative.jsonl", "40018-static.jsonl"):
        responses = replies(name)
        verify, retest = web.judge(f, responses), web.judge_retest(f, responses, first=first_page())
        if verify.result == "reproduced":
            assert retest.result == "reproduced", name
        if retest.result == "fixed":
            assert verify.result == "not_reproduced", name


def test_a_retest_of_one_call_judges_its_replies_as_sent_and_a_bad_shape_cannot_confirm():
    f = active_finding()
    negative = replies("40018-negative.jsonl")
    # One call of three whose sends are not 1, 2, 3 is not renumbered into a fix.
    shuffled = [{**negative[0], "send": 2}, {**negative[1], "send": 1}, negative[2], negative[3]]
    assert web.judge_retest_replays(f, [shuffled], first=first_page()).result == "cannot_confirm"
    # Two calls, or a call with no reply, give no result either.
    calls = three_calls(negative)
    for shape in ([calls[0], calls[1]], [calls[0], [], calls[2]], [calls[0] + calls[1], calls[2]]):
        got = web.judge_retest_replays(f, shape, first=first_page())
        assert got.result == "cannot_confirm", (shape, got)
# The race judge (web.judge_race). A race call's copies, as parse.replay_burst_v1 reads them, are
# judged by the race part of catalog/verification.yaml: the row for the finding's method and path names the status and,
# when it names one, the body marker a success shows, and the statuses a refused copy gets (owner decision D-R2: the
# row alone). Each test failed before the judge: web had no judge_race, race_table or race part.
RACE_PATH = "/api/coupons/redeem"
GUARDED_PATH = "/api/gift-cards/redeem"
RACE_HASH = "ab" * 32
REDEEMED = b'{"redeemed": true}'
USED = b'{"error": "code already used"}'


def race_finding(path=RACE_PATH, method="POST", scheme="http"):
    """The state-method finding a race call resends: ZAP's active scan saw the action's write."""
    return finding(40018, method=method, path=path, scheme=scheme, evidence=LAB_EVIDENCE, tool="zap", profile="active")


def race_copies(*answers, request=RACE_HASH, changes=None, uses=None):
    """The records parse.replay_burst_v1 makes of a burst whose copies got these (status, body) answers, in order, each
    line carrying the action's uses read before and after the burst when `uses` names the pair."""
    lines = []
    for n, (status, body) in enumerate(answers, 1):
        line = {"send": n, "request_sha256": request, "status": status, "headers": [["Content-Type", "application/json"]],
                "body_b64": base64.b64encode(body).decode(), "body_truncated": False, "started": "2026-12-07T09:00:00.000000Z",
                **({} if uses is None else {"uses_before": uses[0], "uses_after": uses[1]})}
        line.update((changes or {}).get(n, {}))
        lines.append(json.dumps(line))
    return parse.parse("replay_burst_v1", ("\n".join(lines) + "\n").encode())


def judge_race(records, finding=None, copies=None, limit=1, request=RACE_HASH):
    return web.judge_race(finding or race_finding(), records, copies=len(records) if copies is None else copies, limit=limit, request_sha256=request)


# What a verdict on a row that names no read of the action's uses says it rests on.
REPLIES_ALONE = "; the row names no read of the action's uses, so this rests on the copies' replies alone"


def test_two_successes_with_limit_one_is_a_race():
    # Since 5c each lab row names a read of its action's count, so the copies carry the pair the tool read.
    v = judge_race(race_copies((200, REDEEMED), (200, REDEEMED), (409, USED), (409, USED), (409, USED), uses=(0, 2)))
    assert v.result == "reproduced" and v.successes == 2
    assert v.reason == "all 5 copies arrived and 2 succeeded, and the action's uses went from 0 to 2, both more than the 1 use the action allows"
    assert judge_race(race_copies(*[(200, REDEEMED)] * 5, uses=(3, 8)), limit=4).result == "reproduced"


def test_one_success_and_the_rest_refused_drops_the_finding():
    v = judge_race(race_copies((200, REDEEMED), (409, USED), (409, USED), (409, USED), (409, USED), uses=(4, 5)), finding=race_finding(GUARDED_PATH))
    assert v.result == "not_reproduced" and v.successes == 1
    assert v.reason == ("all 5 copies arrived, 1 succeeded and the action's uses went from 4 to 5, no more than the 1 use the action allows, "
                        "and the other 4 got a refusal the row names")
    assert judge_race(race_copies((200, REDEEMED), (200, REDEEMED), (409, USED), uses=(0, 2)), limit=2).result == "not_reproduced"


def test_a_missing_or_cut_reply_leaves_the_finding_a_candidate():
    five = [(200, REDEEMED), (200, REDEEMED), (409, USED), (409, USED), (409, USED)]
    # Fewer records than copies: a drop or a race needs every reply in hand.
    assert judge_race(race_copies(*five[:4]), copies=5).reason == "the burst gave 4 copies in place of copies 1 to 5, and a verdict needs every copy's reply"
    # A copy whose reply was cut, or that got no status.
    cut = race_copies(*five, changes={3: {"error": "the reply took longer than the 20 second deadline for the burst and was cut off"}})
    assert (judge_race(cut).result, judge_race(cut).reason) == ("inconclusive", "copy 3 did not arrive whole, and a verdict needs every copy's reply")
    lost = race_copies(*five, changes={2: {"status": None, "headers": [], "body_b64": ""}})
    assert judge_race(lost).result == "inconclusive"
    # Even a guarded action's one success is no drop while a reply is missing.
    assert judge_race(race_copies((200, REDEEMED), (409, USED)), copies=3, finding=race_finding(GUARDED_PATH)).result == "inconclusive"


def test_a_status_the_row_does_not_name_is_inconclusive():
    v = judge_race(race_copies((200, REDEEMED), (409, USED), (500, b"boom"), (409, USED), (409, USED)))
    assert v.result == "inconclusive" and v.reason == "copy 3 got status 500, which the row names neither as a success nor as a refusal"
    # A 2xx without the row's marker is no success, and no refusal either.
    v = judge_race(race_copies((200, REDEEMED), (200, b'{"redeemed": false}'), (409, USED)))
    assert v.result == "inconclusive" and v.reason == "copy 2 got status 200, which the row names neither as a success nor as a refusal"


def test_a_copy_whose_body_was_cut_before_the_marker_could_be_seen_is_inconclusive():
    v = judge_race(race_copies((200, REDEEMED), (200, b"{"), (409, USED), changes={2: {"body_truncated": True}}))
    assert v.result == "inconclusive" and v.reason == "copy 2 got status 200 and its body was cut before the row's marker could be seen"


def test_a_burst_whose_records_do_not_all_carry_the_request_hash_is_inconclusive():
    other = race_copies((200, REDEEMED), (200, REDEEMED), (409, USED), changes={2: {"request_sha256": "cd" * 32}})
    assert judge_race(other).reason == "copy 2 does not carry the request hash the approval signed, so it is not a copy of that request"
    unsent = race_copies((200, REDEEMED), (409, USED), changes={1: {"request_sha256": None}})
    assert judge_race(unsent).result == "inconclusive"
    assert judge_race(race_copies((200, REDEEMED), (200, REDEEMED)), request="cd" * 32).result == "inconclusive"


def test_a_burst_where_no_copy_succeeded_is_inconclusive_never_a_drop():
    # Every copy refused: the action was not open to use (its code spent before the burst), so the burst shows nothing.
    v = judge_race(race_copies(*[(409, USED)] * 5), finding=race_finding(GUARDED_PATH))
    assert v.result == "inconclusive" and v.successes == 0
    assert v.reason == "all 5 copies arrived and none succeeded, so the action was not open to use and the burst shows nothing"


def test_a_finding_without_a_race_row_or_a_race_call_of_another_shape_is_inconclusive():
    v = judge_race(race_copies((200, REDEEMED), (200, REDEEMED)), finding=race_finding("/api/items"))
    assert v.result == "inconclusive" and v.successes is None
    assert v.reason == f"no row of {web.TABLE_PATH} race judges this finding's method and path, so no burst can judge it"
    assert judge_race(race_copies((200, REDEEMED), (200, REDEEMED)), finding=race_finding(method="PUT")).result == "inconclusive"
    assert "plain http" in judge_race(race_copies((200, REDEEMED), (200, REDEEMED)), finding=race_finding(scheme="https")).reason
    # The copies and the limit as the harness holds them (run.burst_refusal): 2 to 10 copies, a limit below them.
    for copies, limit in ((1, 1), (11, 1), (5, 5), (5, 0), (True, 1)):
        assert judge_race(race_copies((200, REDEEMED), (200, REDEEMED)), copies=copies, limit=limit).result == "inconclusive"


def test_the_race_verdict_carries_the_race_parts_hash_and_the_web_parts_hash_does_not_move():
    doc = yaml.safe_load((ROOT / web.TABLE_PATH).read_text(encoding="utf-8"))["verification"]
    want = web.table_sha256({"verification": {"version": doc["version"], "race": doc["race"]}})
    assert web.race_table().sha256 == want and len(want) == 64
    for records in (race_copies((200, REDEEMED), (200, REDEEMED)), race_copies((200, REDEEMED), (409, USED)), race_copies((409, USED), (409, USED))):
        assert judge_race(records).criteria_sha256 == want
    assert judge_race([], finding=race_finding("/nowhere")).criteria_sha256 == want
    # The race part is its own: the web part's hash, which every web verdict in a chain states, is the one it was.
    assert web.table().sha256 == "03e74de2360554978adba83810f8c0286f88ded2a6ccd412bdffd485f2617c29"


def test_the_race_rows_are_the_lab_fixtures_weak_and_guarded_actions():
    rows = web.race_table().rows
    assert {(r["method"], r["path"]) for r in rows.values()} == {("POST", RACE_PATH), ("POST", GUARDED_PATH)}
    for row in rows.values():
        assert row["success"] == {"status_is": "200", "marker": '"redeemed": true'} and row["refused"] == ["409"]
    # Each names a read of its action's own count, the lab's uses path beside its redeem path (failed
    # before 5c).
    assert {r["path"]: r["uses"] for r in rows.values()} == {RACE_PATH: {"path": "/api/coupons/uses", "member": "uses"},
                                                            GUARDED_PATH: {"path": "/api/gift-cards/uses", "member": "uses"}}
    # The parser looks for a race row's marker in every replay reply, so a copy's record says whether it held it.
    assert '"redeemed": true' in web.table().markers
    assert [r["markers"] for r in race_copies((200, REDEEMED), (409, USED))] == [['"redeemed": true'], []]


def race_doc(**row):
    doc = yaml.safe_load((ROOT / web.TABLE_PATH).read_text(encoding="utf-8"))
    doc["verification"]["race"]["coupon_redeem"].update(row)
    return doc


USES_PROBLEM = ("uses holds path, an origin form path of at most 1024 characters, and member, the name of a JSON member of 1 to 64 "
                "letters, digits and _ that does not start with a digit")


@pytest.mark.parametrize(("change", "problem"), [
    ({"method": "GET"}, "method is one of POST, PUT, PATCH and DELETE"),
    ({"path": "api/x"}, "path is an origin form path of at most 1024 characters"),
    ({"success": {"status_is": "409"}}, "success holds status_is, a 2xx status such as 2xx or 200, and may hold marker, a fixed string of 1 to 256 characters"),
    ({"success": {"status_is": "200", "marker": ""}}, "success holds status_is, a 2xx status such as 2xx or 200, and may hold marker, a fixed string of 1 to 256 characters"),
    ({"success": {"status_is": "200", "marker": "x" * 257}}, "success holds status_is, a 2xx status such as 2xx or 200, and may hold marker, a fixed string of 1 to 256 characters"),
    ({"refused": ["200"]}, "refused lists one or more statuses outside 2xx, such as 409 or 4xx"),
    ({"refused": []}, "refused lists one or more statuses outside 2xx, such as 409 or 4xx"),
    ({"extra": 1}, "a race row holds method, path, success and refused, and may hold uses"),
    # A row's read of the action's uses, held to the form the tool takes.
    *[({"uses": uses}, USES_PROBLEM) for uses in (
        "/api/coupons/uses", {"path": "/api/coupons/uses"}, {"member": "uses"}, {"path": "/api/coupons/uses", "member": "uses", "x": 1},
        {"path": "api/coupons/uses", "member": "uses"}, {"path": "/" + "u" * 1024, "member": "uses"}, {"path": "/a#b", "member": "uses"},
        {"path": "/api/coupons/uses", "member": "1uses"}, {"path": "/api/coupons/uses", "member": "a" * 65},
        {"path": "/api/coupons/uses", "member": 7}, {"path": 7, "member": "uses"})],
])
def test_a_race_row_the_judge_cannot_use_is_refused(change, problem):
    kinds = web.schema_kinds(json.loads((ROOT / web.FINDING_SCHEMA_PATH).read_text(encoding="utf-8")))
    assert web.table_problems(race_doc(), kinds) == []
    assert web.table_problems(race_doc(**change), kinds) == [f"{web.TABLE_PATH}: race.coupon_redeem: {problem}"]
    two = race_doc()
    two["verification"]["race"]["again"] = dict(two["verification"]["race"]["coupon_redeem"])
    assert web.table_problems(two, kinds) == [f"{web.TABLE_PATH}: race.again: a second row for POST {RACE_PATH}"]


# --- A race row's read of the action's recorded uses -----------------------
# A race's copies are one signed request, so the second witness can only be the action's own record, which the race tool
# reads one second before and after the burst. Each test failed before: no row named a read, the parser kept no count,
# race_uses did not exist and the judge read the replies alone.

USES = {"path": "/api/coupons/uses", "member": "uses"}


def with_uses(monkeypatch, uses=USES):
    """The race part with the weak action's row naming `uses`, every other row as committed."""
    table = web.race_table()
    rows = {key: ({**row, "uses": uses} if key == "coupon_redeem" else row) for key, row in table.rows.items()}
    monkeypatch.setattr(web, "race_table", lambda: table._replace(rows=rows))


def without_uses(monkeypatch):
    """The race part with no row naming a read: a table of another lab, judged on the replies alone."""
    table = web.race_table()
    rows = {key: {k: v for k, v in row.items() if k != web.RACE_USES} for key, row in table.rows.items()}
    monkeypatch.setattr(web, "race_table", lambda: table._replace(rows=rows))


def test_a_race_row_may_name_a_read_of_the_actions_uses():
    kinds = web.schema_kinds(json.loads((ROOT / web.FINDING_SCHEMA_PATH).read_text(encoding="utf-8")))
    assert web.table_problems(race_doc(uses=dict(USES)), kinds) == []
    assert web.table_problems(race_doc(uses={"path": "/api/coupons/uses?x=1", "member": "_n0"}), kinds) == []
    # A path of exactly 1024 characters is taken, as the tool takes it.
    assert web.table_problems(race_doc(uses={"path": "/" + "u" * 1023, "member": "uses"}), kinds) == []


def test_race_uses_is_the_rows_read_in_its_one_spelling_or_none(monkeypatch):
    # The committed rows name their actions' reads (since 5c), each in the one spelling the tool takes.
    assert web.race_uses(race_finding()) == '{"member":"uses","path":"/api/coupons/uses"}'
    assert web.race_uses(race_finding(GUARDED_PATH)) == '{"member":"uses","path":"/api/gift-cards/uses"}'
    # A finding no row judges has none, and so has a row that names no read.
    assert web.race_uses(race_finding("/api/items")) == web.USES_NONE == "none"
    without_uses(monkeypatch)
    assert web.race_uses(race_finding()) == web.race_uses(race_finding(GUARDED_PATH)) == "none"


TWO_OF_FIVE = ((200, REDEEMED), (200, REDEEMED), (409, USED), (409, USED), (409, USED))
ONE_OF_FIVE = ((200, REDEEMED), (409, USED), (409, USED), (409, USED), (409, USED))


@pytest.mark.parametrize(("answers", "uses", "result", "reason"), [
    (TWO_OF_FIVE, (10, 12), "reproduced",
     "all 5 copies arrived and 2 succeeded, and the action's uses went from 10 to 12, both more than the 1 use the action allows"),
    (ONE_OF_FIVE, (10, 11), "not_reproduced",
     "all 5 copies arrived, 1 succeeded and the action's uses went from 10 to 11, no more than the 1 use the action allows, "
     "and the other 4 got a refusal the row names"),
    (TWO_OF_FIVE, (10, 11), "inconclusive",
     "all 5 copies arrived and 2 succeeded, but the action's uses went from 10 to 11, so the replies and the count disagree"),
    (ONE_OF_FIVE, (10, 13), "inconclusive",
     "all 5 copies arrived and 1 succeeded, but the action's uses went from 10 to 13, so the replies and the count disagree"),
    (ONE_OF_FIVE, (10, 10), "inconclusive",
     "all 5 copies arrived and 1 succeeded, but the action's uses went from 10 to 10, so the replies and the count disagree"),
    (TWO_OF_FIVE, (12, 10), "inconclusive",
     "all 5 copies arrived and 2 succeeded, but the action's uses went from 12 to 10, so the replies and the count disagree"),
    (TWO_OF_FIVE, (None, 12), "inconclusive",
     "all 5 copies arrived and 2 succeeded, but the action's uses read nothing before the burst and 12 after it, so no count backs the replies"),
    (TWO_OF_FIVE, (10, None), "inconclusive",
     "all 5 copies arrived and 2 succeeded, but the action's uses read 10 before the burst and nothing after it, so no count backs the replies"),
    (TWO_OF_FIVE, None, "inconclusive",
     "the row names a read of the action's uses, and the burst's copies do not carry one pair of counts from it"),
], ids=["race", "drop", "replies-alone-say-race", "count-alone-says-race", "count-still", "count-shrank", "no-count-before",
        "no-count-after", "no-counts"])
def test_a_race_row_that_names_a_read_needs_the_actions_count_to_back_the_replies(monkeypatch, answers, uses, result, reason):
    with_uses(monkeypatch)
    v = judge_race(race_copies(*answers, uses=uses))
    assert (v.result, v.reason) == (result, reason)
    assert v.successes == answers.count((200, REDEEMED))


@pytest.mark.parametrize(("answers", "uses", "limit", "result"), [
    # Each side is held to the limit, not to the other. The count grew past
    # a limit of 1 by more than the two copies that said so: still a race.
    (TWO_OF_FIVE, (10, 13), 1, "reproduced"),
    # Five copies took a use past a limit of 4, but the count grew by 3, within it: the two disagree.
    (((200, REDEEMED),) * 5, (3, 6), 4, "inconclusive"),
    # One copy took a use and the count grew by 2, both within a limit of 2: no race.
    (((200, REDEEMED), (409, USED), (409, USED)), (0, 2), 2, "not_reproduced"),
], ids=["count-past-the-limit", "count-within-a-limit-of-4", "both-within-a-limit-of-2"])
def test_the_count_is_held_to_the_limit_and_not_to_the_number_of_copies_that_took_a_use(monkeypatch, answers, uses, limit, result):
    with_uses(monkeypatch)
    v = judge_race(race_copies(*answers, uses=uses), limit=limit)
    assert v.result == result, v.reason


@pytest.mark.parametrize("pair", [(True, 3), (0, False), (-5, 0), (0, 2**31), ([0], 2), (0, {"n": 2}), ("0", 2), (0.0, 2)],
                         ids=["bool-before", "bool-after", "negative", "past-the-max", "list", "map", "text", "fraction"])
def test_a_count_the_tool_could_not_have_printed_backs_no_verdict(monkeypatch, pair):
    # The judge is handed records and not the parser,
    # so it holds each count to null or a whole number from 0 to 2^31 - 1 again, and a value of another type does not
    # stop it.
    with_uses(monkeypatch)
    records = [{**r, "uses_before": pair[0], "uses_after": pair[1]} for r in race_copies(*TWO_OF_FIVE, uses=(0, 2))]
    v = judge_race(records)
    assert (v.result, v.reason) == ("inconclusive", "the row names a read of the action's uses, and the burst's copies do not carry one pair of counts from it")


def test_a_race_row_that_names_a_read_takes_one_pair_from_every_copy(monkeypatch):
    # The parser holds every line to one pair; the judge holds the records it is handed to that again.
    with_uses(monkeypatch)
    records = race_copies(*TWO_OF_FIVE, uses=(10, 12))
    assert judge_race(records).result == "reproduced"
    mixed = [records[0], *({**r, "uses_after": 13} for r in records[1:])]
    assert judge_race(mixed).reason == "the row names a read of the action's uses, and the burst's copies do not carry one pair of counts from it"
    one_short = [records[0], *({k: v for k, v in r.items() if k != "uses_before"} for r in records[1:])]
    assert judge_race(one_short).result == "inconclusive"
    # No copy succeeding is still read first: the action was not open to use, whatever its count says.
    assert judge_race(race_copies(*[(409, USED)] * 5, uses=(10, 12))).reason == (
        "all 5 copies arrived and none succeeded, so the action was not open to use and the burst shows nothing")


def test_a_race_row_with_no_read_says_its_verdict_rests_on_the_replies_alone(monkeypatch):
    without_uses(monkeypatch)
    for answers, result in ((TWO_OF_FIVE, "reproduced"), (ONE_OF_FIVE, "not_reproduced")):
        v = judge_race(race_copies(*answers), finding=race_finding(GUARDED_PATH))
        assert v.result == result and v.reason.endswith(REPLIES_ALONE)
    # A burst that read counts on a row with no read is judged on its replies alone too: the row is the rule.
    assert judge_race(race_copies(*TWO_OF_FIVE, uses=(10, 10))).reason.endswith(REPLIES_ALONE)


def test_a_table_without_the_race_part_judges_no_race_and_a_broken_one_stops_the_replay_parser(tmp_path, monkeypatch):
    """The race part is read once with the whole table and checked before any use: a table without it gives no row, so
    every burst is inconclusive, and a part the check refuses raises VerifyError from race_table and from table(), so
    no replay reply is parsed against rows that were not checked."""
    from knight.verify import VerifyError

    doc = yaml.safe_load((ROOT / web.TABLE_PATH).read_text(encoding="utf-8"))
    records = race_copies((200, REDEEMED), (200, REDEEMED))
    (tmp_path / "catalog").mkdir()
    (tmp_path / "config/schemas").mkdir(parents=True)
    shutil.copy(ROOT / web.FINDING_SCHEMA_PATH, tmp_path / web.FINDING_SCHEMA_PATH)
    try:
        with monkeypatch.context() as patch:
            patch.setattr(web, "_root", lambda: tmp_path)
            without = {"verification": {k: v for k, v in doc["verification"].items() if k != "race"}}
            (tmp_path / web.TABLE_PATH).write_text(yaml.safe_dump(without), encoding="utf-8")
            web.table.cache_clear()
            web.race_table.cache_clear()
            assert web.race_table().rows == {} and web.race_table().markers == ()
            assert '"redeemed": true' not in web.table().markers
            v = judge_race(records)
            assert v.result == "inconclusive" and "no row" in v.reason
            broken = copy.deepcopy(doc)
            broken["verification"]["race"]["coupon_redeem"]["refused"] = ["200"]
            (tmp_path / web.TABLE_PATH).write_text(yaml.safe_dump(broken), encoding="utf-8")
            web.table.cache_clear()
            web.race_table.cache_clear()
            for read in (web.race_table, web.table):
                with pytest.raises(VerifyError, match="race.coupon_redeem: refused lists one or more statuses outside 2xx"):
                    read()
    finally:
        web.table.cache_clear()
        web.race_table.cache_clear()
    assert web.race_table().rows and '"redeemed": true' in web.table().markers
