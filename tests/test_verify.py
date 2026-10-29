"""The criteria table (catalog/verification.yaml) and the pure judge (src/knight/verify/web.py): each row reproduces on its
positive fixture and never on its negative, replies that disagree or fail are inconclusive, header names match without
case and values by the table's fixed pattern, and a rule with no row is not replayable, with the reason."""

import json
from pathlib import Path

from knight import parse
from knight.verify import web

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "replay"
ROWS = {10038, 10098, 10021, 10035, 10036, 10037}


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
    row = web.ROWS[plugin]
    return finding(plugin, ref=row["alert_refs"][0], scheme=row.get("schemes", ["http"])[0])


def test_each_row_reproduces_on_its_positive_fixture_and_never_on_its_negative():
    assert set(web.ROWS) == ROWS
    for plugin in sorted(ROWS):
        f = row_finding(plugin)
        assert web.replayable(f) is None, plugin
        positive = web.judge(f, replies(f"{plugin}-positive.jsonl"))
        assert (positive.result, positive.met) == ("reproduced", [True, True, True]), (plugin, positive)
        assert positive.criteria == web.ROWS[plugin]["criteria"]
        negative = web.judge(f, replies(f"{plugin}-negative.jsonl"))
        assert (negative.result, negative.met) == ("not_reproduced", [False, False, False]), (plugin, negative)
    # The fixture check the repository checker runs finds nothing wrong with the real judge.
    assert web.fixture_problems(FIXTURES) == []
    dropped = web.judge(row_finding(10038), replies("10038-negative.jsonl"))
    assert "content-security-policy" in dropped.reason


def test_a_judge_that_always_confirms_is_caught(monkeypatch):
    def confirms(f, responses):
        return web.Verdict("reproduced", web.ROWS[f["standards"]["zap_plugin_id"]]["criteria"], [True] * len(responses), "always")

    monkeypatch.setattr(web, "judge", confirms)
    problems = web.fixture_problems(FIXTURES)
    assert sorted(p.split(":")[0] for p in problems) == sorted(f"{plugin}-negative.jsonl" for plugin in ROWS), problems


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
    assert {c["name"] for row in web.ROWS.values() for c in row["criteria"] if c["kind"].startswith("header_")} <= parse.REPLAY_HEADERS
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
    assert "zap/active" in web.replayable(finding(10038, ref="10038-1", profile="active"))
    assert "POST" in web.replayable(finding(10037, method="POST"))
    # ZAP raises 10021 for a missing header with no evidence and for a value without nosniff with the value as evidence;
    # the table judges only the first, since a replay that finds the header would wrongly drop the second.
    assert web.replayable(finding(10021, evidence="sniff")) is not None
    assert web.replayable(finding(10021)) is None
    assert "secret" in web.replayable(finding(10038, ref="10038-1", path="/a/{loot:session}"))


def test_the_table_is_hashed_and_one_key_holds_it():
    doc = web.TABLE
    assert list(doc) == ["verification"] and doc["verification"]["version"] == 1
    assert len(web.TABLE_SHA256) == 64 and web.TABLE_SHA256 == web.table_sha256(doc)
    assert web.table_problems(doc, web.SCHEMA_KINDS) == []
