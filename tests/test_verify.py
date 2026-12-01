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

import childenv
import yaml
from opabin import needs_opa
from knight import parse
from knight.verify import web
from test_run import home, verified  # noqa: F401 - fixtures

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "replay"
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
    row = web.table().rows[plugin]
    return finding(plugin, ref=row["alert_refs"][0], scheme=row.get("schemes", ["http"])[0])


def test_each_row_reproduces_on_its_positive_fixture_and_never_on_its_negative():
    assert set(web.table().rows) == ROWS
    for plugin in sorted(ROWS):
        f = row_finding(plugin)
        assert web.replayable(f) is None, plugin
        positive = web.judge(f, replies(f"{plugin}-positive.jsonl"))
        assert (positive.result, positive.met) == ("reproduced", [True, True, True]), (plugin, positive)
        assert positive.criteria == web.table().rows[plugin]["criteria"]
        negative = web.judge(f, replies(f"{plugin}-negative.jsonl"))
        assert (negative.result, negative.met) == ("not_reproduced", [False, False, False]), (plugin, negative)
    # The fixture check the repository checker runs finds nothing wrong with the real judge.
    assert web.fixture_problems(FIXTURES) == []
    dropped = web.judge(row_finding(10038), replies("10038-negative.jsonl"))
    assert "content-security-policy" in dropped.reason


def test_a_judge_that_always_confirms_is_caught(monkeypatch):
    def confirms(f, responses):
        return web.Verdict("reproduced", web.table().rows[f["standards"]["zap_plugin_id"]]["criteria"], [True] * len(responses), "always")

    monkeypatch.setattr(web, "judge", confirms)
    problems = web.fixture_problems(FIXTURES)
    assert sorted(p.split(":")[0] for p in problems) == sorted(f"{plugin}-negative.jsonl" for plugin in ROWS), problems


def test_the_fixture_check_reads_fixtures_through_the_registry_field_check(monkeypatch):
    import dataclasses

    from knight import parsers

    real = parsers.REGISTRY["replay_v1"]

    def undeclared(data):
        return [{**record, "stray": 1} for record in real.function(data)]

    monkeypatch.setitem(parsers.REGISTRY, "replay_v1", dataclasses.replace(real, function=undeclared))
    problems = web.fixture_problems(FIXTURES)
    want = sorted(f"{plugin}-{kind}.jsonl" for plugin in ROWS for kind in ("positive", "negative"))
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
    assert {c["name"] for row in web.table().rows.values() for c in row["criteria"] if c["kind"].startswith("header_")} <= web.table().headers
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
    row = {"alert_refs": ["90001"], "criteria": [{"kind": "body_contains", "name": "body", "value": marker}], "markers": [marker]}
    synthetic = real._replace(rows={**real.rows, 90001: row}, markers=tuple(sorted({*real.markers, marker})))
    monkeypatch.setattr(web, "table", lambda: synthetic)
    f = finding(90001)
    assert web.replayable(f) is None

    def sent(body, truncated):
        lines = [{"send": n, "status": 200, "headers": [["Content-Type", "text/html"]], "body_b64": base64.b64encode(body).decode(),
                  "body_truncated": truncated, "started": "2026-10-29T10:00:00.000000Z"} for n in (1, 2, 3)]
        return parse.replay_v1("".join(json.dumps(d) + "\n" for d in lines).encode())

    found = sent(f"<p>{marker}</p>".encode(), False)
    assert [r["markers"] for r in found] == [[marker]] * 3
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
            assert got.criteria == web.table().rows[10038]["criteria"], (name, said)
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
    # Each negative fixture is named once, and no positive one is.
    assert sorted(p.split(":")[0] for p in problems) == sorted(f"{plugin}-negative.jsonl" for plugin in ROWS), problems
    assert all("judged it reproduced" in p and "not not_reproduced" in p for p in problems), problems


def test_the_fixture_check_judges_each_fixture_as_one_call_and_as_three_calls_of_one(monkeypatch):
    real = web.judge_replays
    for split in (False, True):
        def wrong_one_way(f, calls, split=split):
            if len(calls) == web.SENDS:
                assert all(len(c) == 1 and c[0]["send"] == 1 for c in calls), calls
            if (len(calls) == web.SENDS) == split:
                return web.Verdict("reproduced", [], [True] * web.SENDS, "always")
            return real(f, calls)

        monkeypatch.setattr(web, "judge_replays", wrong_one_way)
        problems = web.fixture_problems(FIXTURES)
        assert sorted(p.split(":")[0] for p in problems) == sorted(f"{plugin}-negative.jsonl" for plugin in ROWS), (split, problems)
        way = f"as {web.SENDS} calls of one send" if split else "as one call"
        assert all(f"judged it reproduced {way}, not not_reproduced" in p for p in problems), (split, problems)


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
