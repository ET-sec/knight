"""parse.api_map_v1: the static API mapper's output (api-map/map.py)
becomes typed endpoint candidates, and anything else is dropped or refused.

Each test failed before the commit: parse had no api_map_v1."""

import hashlib
import json
import re

import pytest

from knight import parse, parsers

SCRIPT = b'fetch("/api/me")'
DIGEST = hashlib.sha256(SCRIPT).hexdigest()
SIZE = len(SCRIPT)


def script(path="/static/app.js", status=200, sha256=DIGEST, size=SIZE, truncated=False,
           content_type="application/javascript"):
    return {"kind": "script", "path": path, "status": status, "content_type": content_type, "sha256": sha256,
            "size": size, "truncated": truncated}


def endpoint(path="/api/me", method="GET", script_path="/static/app.js", script_sha256=DIGEST, offset=6):
    return {"kind": "endpoint", "script": script_path, "script_sha256": script_sha256, "path": path, "method": method,
            "offset": offset}


def summary(scripts=1, answered=1, endpoints=1, reached=True, stopped=None):
    return {"kind": "summary", "scripts": scripts, "answered": answered, "endpoints": endpoints, "reached": reached,
            "stopped": stopped}


def output(*lines) -> bytes:
    return b"".join(json.dumps(line).encode() + b"\n" for line in lines)


def one(*endpoints_, scripts=None):
    lines = [*(scripts or [script()]), *endpoints_]
    answered = sum(1 for s in (scripts or [script()]) if s["status"] is not None)
    return parse.api_map_v1(output(*lines, summary(len(scripts or [script()]), answered, len(endpoints_))))


def test_an_endpoint_becomes_a_typed_candidate_with_its_source():
    assert one(endpoint()) == [{
        "method": "GET", "path_template": "/api/me", "template_truncated": False,
        "source": {"path": "/static/app.js", "sha256": DIGEST}, "offset": 6,
        "via": "static", "basis": {"path_template": "inferred", "method": "inferred"}}]


def test_the_registry_names_the_parser_its_field_and_its_family():
    entry = parsers.REGISTRY["api_map_v1"]
    assert (entry.kind, entry.record_field, entry.family) == ("tool", "api_endpoints", "api_map")
    parsers.check_records("api_map_v1", one(endpoint(), endpoint("/api/orders/{}", None, offset=40)))


@pytest.mark.parametrize("path", [
    "/api/\x01me", "/api/me‮", "http://app.example.test/api/me", "//other.example.test/api/me", "api/me",
    "javascript:fetch('/x')", "/" + "a" * 256, "/api/me now", "/api\\me", "/café", "/", "", "/api/{name}",
    "/api/me?token=x", "/api/me#x", "/api/{{}}",
])
def test_a_path_that_is_not_a_template_of_the_origin_is_dropped(path):
    assert one(endpoint(path)) == []


@pytest.mark.parametrize("method", ["get", "OPTIONS", "TRACE", "CONNECT", "POST ", "", 7, ["GET"]])
def test_a_method_outside_the_six_becomes_null(method):
    [record] = one(endpoint(method=method))
    assert record["method"] is None


@pytest.mark.parametrize("method", ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", None])
def test_each_of_the_six_methods_and_null_is_kept(method):
    [record] = one(endpoint(method=method))
    assert record["method"] == method


def test_a_record_holds_no_field_that_can_carry_a_sentence():
    records = one(endpoint("/api/orders/{}/items", "POST"), endpoint("/api/x", None, offset=30))
    words = re.compile(r"\s")
    for record in records:
        texts = [record["method"], record["path_template"], record["source"]["path"], record["source"]["sha256"],
                 record["via"], *record["basis"].values()]
        assert not any(isinstance(t, str) and words.search(t) for t in texts)
        assert set(record) == {"method", "path_template", "template_truncated", "source", "offset", "via", "basis"}


def test_an_endpoint_whose_source_digest_is_not_its_scripts_is_refused():
    with pytest.raises(parse.ParseError, match="digest"):
        one(endpoint(script_sha256="0" * 64))


def test_an_endpoint_of_a_script_that_was_not_listed_or_gave_no_bytes_is_refused():
    with pytest.raises(parse.ParseError):
        one(endpoint(script_path="/other.js"))
    with pytest.raises(parse.ParseError):
        one(endpoint(script_sha256=None), scripts=[script(status=404, sha256=None, size=0)])


@pytest.mark.parametrize("bad", [
    script(path="//cdn.example.test/x.js"), script(path="/a b.js"), script(status=99), script(status="200"),
    script(sha256="ABC"), script(size=-1), script(truncated="no"), {**script(), "extra": 1},
    {"kind": "page", "path": "/"},
])
def test_a_script_record_out_of_shape_refuses_the_output(bad):
    with pytest.raises(parse.ParseError):
        parse.api_map_v1(output(bad, summary(1, 1, 0)))


def test_an_endpoint_record_out_of_shape_refuses_the_output():
    for bad in ({**endpoint(), "offset": -1}, {**endpoint(), "offset": True}, {**endpoint(), "note": "x"},
                {k: v for k, v in endpoint().items() if k != "method"}):
        with pytest.raises(parse.ParseError):
            parse.api_map_v1(output(script(), bad, summary(1, 1, 1)))


# The parser once read each line with plain loads, so a
# key written twice kept its last value, where signin_v1 and swap_v1 refuse it. Failed before: the second path was kept.
def test_a_line_that_writes_a_key_twice_refuses_the_output():
    twice = json.dumps(endpoint(path="/api/first"))[:-1] + ', "path": "/api/second"}'
    data = output(script()) + twice.encode() + b"\n" + output(summary(1, 1, 1))
    with pytest.raises(parse.ParseError, match="api map line 2: an object holds a key twice"):
        parse.api_map_v1(data)


def test_the_summary_must_come_last_once_and_count_what_came_before():
    for lines in ([script(), endpoint()],
                  [script(), endpoint(), summary(1, 1, 2)],
                  [script(), endpoint(), summary(2, 1, 1)],
                  [script(), endpoint(), summary(1, 0, 1, reached=False)],
                  [script(), summary(1, 1, 0), endpoint()],
                  [script(), endpoint(), summary(), summary()],
                  [script(), endpoint(), summary(stopped="bored")]):
        with pytest.raises(parse.ParseError):
            parse.api_map_v1(output(*lines))


def test_a_dropped_path_still_counts_in_the_summary():
    out = output(script(), endpoint("/api/\x01"), endpoint("/api/ok", offset=30), summary(1, 1, 2))
    assert [r["path_template"] for r in parse.api_map_v1(out)] == ["/api/ok"]


def test_a_script_that_never_answered_gives_no_candidate_and_the_output_is_kept():
    out = output(script(status=None, sha256=None, size=0, content_type=None), summary(1, 0, 0, reached=False))
    assert parse.api_map_v1(out) == []


def test_output_past_the_caps_is_refused():
    many = [endpoint(f"/api/p{i}", offset=i) for i in range(parse.MAX_API_ENDPOINTS + 1)]
    with pytest.raises(parse.ParseError):
        parse.api_map_v1(output(script(), *many, summary(1, 1, len(many))))
    scripts = [script(f"/s{i}.js") for i in range(parse.MAX_API_SCRIPTS + 1)]
    with pytest.raises(parse.ParseError):
        parse.api_map_v1(output(*scripts, summary(len(scripts), len(scripts), 0)))


def test_text_that_is_not_json_lines_is_refused():
    for data in (b"not json\n", b"[1, 2]\n", b"\xff\xfe\n", b""):
        with pytest.raises(parse.ParseError):
            parse.api_map_v1(data)


# A line whose kind is a list or an object was looked
# up in the table of kinds, which cannot hold either, so the parser raised TypeError, Knight's own fault and never
# counted, where any other line a mapper should not write is refused and counted as the parser's. Failed before:
# TypeError.
def test_a_line_whose_kind_is_no_word_is_refused_as_the_parsers():
    for kind in ([], {}, ["script"], 7, None):
        with pytest.raises(parse.ParseError, match="api map line 1 is not a script, endpoint or summary record"):
            parse.api_map_v1(output({"kind": kind}, summary(0, 0, 0)))


# A mapper stopped at its deadline prints a line for each script it asked
# for, and its summary counts every script listed. Each test below failed before its fix.


class Clock:
    """The mapper's clock: each fetch takes past the deadline, so it stops after its first script."""

    def __init__(self):
        self.now = 0.0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


def deadline_output(monkeypatch, capsys, listed):
    from test_api_map import load_mapper

    mapper = load_mapper("api_map_deadline")
    clock = Clock()

    def fetch(args, path, until):
        clock.now += 1000
        return 200, "text/javascript", SCRIPT, False, False

    monkeypatch.setattr(mapper, "time", clock)
    monkeypatch.setattr(mapper, "fetch", fetch)
    argv = ["--address", "127.0.0.1", "--host", "app.example.test", "--port", "80", "--scheme", "http", "--rate", "1",
            "--timeout", "120", "--scripts", ",".join(listed)]
    assert mapper.main(argv) == 0
    return capsys.readouterr().out.encode()


def test_a_mapper_stopped_at_its_deadline_is_kept_with_every_script_it_read(monkeypatch, capsys):
    data = deadline_output(monkeypatch, capsys, ["/static/app.js", "/static/late.js", "/static/later.js"])
    *_, summary_line = [json.loads(line) for line in data.splitlines()]
    assert (summary_line["scripts"], summary_line["stopped"]) == (3, "deadline")
    assert parse.api_map_v1(data) == one(endpoint())


@pytest.mark.parametrize("stopped,asked,lines", [(None, 3, 1), ("cap", 3, 1), ("deadline", 1, 2),
                                                 ("deadline", parse.MAX_API_SCRIPTS + 1, 1)])
def test_fewer_script_lines_than_asked_are_taken_only_at_the_deadline_and_within_the_cap(stopped, asked, lines):
    scripts = [script(f"/s{i}.js") for i in range(lines)]
    with pytest.raises(parse.ParseError):
        parse.api_map_v1(output(*scripts, summary(asked, lines, 0, stopped=stopped)))


# --- one pin for each line of parse.py no test held ---------------


def test_output_over_the_input_cap_is_refused_for_its_size_before_any_line_is_read():
    # parse.py 402 deleted: the size check raised nothing, and the next error named a line, not the size.
    with pytest.raises(parse.ParseError, match="larger than"):
        parse.api_map_v1(b"{}\n" * (parse.MAX_INPUT // 3 + 1))


def test_a_blank_line_between_records_is_skipped_and_the_output_is_kept():
    # parse.py 409 deleted: a blank line went to the JSON reader and refused the whole output.
    lines = output(script(), endpoint(), summary(1, 1, 1)).split(b"\n")
    assert parse.api_map_v1(b"\n".join([lines[0], b"", b"   ", *lines[1:]])) == one(endpoint())


def test_a_script_path_one_character_past_its_cap_is_refused():
    # parse.py 440, the first "or" made "and": a path of printable characters past MAX_FIELD passed, since it is text.
    long = "/" + "a" * parse.MAX_FIELD
    with pytest.raises(parse.ParseError, match="the script path"):
        parse.api_map_v1(output(script(long), summary(1, 1, 0)))


@pytest.mark.parametrize("content_type", [7, ["text/javascript"], {"type": "x"}, True])
def test_a_script_whose_content_type_is_not_text_refuses_the_output(content_type):
    # parse.py 449 deleted: a content type of any shape was let through, where the record holds text or null.
    with pytest.raises(parse.ParseError, match="content_type is not text"):
        parse.api_map_v1(output(script(content_type=content_type), summary(1, 1, 0)))
