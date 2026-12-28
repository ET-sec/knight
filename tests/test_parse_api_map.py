"""parse.api_map_v1: the static API mapper's output (containers/api-map/map.py)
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


def unread_line(script_path="/static/app.js", script_sha256=DIGEST, offset=9):
    return {"kind": "unread", "script": script_path, "script_sha256": script_sha256, "offset": offset}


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


def test_lines_past_what_one_map_writes_are_refused_before_the_rest_are_decoded(monkeypatch):
    # Every line was decoded into one list before the first cap was asked, so 16 MiB of two-byte lines made millions.
    decoded = []
    real = parse.loads
    monkeypatch.setattr(parse, "loads", lambda *args, **kwargs: decoded.append(1) or real(*args, **kwargs))
    # A line for each script, an unread line for each script, each endpoint and the summary.
    most = 2 * parse.MAX_API_SCRIPTS + parse.MAX_API_ENDPOINTS + 1
    for read in (parse.api_map_v1, parse.api_map_summarized_v1):
        decoded.clear()
        with pytest.raises(parse.ParseError, match=f"more than {most} lines"):
            read(b"1\n" * (most + 500))
        assert len(decoded) == most
    # The control: a map at every cap, a line for each script, each endpoint, an unread line for each script and the
    # summary, is read whole.
    scripts = [script(f"/s{i}.js") for i in range(parse.MAX_API_SCRIPTS)]
    points = [endpoint(f"/api/p{i}", script_path="/s0.js", offset=i) for i in range(parse.MAX_API_ENDPOINTS)]
    unread = [unread_line(f"/s{i}.js") for i in range(parse.MAX_API_SCRIPTS)]
    whole = output(*scripts, *points, *unread, summary(len(scripts), len(scripts), len(points)))
    assert len(parse.api_map_v1(whole)) == parse.MAX_API_ENDPOINTS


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
        with pytest.raises(parse.ParseError, match="api map line 1 is not a script, endpoint, unread or summary record"):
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


# --- The browser mapper's lines. A page line
# names a page the harness listed and the browser opened; a request line is a request the app tried on the origin and
# the mapper answered itself, kept as a method word, a path of the origin, header names in the token set and closed
# body words with counts. Each failed before the commit: api_map_v1 took no page or request line.
TOKEN_NAMES = ["accept", "content-type", "x-requested-with"]
BODY_NONE = {"kind": "none", "bytes": 0, "keys": None}
BODY_WORDS = ("none", "json_object", "json_array", "json_other", "form", "multipart", "text", "binary")


def browser_page(path="/account", status=200, https_unsent=0, loaded=None):
    # `loaded`: true for a page that opened, unless a case says otherwise.
    return {"kind": "page", "path": path, "status": status, "https_unsent": https_unsent,
            "loaded": status is not None if loaded is None else loaded}


def browser_request(path="/api/orders", method="POST", page="/account", header_names=None, body=None):
    return {"kind": "request", "page": page, "method": method, "path": path,
            "header_names": TOKEN_NAMES if header_names is None else header_names,
            "body": {"kind": "json_object", "bytes": 17, "keys": 2} if body is None else body}


def browser_summary(pages=1, opened=1, passed=0, answered=1, failed=0, stopped=None):
    return {"kind": "summary", "pages": pages, "opened": opened, "passed": passed, "answered": answered,
            "failed": failed, "stopped": stopped}


def browser(*requests, page_lines=None, **counts):
    pages = [browser_page()] if page_lines is None else page_lines
    opened = sum(1 for p in pages if p["status"] is not None)
    tally = {"pages": len(pages), "opened": opened, "answered": len(requests), **counts}
    return parse.api_map_v1(output(*pages, *requests, browser_summary(**tally)))


def test_a_browser_request_becomes_a_typed_candidate_seen_by_the_browser():
    assert browser(browser_request()) == [{
        "method": "POST", "path_template": "/api/orders", "template_truncated": False,
        "source": {"path": "/account", "sha256": None}, "via": "browser",
        "header_names": ["accept", "content-type", "x-requested-with"], "header_names_dropped": 0,
        "body": {"kind": "json_object", "bytes": 17, "keys": 2},
        "basis": {"path_template": "observed", "method": "observed"}}]


def test_the_registry_check_takes_browser_records_and_static_ones_unchanged():
    parsers.check_records("api_map_v1", browser(browser_request(), browser_request("/api/me", "GET", body=BODY_NONE)))
    [static] = one(endpoint())
    assert set(static) == {"method", "path_template", "template_truncated", "source", "offset", "via", "basis"}
    assert static["via"] == "static" and static["basis"] == {"path_template": "inferred", "method": "inferred"}


@pytest.mark.parametrize("path,kept", [
    ("/api/orders?token=eyJhbGciOiJub25lIn0.knightfake", "/api/orders"), ("/api/orders#top", "/api/orders"),
    ("/api/orders/7?x=1#y", "/api/orders/{}"), ("/api/orders?", "/api/orders"),
])
def test_a_request_path_keeps_neither_its_query_nor_its_fragment(path, kept):
    [record] = browser(browser_request(path))
    assert record["path_template"] == kept
    assert "?" not in json.dumps(record) and "knightfake" not in json.dumps(record)


@pytest.mark.parametrize("path", ["http://other.example.test/api", "//other.example.test/api", "api/me", "/api me",
                                  "/café", "/", "?x=1", "/" + "g" * 256, "/api/{name}"])
def test_a_request_path_that_is_not_one_of_the_origin_is_dropped_and_still_counted(path):
    assert browser(browser_request(path)) == []


@pytest.mark.parametrize("method", ["OPTIONS", "get", "", None, 7])
def test_a_request_method_outside_the_six_becomes_null_and_stays_observed(method):
    [record] = browser(browser_request(method=method))
    assert record["method"] is None and record["basis"]["method"] == "observed"


def test_a_header_name_outside_the_token_set_or_past_its_length_is_dropped_and_counted():
    names = ["Content-Type", "x y", "x:y", "", "a" * 65, "a" * 64, "café", "x\r\nset-cookie", "Accept", "accept"]
    [record] = browser(browser_request(header_names=names))
    # As given, never lower-cased, each once, sorted; the six that are not a token of at most 64 characters are dropped
    # and counted.
    assert record["header_names"] == ["Accept", "Content-Type", "a" * 64, "accept"]
    assert record["header_names_dropped"] == 6


def test_more_than_thirty_two_header_names_are_cut_and_the_cut_is_counted():
    [record] = browser(browser_request(header_names=[f"x-h{i:02}" for i in range(40)]))
    assert len(record["header_names"]) == parse.MAX_HEADER_NAMES == 32
    assert record["header_names_dropped"] == 8


@pytest.mark.parametrize("line", [
    # A header value in any shape: a pair, a mapping, a key of its own.
    browser_request(header_names=[["authorization", "Bearer x"]]),
    browser_request(header_names=[{"cookie": "session=1"}]),
    browser_request(header_names="accept"),
    {**browser_request(), "headers": {"authorization": "Bearer x"}},
    # A body's text, in place of its words or beside them.
    browser_request(body='{"user": "alice"}'),
    browser_request(body={"kind": "json_object", "bytes": 17, "keys": 2, "text": '{"user": "alice"}'}),
    browser_request(body={"kind": "json_object", "bytes": 17}),
    # Any key a request line does not hold, or one it holds left out.
    {**browser_request(), "query": "token=x"},
    {k: v for k, v in browser_request().items() if k != "header_names"},
])
def test_a_header_value_a_body_text_or_an_unknown_key_refuses_the_whole_output(line):
    with pytest.raises(parse.ParseError):
        parse.api_map_v1(output(browser_page(), line, browser_summary()))


@pytest.mark.parametrize("body", [
    {"kind": "html", "bytes": 10, "keys": None}, {"kind": "JSON_OBJECT", "bytes": 10, "keys": 1},
    {"kind": "json_array", "bytes": 10, "keys": 3}, {"kind": "json_object", "bytes": -1, "keys": 0},
    {"kind": "json_object", "bytes": 10, "keys": -1}, {"kind": "none", "bytes": 4, "keys": None},
    {"kind": "text", "bytes": True, "keys": None}, {"kind": "form", "bytes": 1.5, "keys": None},
])
def test_a_body_word_outside_the_closed_set_or_counts_out_of_shape_refuse_the_output(body):
    with pytest.raises(parse.ParseError):
        browser(browser_request(body=body))


@pytest.mark.parametrize("word", BODY_WORDS)
def test_each_body_word_is_kept_with_its_byte_count(word):
    assert parse.API_BODY_WORDS == BODY_WORDS
    body = {"kind": word, "bytes": 0 if word == "none" else 12, "keys": 3 if word == "json_object" else None}
    [record] = browser(browser_request(body=body))
    assert record["body"] == body


@pytest.mark.parametrize("lines", [
    # A request from a page not listed before it, or from one that never opened.
    [browser_page(), browser_request(page="/other"), browser_summary()],
    [browser_page(status=None), browser_request(), browser_summary(opened=0)],
    # A page listed twice, a page that is not a path of the origin, a page line out of its keys.
    [browser_page(), browser_page(), browser_summary(pages=2, opened=2, answered=0)],
    [browser_page("https://other.example.test/"), browser_summary(answered=0)],
    [{**browser_page(), "title": "Account"}, browser_summary(answered=0)],
    # Static and browser lines in one output.
    [script(), browser_page(), browser_summary(answered=0)],
    [browser_page(), endpoint(), browser_summary(answered=0)],
    [browser_page(), summary(1, 1, 0)],
    [script(), browser_summary(answered=0)],
    [browser_page(), script(), browser_summary(answered=0)],
])
def test_a_page_or_request_out_of_place_refuses_the_output(lines):
    with pytest.raises(parse.ParseError):
        parse.api_map_v1(output(*lines))


@pytest.mark.parametrize("counts", [
    {"pages": 2}, {"opened": 0}, {"answered": 2}, {"passed": -1}, {"failed": "1"}, {"stopped": "done"},
])
def test_the_browser_summary_must_count_the_lines_before_it(counts):
    with pytest.raises(parse.ParseError):
        browser(browser_request(), **counts)


def test_a_dropped_request_still_counts_and_the_passed_and_failed_counts_are_the_mappers():
    assert browser(browser_request("http://other.example.test/x"), browser_request(), passed=5, failed=2,
                   stopped="cap") == browser(browser_request())


def test_a_page_line_counts_the_https_and_wss_its_page_tried_and_the_count_is_kept_nowhere():
    # Relay wiring W4: each page line says how many https or wss URLs its page tried, none of which left; the
    # evidence holds it, and no candidate does.
    tried = browser(browser_request(), page_lines=[browser_page(https_unsent=3)])
    assert tried == browser(browser_request()) and "https_unsent" not in json.dumps(tried)
    # Up to the mapper's cap, and no further: see the refusals below.
    assert browser(browser_request(), page_lines=[browser_page(https_unsent=parse.MAX_API_UNSENT)]) == tried


@pytest.mark.parametrize("https_unsent", [-1, True, 1.0, "2", None, [1], parse.MAX_API_UNSENT + 1])
def test_a_page_lines_https_count_that_is_not_a_whole_number_refuses_the_output(https_unsent):
    with pytest.raises(parse.ParseError):
        browser(browser_request(), page_lines=[browser_page(https_unsent=https_unsent)])


def test_a_page_line_without_its_https_count_refuses_the_output():
    line = browser_page()
    del line["https_unsent"]
    with pytest.raises(parse.ParseError):
        browser(browser_request(), page_lines=[line])


def test_browser_output_past_its_caps_is_refused():
    pages = [browser_page(f"/p{i}") for i in range(parse.MAX_API_PAGES + 1)]
    with pytest.raises(parse.ParseError):
        browser(page_lines=pages)
    with pytest.raises(parse.ParseError):
        browser(*[browser_request()] * (parse.MAX_API_ENDPOINTS + 1))


def test_a_browser_output_of_its_summary_alone_is_kept_as_no_candidate():
    # A mapper handed no page prints its summary alone, and that is a browser output, not a static one with no scripts.
    assert parse.api_map_v1(output(browser_summary(pages=0, opened=0, answered=0))) == []
    assert parse.api_map_v1(output(summary(0, 0, 0, reached=False))) == []


# The API map's parser refuses a line that writes a key twice
# and a line whose kind is no word; the browser's lines are read by the same loop and the same kind test, so both
# hold there too. Failed before the hand hunk: the second path was kept, and a list as kind raised a TypeError.
def test_a_browser_line_that_writes_a_key_twice_or_names_no_word_as_its_kind_refuses_the_output():
    twice = json.dumps(browser_request(path="/api/first"))[:-1] + ', "path": "/api/second"}'
    data = output(browser_page()) + twice.encode() + b"\n" + output(browser_summary())
    with pytest.raises(parse.ParseError, match="api map line 2: an object holds a key twice"):
        parse.api_map_v1(data)
    for kind in (["page"], {"a": 1}, 7):
        with pytest.raises(parse.ParseError):
            parse.api_map_v1(output(browser_page(), {**browser_request(), "kind": kind}, browser_summary()))


@pytest.mark.parametrize("path,kept", [
    ("/api/users/42", "/api/users/{}"),
    ("/api/orders/550e8400-e29b-41d4-a716-446655440000/items", "/api/orders/{}/items"),
    ("/api/blobs/0123456789abcdef01", "/api/blobs/{}"),
    ("/api/users/alice@example.test/roles", "/api/users/{}/roles"),
    ("/api/session/Ab3dEf6hIj9kLm2nOp5q", "/api/session/{}"),
    ("/api/7/x/8?page=9", "/api/{}/x/{}"),
    # A value that looks like a word is not seen by a shape, and is kept (known-gaps.md says so).
    ("/api/users/alice", "/api/users/alice"),
    ("/api/v2/items", "/api/v2/items"),
    ("/api/oauth2/token", "/api/oauth2/token"),
    ("/api/abcdefghijklmnopqrstu", "/api/abcdefghijklmnopqrstu"),
])
def test_a_browser_path_writes_each_segment_that_is_a_value_by_its_shape_as_a_variable(path, kept):
    # Ruled B: the path as tried held the values in its segments, so a counter filled an origin's room and the same
    # endpoint from a script and from the browser were two nodes. It failed before: the segment was kept as tried.
    [record] = browser(browser_request(path))
    assert record["path_template"] == kept


@pytest.mark.parametrize("path,kept", [
    # encodeURIComponent writes an address's at sign as %40, so the escaped spelling is an at sign too.
    ("/api/users/a%40b.example", "/api/users/{}"),
    ("/api/users/bob%40corp.example/roles", "/api/users/{}/roles"),
    # Digits with marks and no letter are a number: a date, a telephone number, a card number.
    ("/api/cards/1234-5678-9012-3456-7890", "/api/cards/{}"),
    ("/api/reports/2026-12-12", "/api/reports/{}"),
    ("/api/rates/1.5", "/api/rates/{}"),
    # What a shape still cannot see is kept, as known-gaps.md says: a short id that mixes letters and digits, fewer than
    # sixteen hexadecimal digits, a number with an extension and a number written with escapes.
    ("/api/orders/ORD-12345", "/api/orders/ORD-12345"),
    ("/api/users/hunter2hunter2", "/api/users/hunter2hunter2"),
    ("/api/blobs/0123456789abcde", "/api/blobs/0123456789abcde"),
    ("/api/users/42.json", "/api/users/42.json"),
    ("/api/users/%34%32", "/api/users/%34%32"),
])
def test_an_escaped_at_sign_and_digits_with_marks_are_values_and_what_a_shape_cannot_see_is_kept(path, kept):
    # A%40b.example and digits with marks were kept whole. Failed before on those.
    [record] = browser(browser_request(path))
    assert record["path_template"] == kept


def test_the_fold_also_takes_some_fixed_names_as_limitations_says():
    # The other way a shape errs: a version number in its own segment, a date and a long name with a digit
    # are written {} though they name the endpoint.
    assert parse.api_folded("/rest/api/2/issue") == "/rest/api/{}/issue"
    assert parse.api_folded("/api/oauth2-authorization-server") == "/api/{}"


def test_a_static_path_is_not_folded():
    # The static mapper's tokenizer writes {} for what a script computes; a literal it reads is the script's own text.
    [record] = one(endpoint("/api/users/42"))
    assert record["path_template"] == "/api/users/42"


@pytest.mark.parametrize("line", [
    b'{"kind": "page", "path": "/account", "status": 200, "status": 404, "https_unsent": 0}',
    b'{"kind": "page", "kind": "request", "path": "/account", "status": 200, "https_unsent": 0}',
    b'{"kind": "page", "path": "/account", "status": 200, "https_unsent": 0, "https_unsent": 2}',
])
def test_a_line_that_repeats_a_key_refuses_the_output(line):
    # json keeps the last value of a repeated key, so a line could say one thing to one reader and another to the
    # next. It failed before: the line was read with its last value.
    with pytest.raises(parse.ParseError):
        parse.api_map_v1(line + b"\n" + output(browser_summary(answered=0)))


@pytest.mark.parametrize("kind", [["page"], {"page": 1}, ["script"], 7, None])
@pytest.mark.parametrize("first", [True, False])
def test_a_kind_that_is_not_text_refuses_the_output_as_the_targets(kind, first):
    # A list or a mapping as a kind raised TypeError, which is filed as Knight's fault. It failed before for those.
    odd = {"kind": kind, "path": "/account", "status": 200}
    lines = [odd, browser_summary(pages=0, opened=0, answered=0)] if first else [script(), odd, summary(1, 1, 0)]
    with pytest.raises(parse.ParseError):
        parse.api_map_v1(output(*lines))


# A map that stopped early read as done, since the parser dropped its summary's
# stopped, opened and pages, and nothing downstream read them. The summarized read hands on whether the mapper stopped
# early, why (a word of parse.API_STOPPED), how many of its pages or scripts it did and how many it was given, beside
# the same records, so the partial map is kept and the report can say it is not whole.
def test_the_summarized_read_says_whether_a_browser_map_stopped_and_how_far_it_got():
    pages = [browser_page("/a"), browser_page("/b", status=None), browser_page("/c", status=None)]
    data = output(*pages, browser_request(page="/a"), browser_summary(pages=3, opened=1, answered=1, stopped="cap"))
    assert parse.api_map_summarized_v1(data) == {
        "records": parse.api_map_v1(data), "summary": {"stopped": True, "reason": "cap", "done": 1, "listed": 3, "passed": 0}}
    whole = output(browser_page("/a"), browser_request(page="/a"), browser_summary(passed=4))
    assert parse.api_map_summarized_v1(whole)["summary"] == {"stopped": False, "reason": None, "done": 1, "listed": 1, "passed": 4}


# A page whose response came and whose load event did not fire lost its whole map. It
# keeps its lines now, its page line says loaded false, and the summary counts such pages (`unloaded`). A loaded mark
# that is no boolean, or true for a page that did not open, refuses the output. Failed before: the page line's keys.
def test_a_page_that_did_not_load_whole_keeps_its_lines_and_the_summary_counts_it():
    pages = [browser_page("/a", loaded=False), browser_page("/b")]
    data = output(*pages, browser_request(page="/a"), browser_summary(pages=2, opened=2, answered=1))
    both = parse.api_map_summarized_v1(data)
    assert both["records"] and both["summary"]["unloaded"] == 1
    whole = output(browser_page("/a"), browser_request(page="/a"), browser_summary())
    assert "unloaded" not in parse.api_map_summarized_v1(whole)["summary"]
    for bad in ({"loaded": 1}, {"loaded": None}, {"status": None, "loaded": True}):
        line = {**browser_page("/a"), **bad}
        with pytest.raises(parse.ParseError):
            parse.api_map_v1(output(line, browser_summary(pages=1, opened=int(line["status"] is not None), answered=0)))
    records = parse.api_map_v1(data)
    parsers.check_summary("api_map_v1", both["summary"], records)
    with pytest.raises(parse.ParseError):
        parsers.check_summary("api_map_v1", {**both["summary"], "unloaded": 3}, records)


def test_the_summarized_read_says_whether_a_static_map_stopped_and_how_far_it_got():
    data = output(script(), endpoint(), summary(scripts=2, answered=1, endpoints=1, stopped="deadline"))
    assert parse.api_map_summarized_v1(data) == {
        "records": parse.api_map_v1(data), "summary": {"stopped": True, "reason": "deadline", "done": 1, "listed": 2}}


def test_the_registry_hands_on_the_summary_and_refuses_one_that_disagrees_with_its_records():
    data = output(browser_page("/a"), browser_page("/b"), browser_request(page="/a"), browser_request(page="/b"),
                  browser_summary(pages=2, opened=2, answered=2, stopped="deadline"))
    records, said = parsers.parse_summarized("api_map_v1", data)
    assert records == parse.api_map_v1(data) and said == {"stopped": True, "reason": "deadline", "done": 2, "listed": 2, "passed": 0}
    # A parser that declares no summary hands on none.
    assert parsers.parse_summarized("api_map_v1", data)[1] is not None
    assert parsers.get("nmap_xml_v1").summary == {}
    # The parent checks the summary against its declaration and against the records: more pages named by the records
    # than the summary says it opened, a reason with no stop, a stop with no reason, more done than given, or a key or
    # a type it does not declare, refuses the parse.
    good = {"stopped": True, "reason": "deadline", "done": 2, "listed": 2}
    for bad, error in (({**good, "done": 1}, parse.ParseError), ({**good, "stopped": False}, parse.ParseError),
                       ({**good, "reason": None}, parse.ParseError), ({**good, "listed": 1}, parse.ParseError),
                       ({**good, "reason": "bored"}, parsers.FieldError), ({**good, "done": "2"}, parsers.FieldError),
                       ({**good, "extra": 1}, parsers.FieldError), ([], parsers.FieldError),
                       ({**good, "passed": -1}, parse.ParseError), ({**good, "passed": "1"}, parsers.FieldError),
                       ({**good, "passed": None}, parsers.FieldError)):
        with pytest.raises(error):
            parsers.check_summary("api_map_v1", bad, records)
    parsers.check_summary("api_map_v1", good, records)
    # A browser map's summary hands on what the mapper let through, and a static map's,
    # which has no such count, leaves it out.
    parsers.check_summary("api_map_v1", {**good, "passed": 3}, records)


# Each script read in part is listed in the summary as `unread`, by its place, which the record's note carries and the
# report prints.
def test_an_unread_line_is_listed_in_the_summary_and_keeps_the_scripts_candidates():
    data = output(script(), endpoint(), unread_line(), summary())
    found = parse.api_map_summarized_v1(data)
    assert found["summary"] == {"stopped": False, "reason": None, "done": 1, "listed": 1, "unread": [1]}
    assert [r["path_template"] for r in found["records"]] == ["/api/me"]
    parsers.check_summary("api_map_v1", found["summary"], found["records"])
    # A map read whole says nothing of it.
    assert "unread" not in parse.api_map_summarized_v1(output(script(), endpoint(), summary()))["summary"]


@pytest.mark.parametrize("bad", [
    unread_line(script_path="/static/other.js"),
    unread_line(script_sha256="0" * 64),
    unread_line(offset=-1),
    unread_line(offset="9"),
    {**unread_line(), "note": "x"},
])
def test_an_unread_line_out_of_shape_or_for_no_script_that_gave_bytes_refuses_the_output(bad):
    with pytest.raises(parse.ParseError):
        parse.api_map_v1(output(script(), endpoint(), bad, summary()))


def test_an_unread_line_for_a_script_twice_or_one_that_gave_no_bytes_refuses_the_output():
    with pytest.raises(parse.ParseError, match="names one twice"):
        parse.api_map_v1(output(script(), endpoint(), unread_line(), unread_line(), summary()))
    with pytest.raises(parse.ParseError, match="gave bytes"):
        parse.api_map_v1(output(script(status=404, sha256=None), unread_line(script_sha256=None), summary(endpoints=0)))


def test_a_summary_that_counts_more_scripts_read_in_part_than_answered_is_refused():
    with pytest.raises(parse.ParseError, match="read in part"):
        parsers.check_summary("api_map_v1", {"stopped": False, "reason": None, "done": 1, "listed": 1, "unread": [1, 2]}, [])
    with pytest.raises(parse.ParseError, match="out of its list"):
        parsers.check_summary("api_map_v1", {"stopped": False, "reason": None, "done": 2, "listed": 2, "unread": [3]}, [])
    # The second of two scripts, read in part, is named by its place.
    two = output(script(), script("/static/two.js"), unread_line("/static/two.js"), summary(2, 2, 0))
    assert parse.api_map_summarized_v1(two)["summary"]["unread"] == [2]
