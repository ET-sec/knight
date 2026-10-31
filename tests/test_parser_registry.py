"""The parser registry: one table naming every tool parser, its record field and its corpus family."""

import dataclasses
import json
from pathlib import Path

import pytest

from knight import parse

FIXTURES = Path(__file__).parent / "fixtures"


# --- The registry ------------------------------------------------------------
# Each test below failed before its fix.


def test_the_registry_names_the_five_tool_parsers_and_their_record_fields():
    from knight import parsers

    fields = {name: entry.record_field for name, entry in parsers.REGISTRY.items()}
    assert fields == {"nmap_xml_v1": "assets", "scrapling_crawl_v1": "pages", "naabu_json_v1": "assets", "zap_json_v1": "alerts", "replay_v1": "responses"}
    assert all(entry.kind == "tool" and entry.name == name for name, entry in parsers.REGISTRY.items())
    assert parsers.REGISTRY["nmap_xml_v1"].family == "banners" and parsers.REGISTRY["scrapling_crawl_v1"].family == "pages"
    assert parsers.REGISTRY["nmap_xml_v1"].function is parse.nmap_xml_v1


def test_a_registry_lookup_of_an_unknown_name_says_no_parser_named_it():
    from knight import parsers

    with pytest.raises(parse.ParseError, match="no parser named 'nmap_xlm_v1'"):
        parsers.get("nmap_xlm_v1")
    with pytest.raises(parse.ParseError, match="no parser named"):
        parsers.parse("nmap_xlm_v1", b"")


def test_a_parser_that_emits_an_undeclared_field_fails_the_call(monkeypatch):
    from knight import parsers

    real = parsers.REGISTRY["naabu_json_v1"]
    good = {"address": "192.0.2.10", "port": 80, "protocol": "tcp", "state": "open", "basis": {"state": "observed"}}

    def emitting(record):
        monkeypatch.setitem(parsers.REGISTRY, "naabu_json_v1", dataclasses.replace(real, function=lambda data: [record]))

    emitting(good)
    assert parsers.parse("naabu_json_v1", b"") == [good]
    emitting({**good, "banner": "nginx"})
    with pytest.raises(parsers.FieldError, match="'banner'"):
        parsers.parse("naabu_json_v1", b"")
    emitting({k: v for k, v in good.items() if k != "state"})
    with pytest.raises(parsers.FieldError, match="'state'"):
        parsers.parse("naabu_json_v1", b"")
    emitting({**good, "address": "a" * (parse.MAX_FIELD + 1)})
    with pytest.raises(parsers.FieldError, match="cap"):
        parsers.parse("naabu_json_v1", b"")
    # basis is a map whose keys are declared too.
    emitting({**good, "basis": {"state": "observed", "service": "inferred"}})
    with pytest.raises(parsers.FieldError, match="'service'"):
        parsers.parse("naabu_json_v1", b"")
    # Existing handlers of parser errors still catch it.
    assert issubclass(parsers.FieldError, parse.ParseError)


# Each test below pins behavior this slice must keep.


def test_every_record_and_every_value_rule_is_enforced(monkeypatch):
    from knight import parsers

    real = parsers.REGISTRY["naabu_json_v1"]
    good = {"address": "192.0.2.10", "port": 80, "protocol": "tcp", "state": "open", "basis": {"state": "observed"}}

    def emitting(*records):
        monkeypatch.setitem(parsers.REGISTRY, "naabu_json_v1", dataclasses.replace(real, function=lambda data: list(records)))

    for bad, text in (
        ({"address": "192.0.2.10‮"}, "control or override character"),
        ({"address": 7}, "is not text"),
        ({"address": None}, "is None"),
        ({"port": True}, "is not a whole number"),
    ):
        emitting({**good, **bad})
        with pytest.raises(parsers.FieldError, match=text):
            parsers.parse("naabu_json_v1", b"")
    # Every record is checked, the second as much as the first.
    emitting(good, {**good, "banner": "nginx"})
    with pytest.raises(parsers.FieldError, match="record 1"):
        parsers.parse("naabu_json_v1", b"")
    parsers._value(None, parsers.Field("text", nullable=True), "w")
    for value in (1, "false"):
        with pytest.raises(parsers.FieldError, match="not true or false"):
            parsers._value(value, parsers.BOOL, "w")
    for record in (None, {**good, "basis": 7}):
        emitting(record)
        with pytest.raises(parsers.FieldError, match="is not a mapping"):
            parsers.parse("naabu_json_v1", b"")
    listed = parsers.Field("list", 2, item_cap=3)
    parsers._value(["abc", "d"], listed, "w")
    with pytest.raises(parsers.FieldError, match="of at most 2 items"):
        parsers._value(["a"] * 3, listed, "w")
    for value in (["a", 1], ["a" * 4]):
        with pytest.raises(parsers.FieldError, match="not text of at most 3 characters"):
            parsers._value(value, listed, "w")


def _crawl(*pages):
    lines = [json.dumps({"kind": "page", **p}) for p in pages] + [json.dumps({"kind": "summary", "pages": len(pages)})]
    return "\n".join(lines).encode()


# Each tool parser's recorded outputs, and outputs that reach the branches those leave out: a host with no status, a
# port with no state or service, a full service, a page with every header and a form, a replay send with no request
# hash, no status and no start time.
OUTPUTS = {
    "nmap_xml_v1": [
        (FIXTURES / "nmap" / "juice-shop.xml").read_bytes(),
        b'<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun><host><address addr="192.0.2.10" addrtype="ipv4"/><ports>'
        b'<port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/>'
        b'<service name="https" product="nginx" version="1.25.3" method="probed" conf="10" tunnel="ssl"/></port>'
        b'<port protocol="udp" portid="53"/></ports></host></nmaprun>',
    ],
    "naabu_json_v1": [(FIXTURES / "naabu" / "connect-scan.jsonl").read_bytes()],
    "scrapling_crawl_v1": [
        (FIXTURES / "scrapling" / "juice-shop.jsonl").read_bytes(),
        _crawl({
            "path": "/login", "status": 302, "content_type": "", "server": "nginx", "powered_by": "Express", "location": "/home",
            "title": "Sign in", "forms": [{"action": "/login", "method": "POST", "inputs": ["user", "password"]}], "scripts": ["/app.js"],
            "truncated": True,
        }),
    ],
    "zap_json_v1": [(FIXTURES / "zap" / f).read_bytes() for f in ("juice-shop-baseline.json", "hostile-other-port.json", "session-values.json")],
    "replay_v1": [p.read_bytes() for p in sorted((FIXTURES / "replay").glob("*.jsonl")) if p.name != "hostile.jsonl"] + [
        json.dumps({
            "send": 1, "request_sha256": None, "status": None, "headers": [["Server", "nginx"], ["X-Other", "y"]], "body_b64": "",
            "body_truncated": False, "error": "connection reset", "started": "",
        }).encode(),
    ],
}


def test_the_declared_fields_match_what_each_parser_emits_on_its_fixture():
    # A declaration that misses a key, or calls a field never empty when a rare branch leaves it None, would fail a live
    # call (map risk 2), so every nullable field is seen both empty and set, and every other field is never None.
    from knight import parsers

    assert sorted(OUTPUTS) == sorted(name for name, entry in parsers.REGISTRY.items() if entry.kind == "tool")
    for name, outputs in OUTPUTS.items():
        records = [r for data in outputs for r in parsers.parse(name, data)]
        assert records, name
        for key, field in parsers.REGISTRY[name].fields.items():
            assert {r[key] is None for r in records} == ({True, False} if field.nullable else {False}), (name, key)


def test_parse_record_field_still_reads_the_same_table():
    assert parse.RECORD_FIELD == {"nmap_xml_v1": "assets", "scrapling_crawl_v1": "pages", "naabu_json_v1": "assets", "zap_json_v1": "alerts", "replay_v1": "responses"}


# --- The check a parent runs on what a child returns ------------------------
# Each test below failed before its fix.

NAABU = {"address": "192.0.2.10", "port": 80, "protocol": "tcp", "state": "open", "basis": {"state": "observed"}}


def test_check_records_accepts_what_parse_returns():
    from knight import parsers

    for name, outputs in OUTPUTS.items():
        for data in outputs:
            records = parsers.parse(name, data)
            assert parsers.run_parser(name, data) == records
            parsers.check_records(name, records)
            # A child hands its records over as JSON, so the parent checks what JSON gives back.
            parsers.check_records(name, json.loads(json.dumps(records)))


def test_check_records_refuses_an_undeclared_field_it_was_handed_from_outside():
    from knight import parsers

    parsers.check_records("naabu_json_v1", [NAABU])
    with pytest.raises(parsers.FieldError, match="naabu_json_v1 record 1 has a field no declaration names: 'banner'"):
        parsers.check_records("naabu_json_v1", [NAABU, {**NAABU, "banner": "nginx"}])
    with pytest.raises(parse.ParseError, match="no parser named"):
        parsers.check_records("nmap_xlm_v1", [NAABU])
    with pytest.raises(parsers.FieldError, match="did not return a list of records"):
        parsers.check_records("naabu_json_v1", {"0": NAABU})
    for record in (["192.0.2.10", 80], "record"):
        with pytest.raises(parsers.FieldError, match="record 0 is not a mapping"):
            parsers.check_records("naabu_json_v1", [record])

    class Shaped(dict):
        pass

    with pytest.raises(parsers.FieldError, match="record 0 is not a plain mapping"):
        parsers.check_records("naabu_json_v1", [Shaped(NAABU)])
    # A form is a list item the declaration does not open, so the JSON rule reaches inside it.
    page = parsers.parse("scrapling_crawl_v1", OUTPUTS["scrapling_crawl_v1"][1])[0]
    parsers.check_records("scrapling_crawl_v1", [page])
    for form, text in (
        ({1: "/login"}, "field 'forms' holds a key that is not text"),
        ({"action": 1.5}, "field 'forms' holds a float, which is not a JSON value"),
        ({"inputs": ("user",)}, "field 'forms' holds a tuple, which is not a JSON value"),
        ({"action": b"/login"}, "field 'forms' holds a bytes, which is not a JSON value"),
    ):
        with pytest.raises(parsers.FieldError, match=text):
            parsers.check_records("scrapling_crawl_v1", [{**page, "forms": [form]}])


def test_check_records_refuses_more_records_than_the_cap(monkeypatch):
    from knight import parsers

    assert parsers.MAX_RECORDS == 100_000 and parsers.MAX_WIRE == 8 * 1024 * 1024
    with pytest.raises(parsers.FieldError, match="naabu_json_v1 returned 100001 records, more than the cap of 100000"):
        parsers.check_records("naabu_json_v1", [NAABU] * (parsers.MAX_RECORDS + 1))
    monkeypatch.setattr(parsers, "MAX_RECORDS", 2)
    parsers.check_records("naabu_json_v1", [NAABU] * 2)
    with pytest.raises(parsers.FieldError, match="more than the cap of 2"):
        parsers.check_records("naabu_json_v1", [NAABU] * 3)
    real = parsers.REGISTRY["naabu_json_v1"]
    monkeypatch.setitem(parsers.REGISTRY, "naabu_json_v1", dataclasses.replace(real, function=lambda data: [NAABU] * 3))
    with pytest.raises(parsers.FieldError, match="more than the cap of 2"):
        parsers.parse("naabu_json_v1", b"")


def test_parse_still_refuses_what_it_refused(monkeypatch):
    from knight import parsers

    real = parsers.REGISTRY["naabu_json_v1"]
    for records in (
        [{**NAABU, "banner": "nginx"}],
        [{k: v for k, v in NAABU.items() if k != "state"}],
        [{**NAABU, "address": "a" * (parse.MAX_FIELD + 1)}],
        [{**NAABU, "port": True}],
        [NAABU, None],
    ):
        monkeypatch.setitem(parsers.REGISTRY, "naabu_json_v1", dataclasses.replace(real, function=lambda data, r=records: r))
        with pytest.raises(parsers.FieldError) as by_parse:
            parsers.parse("naabu_json_v1", b"")
        with pytest.raises(parsers.FieldError) as by_check:
            parsers.check_records("naabu_json_v1", records)
        assert str(by_parse.value) == str(by_check.value)
    # parse runs the parser and then the check, in that order, and returns what the parser returned.
    calls = []
    monkeypatch.setitem(parsers.REGISTRY, "naabu_json_v1", dataclasses.replace(real, function=lambda data: [NAABU]))
    run, check = parsers.run_parser, parsers.check_records
    monkeypatch.setattr(parsers, "run_parser", lambda name, data: calls.append("run") or run(name, data))
    monkeypatch.setattr(parsers, "check_records", lambda name, records: calls.append("check") or check(name, records))
    assert parsers.parse("naabu_json_v1", b"") == [NAABU]
    assert calls == ["run", "check"]
