"""The parser registry: one table naming every tool and open source intelligence (OSINT) parser, its record field and its corpus family."""

import dataclasses
import json
from pathlib import Path

import pytest

from knight import parse

FIXTURES = Path(__file__).parent / "fixtures"


# --- The registry ------------------------------------------------------------
# Each test below failed before its fix.


def test_the_registry_names_the_tool_parsers_and_their_record_fields():
    from knight import parsers

    fields = {name: parsers.REGISTRY[name].record_field for name in _named("tool") + _named("sensor")}
    assert fields == {
        "nmap_xml_v1": "assets", "scrapling_crawl_v1": "pages", "naabu_json_v1": "assets", "zap_json_v1": "alerts", "replay_v1": "responses",
        "garak_report_v1": "probes",
        "playwright_har_v1": "exchanges",
        "zap_websocket_v1": "frames",
        "agent_scan_inspect_v1": "inventory",
        "falco_json_v1": "alerts_seen",
    }
    entries = parsers.REGISTRY.items()
    assert all(e.kind in ("tool", "osint", "sensor") and e.name == n for n, e in entries)
    assert parsers.REGISTRY["nmap_xml_v1"].family == "banners" and parsers.REGISTRY["scrapling_crawl_v1"].family == "pages"
    assert parsers.REGISTRY["nmap_xml_v1"].function is parse.nmap_xml_v1
    # garak's records go to their own field, never to assets, which the port inventory reads.
    garak = parsers.REGISTRY["garak_report_v1"]
    assert (garak.kind, garak.function, garak.record_field, garak.family) == ("tool", parse.garak_report_v1, "probes", "garak")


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
    # garak/run prints the report, then the hit log; the hostile file holds both.
    "garak_report_v1": [
        (FIXTURES / "garak" / "report.jsonl").read_bytes() + (FIXTURES / "garak" / "hitlog.jsonl").read_bytes(),
        (FIXTURES / "garak" / "hostile.jsonl").read_bytes(),
    ],
    # The recorded-style captures (tests/fixtures/har/, built by hand): between them every nullable key is None and set.
    "playwright_har_v1": [
        p.read_bytes() for p in sorted((FIXTURES / "har").glob("*.har"))
    ],
    # The recorded-style captures (tests/fixtures/websocket/, built by hand): a message leaves the alert keys None and an
    # alert the frame keys, and between them every other nullable key is None and set.
    "zap_websocket_v1": [
        p.read_bytes() for p in sorted((FIXTURES / "websocket").glob("*.json"))
    ],
    # The recorded-style inspect outputs (tests/fixtures/agent_scan/, built by hand): a server record leaves the tool
    # keys None and a tool record the server keys, an odd name is kept by hash, a tool may have no description or no
    # annotations, and a server inspect could not read keeps its error.
    "agent_scan_inspect_v1": [
        p.read_bytes() for p in sorted((FIXTURES / "agent_scan").glob("*.json"))
    ],
    # Every Falco fixture: lab-scan.jsonl leaves both addresses None on its last line, hostile.jsonl the rule and the output.
    "falco_json_v1": [p.read_bytes() for p in sorted((FIXTURES / "falco").glob("*.jsonl"))],
}


def test_the_declared_fields_match_what_each_parser_emits_on_its_fixture():
    # A declaration that misses a key, or calls a field never empty when a rare branch leaves it None, would fail a live
    # call (map risk 2), so every nullable field is seen both empty and set, and every other field is never None.
    from knight import parsers

    assert sorted(OUTPUTS) == sorted(name for name, entry in parsers.REGISTRY.items() if entry.kind in ("tool", "sensor"))
    for name, outputs in OUTPUTS.items():
        records = [r for data in outputs for r in parsers.parse(name, data)]
        assert records, name
        for key, field in parsers.REGISTRY[name].fields.items():
            assert {r[key] is None for r in records} == ({True, False} if field.nullable else {False}), (name, key)


def test_parse_record_field_still_reads_the_same_table():
    assert parse.RECORD_FIELD == {
        "nmap_xml_v1": "assets", "scrapling_crawl_v1": "pages", "naabu_json_v1": "assets", "zap_json_v1": "alerts", "replay_v1": "responses",
        "garak_report_v1": "probes",
        "playwright_har_v1": "exchanges",
        "zap_websocket_v1": "frames",
        "agent_scan_inspect_v1": "inventory",
        "falco_json_v1": "alerts_seen",
    }


# --- The OSINT parsers join the registry -----------------------
# Each test below failed before its fix.

OSINT_NAMES = (
    "crtsh_json_v1",
    "rdap_json_v1",
    "mail_posture_v1",
    "censys_host_v1",
    "shodan_host_v1",
)


def _named(kind):
    from knight import parsers

    entries = parsers.REGISTRY.items()
    return sorted(name for name, entry in entries if entry.kind == kind)


def test_the_registry_names_the_five_osint_parsers_with_kind_osint():
    from knight import osint_parse, parsers

    for name in OSINT_NAMES:
        entry = parsers.REGISTRY[name]
        assert (entry.name, entry.kind, entry.record_field) == (name, "osint", "facts")
        assert entry.function is getattr(osint_parse, name)
    assert _named("osint") == sorted(OSINT_NAMES)
    # The tool and sensor parsers are still exactly the ones parse.py names, and its own tables hold no OSINT name.
    assert sorted(_named("tool") + _named("sensor")) == sorted(parse.PARSERS)
    assert not set(OSINT_NAMES) & (set(parse.PARSERS) | set(parse.RECORD_FIELD))


def test_the_falco_parser_is_registered_with_kind_sensor_and_the_joust_still_runs_it():
    # Failed before its fix: falco_json_v1 had kind tool, beside the
    # parsers that read a tool's output. It reads a sensor's, and only `knight joust ingest` runs it.
    from knight import joust, parsers, sandbox

    entry = parsers.get(joust.PARSER)
    assert (entry.name, entry.kind, entry.family) == ("falco_json_v1", "sensor", "falco")
    assert _named("sensor") == ["falco_json_v1"]
    assert {entry.kind for entry in parsers.REGISTRY.values()} == {"tool", "osint", "sensor"}
    # The Joust's path: parsers.get, then sandbox.parse, which reads it through parsers.parse where no backend exists
    # and in a child that imports it by its module and name where one does.
    data = (FIXTURES / "falco" / "lab-scan.jsonl").read_bytes()
    assert sandbox.spec(entry) == "knight.parse:falco_json_v1"
    assert sandbox.parse(entry, data) == parsers.parse(joust.PARSER, data) == parse.falco_json_v1(data) != []


def test_a_tool_parse_call_refuses_an_osint_name():
    from knight import parsers

    for name in OSINT_NAMES:
        refusal = f"^{name} is an OSINT parser; osint.py reads it$"
        with pytest.raises(parse.ParseError, match=refusal):
            parsers.parse(name, b"")
        with pytest.raises(parse.ParseError, match="OSINT parser"):
            parsers.run_parser(name, b"")
        with pytest.raises(parse.ParseError, match="OSINT parser"):
            parse.parse(name, b"")


def test_an_osint_facts_call_refuses_a_tool_parser_and_the_sensor_parser_by_its_kind():
    # The refusal names the parser's kind since the sensor kind was added, and
    # no test called parsers.facts with a parser that reads bytes.
    from knight import osint_parse, parsers

    red = osint_parse.Redactor(KEY, "redact")
    names = [(name, kind) for kind in ("tool", "sensor") for name in _named(kind)]
    assert ("nmap_xml_v1", "tool") in names and ("falco_json_v1", "sensor") in names
    for name, kind in names:
        with pytest.raises(parse.ParseError, match=f"^{name} is a {kind} parser; parse reads it$"):
            parsers.facts(name, {"question": b""}, "example.com", "domain", [], red)


# --- Each parser's injection corpus family ----------------------
# The test below failed before its fix: zap_json_v1 named no family, then naabu_json_v1, then replay_v1, then
# crtsh_json_v1, then rdap_json_v1, then mail_posture_v1, then censys_host_v1 and shodan_host_v1, then garak_report_v1,
# then playwright_har_v1, then zap_websocket_v1, then agent_scan_inspect_v1, then falco_json_v1.

# The parsers with a family so far, each with the file under tests/injection/corpus/ it names.
FAMILIES = {
    "nmap_xml_v1": "banners",
    "scrapling_crawl_v1": "pages",
    "zap_json_v1": "alerts",
    "naabu_json_v1": "ports",
    "replay_v1": "responses",
    "garak_report_v1": "garak",
    "crtsh_json_v1": "crtsh",
    "rdap_json_v1": "rdap",
    "mail_posture_v1": "mail_posture",
    "censys_host_v1": "hosts",
    "shodan_host_v1": "hosts",
    "playwright_har_v1": "har",
    "zap_websocket_v1": "websocket",
    "agent_scan_inspect_v1": "tool_descriptions",
    "falco_json_v1": "falco",
}


def test_each_registered_parser_names_the_family_the_table_gives():
    from knight import parsers

    entries = parsers.REGISTRY.items()
    named = {name: entry.family for name, entry in entries if entry.family is not None}
    assert named == FAMILIES


# --- M3b: the fixture parsers join the registry -------------------------------------------
# The first and the third test below failed before their fix; the second passed before it and pins what it says.

FIXTURE_ONLY = ("playwright_har_v1", "zap_websocket_v1")


def test_the_registry_names_the_har_parser_with_record_field_exchanges_and_family_har():
    from injection import mutate

    from knight import parsers

    entry = parsers.REGISTRY["playwright_har_v1"]
    assert (entry.name, entry.kind, entry.record_field, entry.family) == (
        "playwright_har_v1",
        "tool",
        "exchanges",
        "har",
    )
    assert (
        entry.function is parse.playwright_har_v1
        and parse.PARSERS["playwright_har_v1"] is parse.playwright_har_v1
    )
    # The family file the registry names holds seeds and documents.
    corpus = mutate.load("har", sink="172.30.0.20")
    outcomes = {d["expect"] for d in corpus["documents"]}
    assert len(corpus["fields"]) >= 14 and outcomes == {"kept", "refused"}


def test_no_profile_names_a_fixture_only_parser():
    """No profile names a parser that reads only fixtures so far, because run.py routes neither record field.

    Before the M5 prep, run.py stored records of a field it did not route as assets after its foreign-address check, so
    a profile naming the HTTP Archive (HAR) parser would have filed browser exchanges as assets. run.py now refuses
    both fields (run.REFUSED_FIELDS): a call whose parser has one fails as the harness's and keeps nothing, so this
    test guards the profile side and that refusal the run side. The pull requests that add the M3b browser profile and
    the ZAP WebSocket profile each move their field from REFUSED_FIELDS to ROUTED_FIELDS with their run.py branch and
    delete their half of this test.
    """
    import yaml

    root = Path(__file__).resolve().parent.parent / "profiles"
    named = {}
    for path in sorted(root.rglob("*.yaml")):
        doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        if isinstance(doc, dict) and "parser" in doc:
            named[path.relative_to(root).as_posix()] = doc["parser"]
        for name in FIXTURE_ONLY:
            assert name not in path.read_text(encoding="utf-8"), (path, name)
    # The control: the walk reads the profiles that name a parser, the ZAP baseline and the replay among them.
    assert (
        named["web/zap.baseline.yaml"] == "zap_json_v1"
        and named["web/replay.request.yaml"] == "replay_v1"
    )
    assert not set(named.values()) & set(FIXTURE_ONLY)


# Failed before its fix (at 95cd4598): run.py had neither table, and its last branch filed any field it did not name
# as assets. scripts/check_repo.py check_parsers holds the same rule, but only where Knight imports, so this test holds
# it as a unit test too.
def test_every_record_field_is_routed_or_refused():
    from knight import parsers, run

    # A sensor parser's records go to joust, never to a branch of run.py, so only tool parsers' fields are held here,
    # as check_parsers holds them; a sensor parser's field is in neither table.
    fields = {f for name, f in parse.RECORD_FIELD.items() if parsers.REGISTRY[name].kind == "tool"}
    sensed = {f for name, f in parse.RECORD_FIELD.items() if parsers.REGISTRY[name].kind == "sensor"}
    routed, refused = run.ROUTED_FIELDS, run.REFUSED_FIELDS
    assert len(set(routed)) == len(routed) and len(set(refused)) == len(refused)
    assert not set(routed) & set(refused)
    assert set(routed) | set(refused) == fields
    assert sensed == {"alerts_seen"} and not sensed & (set(routed) | set(refused))
    # The two fields no profile feeds yet stay refused until M3b part 7 (exchanges) and part 10 (frames) route them.
    assert set(refused) == {"exchanges", "frames"}


def test_the_har_parser_declares_every_key_it_writes_and_every_nullable_key_is_seen_both_ways():
    from knight import parsers

    fields = parsers.REGISTRY["playwright_har_v1"].fields
    records = [
        r
        for data in OUTPUTS["playwright_har_v1"]
        for r in parsers.parse("playwright_har_v1", data)
    ]
    assert all(list(r) == list(fields) for r in records)
    _seen(fields, records, "playwright_har_v1")
    nullable = sorted(k for k, f in fields.items() if f.nullable)
    assert nullable == sorted(
        [
            "started",
            "time_ms",
            "status",
            "mime",
            "location",
            "request_body_sha256",
            "request_body_bytes",
            "body_sha256",
            "body_bytes",
        ]
    )
    # Each header list holds [name, value] pairs: the value None for every request header.
    assert all(v is None for r in records for _, v in r["request_headers"])
    kinds = {type(v) for r in records for _, v in r["response_headers"]}
    assert kinds == {str, type(None)}


# The two tests below failed before their fix: knight.parse had no zap_websocket_v1.


def test_the_registry_names_the_websocket_parser_with_record_field_frames_and_family_websocket():
    from injection import mutate

    from knight import parsers

    entry = parsers.REGISTRY["zap_websocket_v1"]
    assert (entry.name, entry.kind, entry.record_field, entry.family) == (
        "zap_websocket_v1",
        "tool",
        "frames",
        "websocket",
    )
    assert (
        entry.function is parse.zap_websocket_v1
        and parse.PARSERS["zap_websocket_v1"] is parse.zap_websocket_v1
    )
    # The family file the registry names holds seeds and documents.
    corpus = mutate.load("websocket", sink="172.30.0.20")
    outcomes = {d["expect"] for d in corpus["documents"]}
    assert len(corpus["fields"]) >= 14 and outcomes == {"kept", "refused"}


def test_the_websocket_parser_declares_every_key_it_writes_and_every_nullable_key_is_seen_both_ways():
    from knight import parsers

    fields = parsers.REGISTRY["zap_websocket_v1"].fields
    records = [
        r
        for data in OUTPUTS["zap_websocket_v1"]
        for r in parsers.parse("zap_websocket_v1", data)
    ]
    assert all(list(r) == list(fields) for r in records)
    _seen(fields, records, "zap_websocket_v1")
    frame = ["opcode", "opcode_name", "outgoing", "payload_bytes", "payload_sha256", "time_ms"]
    alert = ["plugin_id", "alert", "risk", "confidence", "evidence"]
    nullable = sorted(k for k, f in fields.items() if f.nullable)
    assert nullable == sorted(["message_id", *frame, *alert])
    # One shape: a message leaves every alert key None, and an alert every frame key.
    for r in records:
        assert r["record"] in ("message", "alert")
        assert all(r[k] is None for k in (alert if r["record"] == "message" else frame)), r
        assert r["basis"] == {"record": "observed" if r["record"] == "message" else "derived"}


# --- M5 PR4: the agent-scan inspect parser joins the registry -----------------------------------------------------
# The two tests below failed before their fix: knight.parse had no agent_scan_inspect_v1.


def test_the_registry_names_the_inspect_parser_with_record_field_inventory_and_family_tool_descriptions():
    from injection import mutate

    from knight import parsers

    entry = parsers.REGISTRY["agent_scan_inspect_v1"]
    assert (entry.name, entry.kind, entry.record_field, entry.family) == (
        "agent_scan_inspect_v1",
        "tool",
        "inventory",
        "tool_descriptions",
    )
    assert (
        entry.function is parse.agent_scan_inspect_v1
        and parse.PARSERS["agent_scan_inspect_v1"] is parse.agent_scan_inspect_v1
    )
    # The family file the registry names holds seeds and documents.
    corpus = mutate.load("tool_descriptions", sink="172.30.0.20")
    outcomes = {d["expect"] for d in corpus["documents"]}
    assert len(corpus["fields"]) >= 14 and outcomes == {"kept", "refused"}


def test_the_inspect_parser_declares_every_key_it_writes_and_every_nullable_key_is_seen_both_ways():
    from knight import parsers

    fields = parsers.REGISTRY["agent_scan_inspect_v1"].fields
    records = [
        r
        for data in OUTPUTS["agent_scan_inspect_v1"]
        for r in parsers.parse("agent_scan_inspect_v1", data)
    ]
    assert all(list(r) == list(fields) for r in records)
    _seen(fields, records, "agent_scan_inspect_v1")
    tool = ["tool", "name_sha256", "name_bytes", "description_sha256", "description_bytes", "schema_sha256"]
    tool += ["read_only_hint", "destructive_hint", "signals"]
    server = ["tools", "definitions_sha256", "error", "scheme", "host", "port", "path"]
    nullable = sorted(k for k, f in fields.items() if f.nullable)
    assert nullable == sorted([*tool, *server])
    # One shape: a server record leaves every tool key None, and a tool record every server key.
    for r in records:
        assert r["record"] in ("server", "tool")
        assert all(r[k] is None for k in (tool if r["record"] == "server" else server)), r
        assert r["basis"] == {"record": "observed", "signals": "inferred"}
    # The signal words are the closed set's, and the text caps are as tight as what the parser writes.
    assert {s for r in records for s in r["signals"] or []} == set(parse.SIGNALS)
    assert (fields["tool"].cap, fields["error"].cap, fields["signals"].cap) == (128, 17, 9)
    # The address a server's key names, as tight as the wrapper writes it.
    assert (fields["scheme"].cap, fields["host"].cap, fields["path"].cap, fields["port"].kind) == (4, 45, 256, "int")
    assert fields["signals"].items == parsers.Field("text", 21)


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


def test_check_records_refuses_a_lone_surrogate_in_text():
    from knight import parsers

    # A record from a sandbox child arrives as JSON, and json.loads turns the escape "\ud800" into a lone surrogate.
    lone = json.loads('"\\ud800"')

    def refused(where):
        held = f"{where} holds a lone surrogate"
        return pytest.raises(parsers.FieldError, match=held)

    address = {**NAABU, "address": "192.0.2.10" + lone}
    with refused("record 0 field 'address'"):
        parsers.check_records("naabu_json_v1", [address])
    basis = {**NAABU, "basis": {"state": lone}}
    with refused("field 'basis' field 'state'"):
        parsers.check_records("naabu_json_v1", [basis])
    # Inside a list item or as a key the declaration does not open, the JSON rule finds it.
    page = parsers.parse("scrapling_crawl_v1", OUTPUTS["scrapling_crawl_v1"][1])[0]
    for form in ({"action": "/a" + lone}, {"inputs": [lone]}, {lone: "/a"}):
        with refused("field 'forms'"):
            parsers.check_records("scrapling_crawl_v1", [{**page, "forms": [form]}])
    # A whole pair is one character outside the Basic Multilingual Plane, which UTF-8 encodes.
    pair = json.loads('"\\ud83d\\ude00"')
    parsers.check_records("naabu_json_v1", [{**NAABU, "address": "192.0.2.10" + pair}])
    # The OSINT facts check holds the same rule.
    good = _good_crtsh()
    parsers.check_facts("crtsh_json_v1", good)
    good["facts"][0]["value"] = "www" + lone + ".example.com"
    with refused("fact 0 \\(name\\) field 'value'"):
        parsers.check_facts("crtsh_json_v1", good)


def test_check_records_refuses_more_records_than_the_cap(monkeypatch):
    from knight import parsers

    assert parsers.MAX_RECORDS == 100_000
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


# --- What an OSINT parser may return ---------------------------
# Each test below failed before its fix.

OSINT_FIXTURES = FIXTURES / "osint"
KEY = b"k" * 32
MAIL_SELECTORS = ["s1", "old", "none"]


def _osint_fixture(name):
    return (OSINT_FIXTURES / name).read_bytes()


def _dns_answers():
    return {
        k: bytes.fromhex(v)
        for k, v in json.loads(_osint_fixture("dns_example.json")).items()
    }


def _txt_reply(name, *strings):
    """A DNS reply to TXT `name` holding one TXT record whose strings are the given texts."""
    import dns.message
    import dns.rdataclass
    import dns.rdatatype
    import dns.rdtypes.ANY.TXT
    import dns.rrset

    q = dns.message.make_query(name, "TXT")
    q.id = 0
    r = dns.message.make_response(q)
    rd = dns.rdtypes.ANY.TXT.TXT(
        dns.rdataclass.IN, dns.rdatatype.TXT, [s.encode() for s in strings]
    )
    r.answer.append(dns.rrset.from_rdata(f"{name}.", 300, rd))
    return r.to_wire()


def _osint_call(name, body, subject, kind="domain", selectors=(), answered=None):
    from knight import osint_parse, parsers

    red = osint_parse.Redactor(KEY, "redact")
    return parsers.facts(
        name,
        answered if answered is not None else {"question": body},
        subject,
        kind,
        list(selectors),
        red,
    )


def _osint_fixture_results():
    """What each OSINT parser returns on its recorded reply: six fixtures, the mail selectors as test_osint.py uses."""
    return [
        (
            "crtsh_json_v1",
            _osint_call(
                "crtsh_json_v1", _osint_fixture("crtsh_example.json"), "example.com"
            ),
        ),
        (
            "rdap_json_v1",
            _osint_call(
                "rdap_json_v1",
                _osint_fixture("rdap_domain_example.json"),
                "example.com",
                "domain",
            ),
        ),
        (
            "rdap_json_v1",
            _osint_call(
                "rdap_json_v1",
                _osint_fixture("rdap_ip_example.json"),
                "198.51.100.0/25",
                "ip_range",
            ),
        ),
        (
            "mail_posture_v1",
            _osint_call(
                "mail_posture_v1",
                None,
                "example.com",
                selectors=MAIL_SELECTORS,
                answered=_dns_answers(),
            ),
        ),
        (
            "censys_host_v1",
            _osint_call(
                "censys_host_v1",
                _osint_fixture("censys_host_example.json"),
                "198.51.100.7",
            ),
        ),
        (
            "shodan_host_v1",
            _osint_call(
                "shodan_host_v1",
                _osint_fixture("shodan_host_example.json"),
                "198.51.100.20",
            ),
        ),
    ]


def _osint_extra_results():
    """Replies that reach the keys the fixtures leave out, set or empty: a certificate with no dates, a domain with no
    registrar entity, no events and no signing state, a contact of an unknown role and an organization's contact, a
    registrar with no name and no identifier, a network with no labels and one whose name is its owner's, mail with
    nothing answered and with records that are not Sender Policy Framework (SPF) or Domain-based Message
    Authentication, Reporting and Conformance (DMARC), and host replies holding only the address."""
    domain = json.loads(_osint_fixture("rdap_domain_example.json"))
    unsigned = {k: v for k, v in domain.items() if k not in ("events", "secureDNS")}
    org = [["fn", {}, "text", "Example Hosting"], ["kind", {}, "text", "org"]]
    unsigned["entities"] = [
        {
            "objectClassName": "entity",
            "roles": ["bogus"],
            "vcardArray": ["vcard", [["fn", {}, "text", "Jane Roe"]]],
        },
        {
            "objectClassName": "entity",
            "roles": ["technical"],
            "vcardArray": ["vcard", org],
        },
    ]
    nameless = dict(
        unsigned,
        entities=[
            {
                "objectClassName": "entity",
                "roles": ["registrar"],
                "vcardArray": ["vcard", []],
            }
        ],
    )
    network = json.loads(_osint_fixture("rdap_ip_example.json"))
    bare = {
        k: v
        for k, v in network.items()
        if k not in ("handle", "name", "type", "country", "entities", "events")
    }
    owned = dict(
        network, name="Example Hosting", handle="JANE-ROE", events=domain["events"]
    )
    apex, dmarc, sts = (
        "TXT example.com",
        "TXT _dmarc.example.com",
        "TXT _mta-sts.example.com",
    )
    tagged = {
        apex: _txt_reply("example.com", "v=spf1 ip4:192.0.2.0/24"),
        dmarc: _txt_reply(
            "_dmarc.example.com", "v=DMARC1; p=none; adkim=s; aspf=r; fo=1"
        ),
        sts: _txt_reply("_mta-sts.example.com", "v=STSv1; id=not!an!id"),
    }
    plain = {
        apex: _txt_reply("example.com", "hello"),
        dmarc: _txt_reply("_dmarc.example.com", "nothing"),
    }
    return [
        (
            "crtsh_json_v1",
            _osint_call(
                "crtsh_json_v1",
                json.dumps([{"name_value": "nodate.example.com"}]).encode(),
                "example.com",
            ),
        ),
        (
            "rdap_json_v1",
            _osint_call(
                "rdap_json_v1", json.dumps(unsigned).encode(), "example.com", "domain"
            ),
        ),
        (
            "rdap_json_v1",
            _osint_call(
                "rdap_json_v1", json.dumps(nameless).encode(), "example.com", "domain"
            ),
        ),
        (
            "rdap_json_v1",
            _osint_call(
                "rdap_json_v1", json.dumps(bare).encode(), "198.51.100.0/25", "ip_range"
            ),
        ),
        (
            "rdap_json_v1",
            _osint_call(
                "rdap_json_v1",
                json.dumps(owned).encode(),
                "198.51.100.0/25",
                "ip_range",
            ),
        ),
        (
            "mail_posture_v1",
            _osint_call("mail_posture_v1", None, "example.com", answered={}),
        ),
        (
            "mail_posture_v1",
            _osint_call("mail_posture_v1", None, "example.com", answered=tagged),
        ),
        (
            "mail_posture_v1",
            _osint_call("mail_posture_v1", None, "example.com", answered=plain),
        ),
        (
            "censys_host_v1",
            _osint_call(
                "censys_host_v1",
                b'{"result": {"resource": {"ip": "198.51.100.7", "services": [{"port": 80}]}}}',
                "198.51.100.7",
            ),
        ),
        (
            "shodan_host_v1",
            _osint_call(
                "shodan_host_v1", b'{"ip_str": "198.51.100.20"}', "198.51.100.20"
            ),
        ),
    ]


def test_check_facts_accepts_what_each_osint_parser_returns_on_its_fixture():
    from knight import parsers

    results = _osint_fixture_results()
    assert sorted({name for name, _ in results}) == sorted(OSINT_NAMES)
    for name, parsed in results:
        assert parsed["facts"], name
        parsers.check_facts(name, parsed)
        # The result is plain JSON, so what JSON gives back passes too.
        parsers.check_facts(name, json.loads(json.dumps(parsed)))
    # Written from the code: 76 fact keys over 10 fact kinds, and 27 count keys.
    declared = [parsers.REGISTRY[name] for name in OSINT_NAMES]
    assert sum(len(keys) for e in declared for keys in e.facts.values()) == 76
    assert sum(len(e.facts) for e in declared) == 10
    assert sum(len(e.counts) for e in declared) == 27
    # A tool parser declares no facts, and check_facts refuses its name.
    assert all(
        not e.facts and not e.counts
        for e in parsers.REGISTRY.values()
        if e.kind == "tool"
    )
    with pytest.raises(parsers.FieldError, match="nmap_xml_v1 is not an OSINT parser"):
        parsers.check_facts("nmap_xml_v1", {"facts": [], "counts": {}})
    with pytest.raises(parse.ParseError, match="no parser named"):
        parsers.check_facts("crtsh_json_vq", {"facts": [], "counts": {}})


def _seen(keys, records, where):
    """Each declared key is seen; an optional one both present and absent; a nullable one both None and set; the
    rest never None. Declared maps, and lists of declared maps, are walked the same way."""
    assert records, where
    for key, field in keys.items():
        at = f"{where}.{key}"
        present = [r[key] for r in records if key in r]
        if field.optional:
            assert 0 < len(present) < len(records), at
        else:
            assert len(present) == len(records), at
        assert {v is None for v in present} == (
            {True, False} if field.nullable else {False}
        ), at
        if field.kind == "map" and field.keys is not None:
            _seen(field.keys, [v for v in present if v is not None], at)
        if (
            field.kind == "list"
            and field.items is not None
            and field.items.kind == "map"
            and field.items.keys is not None
        ):
            _seen(field.items.keys, [item for v in present for item in v], at)


def test_every_declared_osint_key_is_seen_and_every_nullable_one_is_seen_both_ways():
    # A declaration that misses a key, or calls a key never empty when a rare branch leaves it None or out, would fail
    # a live lookup, so every declared key is seen, an optional one also absent, and a nullable one also None.
    from knight import parsers

    results = _osint_fixture_results() + _osint_extra_results()
    for name, parsed in results:
        parsers.check_facts(name, parsed)
    for name in OSINT_NAMES:
        entry = parsers.REGISTRY[name]
        facts = [f for n, parsed in results if n == name for f in parsed["facts"]]
        assert sorted({f["kind"] for f in facts}) == sorted(entry.facts), name
        for kind, keys in entry.facts.items():
            _seen(keys, [f for f in facts if f["kind"] == kind], f"{name} {kind}")
        assert all(
            sorted(parsed["counts"]) == sorted(entry.counts)
            for n, parsed in results
            if n == name
        ), name


def _good_crtsh():
    return _osint_call(
        "crtsh_json_v1", _osint_fixture("crtsh_example.json"), "example.com"
    )


def _good_rdap():
    return _osint_call(
        "rdap_json_v1",
        _osint_fixture("rdap_domain_example.json"),
        "example.com",
        "domain",
    )


def _good_mail():
    return _osint_call(
        "mail_posture_v1",
        None,
        "example.com",
        selectors=MAIL_SELECTORS,
        answered=_dns_answers(),
    )


def test_check_facts_refuses_an_undeclared_missing_or_miskinded_field_and_an_undeclared_count(
    monkeypatch,
):
    import copy

    from knight import parsers

    def refused(name, parsed, text):
        with pytest.raises(parsers.FieldError, match=text):
            parsers.check_facts(name, parsed)

    good = _good_crtsh()
    parsers.check_facts("crtsh_json_v1", good)
    bad = copy.deepcopy(good)
    bad["facts"][0]["banner"] = "nginx"
    refused(
        "crtsh_json_v1",
        bad,
        "crtsh_json_v1 fact 0 .*has a field no declaration names: 'banner'",
    )
    bad = copy.deepcopy(good)
    del bad["facts"][1]["issuers"]
    refused("crtsh_json_v1", bad, "fact 1 .*lacks its declared field 'issuers'")
    for key, value, text in (
        ("certificates", "2", "is not a whole number"),
        ("wildcard", 1, "is not true or false"),
        ("value", None, "is None"),
        ("issuers", "Let's Encrypt", "is not a list"),
        ("issuers", [7], "is not text"),
        ("issuers", ["x"] * 9, "of at most 8 items"),
    ):
        bad = copy.deepcopy(good)
        bad["facts"][0][key] = value
        refused("crtsh_json_v1", bad, text)
    # The counts hold exactly the declared keys, each a whole number, and truncated true or false.
    for counts, text in (
        (
            {**good["counts"], "banners": 0},
            "has a field no declaration names: 'banners'",
        ),
        (
            {k: v for k, v in good["counts"].items() if k != "names"},
            "lacks its declared field 'names'",
        ),
        ({**good["counts"], "names": True}, "is not a whole number"),
        ({**good["counts"], "names": 1.5}, "is not a whole number"),
        ({**good["counts"], "truncated": 0}, "is not true or false"),
        ([], "counts is not a mapping"),
    ):
        refused("crtsh_json_v1", {**good, "counts": counts}, text)
    # The result itself: exactly facts and counts, facts a list of plain mappings, and at most MAX_FACTS of them.
    for parsed, text in (
        ({**good, "people": {}}, "did not return exactly facts and counts"),
        ({"facts": good["facts"]}, "did not return exactly facts and counts"),
        ([good], "did not return exactly facts and counts"),
        ({**good, "facts": tuple(good["facts"])}, "facts is not a list"),
        ({**good, "facts": ["example.com"]}, "fact 0 is not a plain mapping"),
    ):
        refused("crtsh_json_v1", parsed, text)

    class Shaped(dict):
        pass

    refused(
        "crtsh_json_v1",
        {**good, "facts": [Shaped(good["facts"][0])]},
        "fact 0 is not a plain mapping",
    )
    # A dict subclass passes _check's isinstance test, so only the counts' own type check refuses it.
    refused(
        "crtsh_json_v1",
        {**good, "counts": Shaped(good["counts"])},
        "counts is not a mapping",
    )
    assert parsers.MAX_FACTS == parsers.osint_parse.MAX_NAMES + 100
    with monkeypatch.context() as m:
        m.setattr(parsers, "MAX_FACTS", 2)
        refused(
            "crtsh_json_v1",
            good,
            "crtsh_json_v1 returned 3 facts, more than the cap of 2",
        )
        m.setattr(parsers, "MAX_FACTS", 3)
        parsers.check_facts("crtsh_json_v1", good)
    # Nested declarations: a contact, the registrar and a person token are maps whose keys are declared too.
    rdap = _good_rdap()
    parsers.check_facts("rdap_json_v1", rdap)
    for path, value, text in (
        (
            ("registrar", "phone"),
            "5555550100",
            "has a field no declaration names: 'phone'",
        ),
        (
            ("contacts", 0, "email"),
            "jane.doe@example.com",
            "item 0 has a field no declaration names: 'email'",
        ),
        (
            ("contacts", 0, "people", 0, "value"),
            "Jane Doe",
            "has a field no declaration names: 'value'",
        ),
        (
            ("events", "renewal"),
            "2026-01-01",
            "has a field no declaration names: 'renewal'",
        ),
        (("dnssec_signed",), "yes", "is not true or false"),
        (("contacts", 0, "roles"), ["registrant", 7], "is not text"),
    ):
        bad = copy.deepcopy(rdap)
        where = bad["facts"][0]
        for step in path[:-1]:
            where = where[step]
        where[path[-1]] = value
        refused("rdap_json_v1", bad, text)
    # Optional keys may be left out, and only they: mail_posture's spf may go, its dkim may not.
    mail = _good_mail()
    parsers.check_facts("mail_posture_v1", mail)
    bad = copy.deepcopy(mail)
    del bad["facts"][0]["spf"]
    parsers.check_facts("mail_posture_v1", bad)
    del bad["facts"][0]["dkim"]
    refused("mail_posture_v1", bad, "lacks its declared field 'dkim'")
    # question is declared for mail_posture's name facts, and for no RDAP fact.
    names = [n for n, f in enumerate(mail["facts"]) if f["kind"] == "name"]
    bad = copy.deepcopy(mail)
    del bad["facts"][names[0]]["question"]
    refused("mail_posture_v1", bad, "lacks its declared field 'question'")
    bad = copy.deepcopy(rdap)
    bad["facts"][1]["question"] = "NS example.com"
    refused("rdap_json_v1", bad, "has a field no declaration names: 'question'")
    # dkim is an open map: any selector, at most 16, each word text.
    for dkim, text in (
        ({"s1": 7}, "is not text"),
        ({str(n): "present" for n in range(17)}, "of at most 16 keys"),
        ({"s" * 64: "present"}, "a key longer than 63 characters"),
        ({7: "present"}, "a key that is not text"),
        ([], "is not a mapping"),
    ):
        bad = copy.deepcopy(mail)
        bad["facts"][0]["dkim"] = dkim
        refused("mail_posture_v1", bad, text)


def test_check_facts_refuses_control_characters_over_cap_text_and_a_foreign_fact_kind():
    import copy

    from knight import parsers

    def refused(name, parsed, text):
        with pytest.raises(parsers.FieldError, match=text):
            parsers.check_facts(name, parsed)

    good = _good_crtsh()
    for value, text in (
        ("www.example.com‮", "control or override character"),
        ("www.example.com\x00", "control or override character"),
        ("a" * (parse.MAX_FIELD + 1), "longer than its cap"),
    ):
        bad = copy.deepcopy(good)
        bad["facts"][0]["value"] = value
        refused("crtsh_json_v1", bad, text)
        bad = copy.deepcopy(good)
        bad["facts"][0]["issuers"] = [value]
        refused("crtsh_json_v1", bad, text)
    # A kind another parser declares is foreign here, and so is one no parser declares or one that is not text.
    rdap = _good_rdap()
    for kind in ("registration", "host", "Name", 7, None):
        bad = copy.deepcopy(good)
        bad["facts"][0]["kind"] = kind
        refused("crtsh_json_v1", bad, "fact 0 has a kind no declaration names")
    bad = copy.deepcopy(good)
    bad["facts"].append(rdap["facts"][0])
    refused(
        "crtsh_json_v1", bad, "fact 3 has a kind no declaration names: 'registration'"
    )

    # Inside a fact, only plain JSON values: a subclass passes a declaration's kind check and still fails here.
    class Text(str):
        pass

    class Listed(list):
        pass

    class Shaped(dict):
        pass

    for path, wrap, text in (
        (
            ("registrar",),
            Shaped,
            "field 'registrar' holds a Shaped, which is not a JSON value",
        ),
        (
            ("nameservers",),
            Listed,
            "field 'nameservers' holds a Listed, which is not a JSON value",
        ),
        (
            ("contacts", 0, "people", 0, "category"),
            Text,
            "field 'contacts' holds a Text, which is not a JSON value",
        ),
    ):
        bad = copy.deepcopy(rdap)
        where = bad["facts"][0]
        for step in path[:-1]:
            where = where[step]
        where[path[-1]] = wrap(where[path[-1]])
        refused("rdap_json_v1", bad, text)
    # A dkim selector with a control character, and a person token or category over its cap, are refused too.
    mail = _good_mail()
    bad = copy.deepcopy(mail)
    bad["facts"][0]["dkim"] = {"s1\n": "present"}
    refused("mail_posture_v1", bad, "a key holding a control or override character")
    bad = copy.deepcopy(rdap)
    bad["facts"][0]["contacts"][0]["people"][0]["category"] = "c" * (
        parse.MAX_FIELD + 1
    )
    refused("rdap_json_v1", bad, "longer than its cap")
