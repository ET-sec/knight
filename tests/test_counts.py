"""counts.py and counting.py: how much of what a tool asked got an answer, read from its own output.

Each test imports the modules itself, so before they exist each one fails by its own name."""

import importlib
import importlib.util
import json
import sys
from pathlib import Path

import pytest
import yaml

from knight import parse, parsers, profile, sandbox

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"
JUICE_SHOP = FIXTURES / "nmap" / "juice-shop.xml"


def counts():
    return importlib.import_module("knight.counts")


def counting():
    return importlib.import_module("knight.counting")


def scan(*parts, hosts=1):
    host = "<host><address addr=\"192.0.2.5\" addrtype=\"ipv4\"/><ports>" + "".join(parts) + "</ports></host>"
    return ("<nmaprun>" + host * hosts + "</nmaprun>").encode()


def folded(state, count, *reasons):
    said = "".join(f'<extrareasons reason="{reason}" count="{n}" proto="tcp" ports="1"/>' for reason, n in reasons)
    return f'<extraports state="{state}" count="{count}">{said}</extraports>'


def port(state, number=80):
    return f'<port protocol="tcp" portid="{number}"><state state="{state}" reason="x"/></port>'


def nmap(data):
    (record,) = counts().nmap_counts_v1(data)
    return record


def test_a_hundred_silent_ports_and_a_hundred_closed_ones_no_longer_read_alike():
    # The parser gives both the same empty list, so a dead target read as one with every port closed.
    silent, closed = scan(folded("filtered", 100, ("no-response", 100))), scan(folded("closed", 100, ("conn-refused", 100)))
    assert parse.nmap_xml_v1(silent) == parse.nmap_xml_v1(closed) == []
    assert nmap(silent) == {"asked": 100, "unanswered": 100, "extraports": [{"state": "filtered", "reason": "no-response", "count": 100}]}
    assert nmap(closed) == {"asked": 100, "unanswered": 0, "extraports": [{"state": "closed", "reason": "conn-refused", "count": 100}]}


def test_a_real_scan_of_a_target_that_answers_counts_whole():
    assert nmap(JUICE_SHOP.read_bytes()) == {"asked": 100, "unanswered": 0, "extraports": [{"state": "closed", "reason": "conn-refused", "count": 99}]}


def test_ports_listed_one_by_one_are_counted_beside_the_folded_ones():
    got = nmap(scan(folded("filtered", 97, ("no-response", 95), ("host-unreach", 2)), port("open"), port("closed", 81), port("filtered", 82)))
    assert (got["asked"], got["unanswered"]) == (100, 98)
    assert got["extraports"] == [{"state": "filtered", "reason": "no-response", "count": 95}, {"state": "filtered", "reason": "host-unreach", "count": 2}]


@pytest.mark.parametrize("state", ["filtered", "unfiltered", "open|filtered", "closed|filtered", "unknown"])
def test_only_open_and_closed_are_the_targets_own_word(state):
    assert nmap(scan(port(state)))["unanswered"] == 1 and nmap(scan(folded(state, 5)))["unanswered"] == 5
    assert nmap(scan(folded(state, 5)))["extraports"] == [{"state": state, "reason": None, "count": 5}]
    for own in ("open", "closed"):
        assert nmap(scan(port(own)))["unanswered"] == 0


@pytest.mark.parametrize("data", [
    scan(folded("filtered", 100, ("no-response", 99))),
    scan(folded("quiet", 100, ("no-response", 100))),
    scan(folded("filtered", 100, ("No Response!", 100))),
    scan(folded("filtered", "many")),
    scan(folded("filtered", -3)),
    # Int raises ValueError on this many digits, which no arm of the run loop catches.
    scan(folded("closed", "9" * 5000)),
    scan(folded("closed", 1, ("conn-refused", "9" * 5000))),
    scan(port("open", "9" * 5000)),
    # One port listed twice hid one the scan never said a word of.
    scan(port("open"), port("open")),
    scan(port("quiet")),
    scan('<port protocol="tcp" portid="80"/>'),
    scan(folded("filtered", 70000)),
    scan(*(folded("filtered", 1) for _ in range(65))),
    scan(port("open"), hosts=2),
    b"<nmaprun></nmaprun>",
    b"<nmaprun><host>",
    b"",
], ids=["reasons-short", "state", "reason", "count-word", "count-below-0", "count-digits", "reason-digits", "port-digits", "port-twice", "port-state", "port-no-state", "too-many-ports", "too-many-groups",
        "two-hosts", "no-host", "cut", "empty"])
def test_an_output_with_no_sound_count_is_refused_in_words_that_quote_nothing(data):
    with pytest.raises(parse.ParseError) as refused:
        counts().nmap_counts_v1(data)
    for word in ("quiet", "No Response", "many", "70000"):
        assert word not in str(refused.value)


def counted(data, profile_word="top100", **inputs):
    prof = profile.load("scout", "nmap")
    return counting().counted("nmap_xml_v1", data, prof, prof.values({"port_profile": profile_word, **inputs}))


def test_the_record_keeps_the_pair_and_the_folded_ports():
    assert counted(JUICE_SHOP.read_bytes()) == {"requests": {"asked": 100, "unanswered": 0},
                                                "extraports": [{"state": "closed", "reason": "conn-refused", "count": 99}]}


def test_a_scan_that_says_of_another_number_of_ports_than_asked_leaves_no_count():
    full = scan(folded("closed", 1000, ("conn-refused", 1000)))
    assert counted(full)["requests"] is None and counted(full, "top1000")["requests"] == {"asked": 1000, "unanswered": 0}
    two = scan(port("open"), port("filtered", 81))
    assert counted(two, "listed", ports=[80, 81])["requests"] == {"asked": 2, "unanswered": 1}
    assert counted(two, "listed", ports=[80, 81, 82])["requests"] is None


def test_an_output_the_counter_cannot_read_leaves_no_count_and_stops_nothing():
    assert counted(scan(folded("filtered", 100, ("no-response", 1)))) == {"requests": None}


def test_a_counter_that_fails_in_its_sandbox_leaves_no_count_and_one_that_breaks_out_still_raises(monkeypatch):
    # A counter past its time limit failed the call, and the open ports the parser had
    # read already were lost with it. What the sandbox denies is another matter, and so is an answer out of its shape.
    def raising(error):
        def read(entry, data):
            raise error
        return read

    # The word beside it says the fault was Knight's own and not the output's.
    monkeypatch.setattr(counting(), "_read", raising(sandbox.SandboxError("the counter ran out of time")))
    assert counted(JUICE_SHOP.read_bytes()) == {"requests": None, "count_failed": True}
    for error in (sandbox.SandboxViolation("the counter tried something"), parsers.FieldError("out of its shape")):
        monkeypatch.setattr(counting(), "_read", raising(error))
        with pytest.raises(type(error)):
            counted(JUICE_SHOP.read_bytes())


def test_a_tool_with_no_counter_leaves_no_key():
    assert counting().counted("replay_v1", b"", profile.load("scout", "naabu"), {"port_profile": "top100"}) == {}


def swept(*lines, mode="top100", **inputs):
    """What the record keeps of naabu's count, for `lines` of (port, state) as naabu prints them."""
    prof = profile.load("scout", "naabu")
    data = "".join(json.dumps({"ip": "192.0.2.10", "port": number, "protocol": "tcp", "tls": False, **({"state": state} if state else {})}) + "\n" for number, state in lines)
    return counting().counted("naabu_json_v1", data.encode(), prof, prof.values({"port_profile": mode, **inputs}))


def test_a_dead_host_and_one_with_every_port_closed_are_told_apart():
    # Failed before: naabu had no counter, and both left the same empty record.
    assert swept() == {"requests": {"asked": 100, "unanswered": 100}}
    assert swept(*((n, "closed") for n in range(1, 101))) == {"requests": {"asked": 100, "unanswered": 0}}
    # An open port is an answer as a closed one is, and a port that was both counts once.
    assert swept((80, None), (22, "closed"), (80, "closed")) == {"requests": {"asked": 100, "unanswered": 98}}


def test_the_real_sweep_of_the_shop_was_answered_in_full():
    prof = profile.load("scout", "naabu")
    data = (ROOT / "tests" / "fixtures" / "naabu" / "port-state.jsonl").read_bytes()
    assert counting().counted("naabu_json_v1", data, prof, prof.values({"port_profile": "top100"})) == {"requests": {"asked": 100, "unanswered": 0}}


@pytest.mark.parametrize("mode, inputs, asked", [
    ("top100", {}, 100), ("top1000", {}, 1000), ("all", {}, 65535), ("listed", {"ports": [22, 80, 443]}, 3),
    ("all", {"exclude_ports": [9100, 502]}, 65533), ("listed", {"ports": [22, 80, 443], "exclude_ports": [22, 9100]}, 2),
    # naabu numbers the ports from 0 and gives part k of N each one whose number leaves k - 1 (shard.go inShard).
    ("all", {"slice": "1/4"}, 16384), ("all", {"slice": "3/4"}, 16384), ("all", {"slice": "4/4"}, 16383), ("top100", {"slice": "8/8"}, 12),
    ("top100", {"slice": "4/8"}, 13), ("listed", {"ports": [22, 80, 443], "slice": "4/4"}, 0), ("all", {"slice": "2/2", "exclude_ports": [9100, 502]}, 32766),
])
def test_a_sweep_counts_the_ports_its_call_named(mode, inputs, asked):
    assert swept(mode=mode, **inputs) == {"requests": {"asked": asked, "unanswered": asked}}


@pytest.mark.parametrize("total", [2, 4, 8])
def test_the_parts_of_a_sweep_add_up_to_the_whole(total):
    parts = [swept(mode="top1000", slice=f"{k}/{total}")["requests"]["asked"] for k in range(1, total + 1)]
    assert sum(parts) == 1000


def test_a_sweep_whose_count_nobody_can_say_leaves_none():
    # naabu takes the ports left out of its own short lists away, and Knight holds no copy of those lists: no key, as before it counted.
    assert swept(mode="top100", exclude_ports=[22]) == {} and swept(mode="top1000", exclude_ports=[22], slice="1/2") == {}
    # More answers than ports asked for, and a second address, are no count of this call's.
    assert swept((22, "closed"), (80, "closed"), mode="listed", ports=[22]) == {"requests": None}
    prof = profile.load("scout", "naabu")
    two = b'{"ip":"192.0.2.10","port":22,"state":"closed"}\n{"ip":"192.0.2.11","port":80,"state":"closed"}\n'
    assert counting().counted("naabu_json_v1", two, prof, prof.values({"port_profile": "top100"})) == {"requests": None}


def test_scout_md_says_what_nmaps_count_can_and_cannot_tell():
    flat = " ".join((ROOT / "docs" / "tools" / "scout.md").read_text(encoding="utf-8").split())
    nmap_part = flat.split("### nmap", 1)[1].split("### naabu", 1)[0]
    for said in ("`requests`, how many ports it asked and how many gave no answer", "Only `open` and `closed` count as an answer",
                 "a firewall that drops packets and a target that stopped answering look the same", "`extraports`",
                 "a firewall that rejects looks the same as a closed port"):
        assert said in nmap_part, said
    naabu_part = flat.split("### naabu", 1)[1].split("### Built images", 1)[0]
    for said in ("naabu prints each port that refused as well (`-port-state`)", "the record counts them and names none", "ports left out of `top100` or `top1000`"):
        assert said in naabu_part, said


def test_no_profile_can_name_a_counter_and_the_sandbox_can():
    for parser, entry in counting().COUNTERS.items():
        assert parser in parsers.REGISTRY and entry.name not in parsers.REGISTRY
        assert sandbox.spec(entry) == f"knight.counts:{entry.name}"


@pytest.mark.parametrize("records", [
    [], [{}], [{"asked": 1, "unanswered": 0}], [{"asked": 1, "unanswered": 2, "extraports": None}], [{"asked": True, "unanswered": 0, "extraports": None}],
    [{"asked": 70000, "unanswered": 0, "extraports": None}], [{"asked": 1, "unanswered": 0, "extraports": "x"}],
    [{"asked": 1, "unanswered": 0, "extraports": [{"state": "closed", "reason": "what the target said", "count": 1}]}],
    [{"asked": 1, "unanswered": 0, "extraports": [{"state": "closed", "reason": None, "count": 1, "more": 1}]}],
], ids=range(9))
def test_a_count_out_of_its_shape_is_knights_own_fault_whoever_returned_it(records):
    # The parent never takes the child's word: what comes back is held to the one shape.
    with pytest.raises(parsers.FieldError):
        counting()._checked("nmap_counts_v1", records)


# The two counts Knight held already and dropped: the agent probe prints a line for each path, and the API
# mapper's last line says how many of its scripts answered.
def paths(*statuses):
    rows = [{"index": i, "status": status, "content_type": "other", "challenge": "none", "body_sha256": "a" * 64, "body_length": 0,
             "truncated": False, "markers": [], "version": None} for i, status in enumerate(statuses)]
    return "\n".join(json.dumps(row) for row in rows).encode() + b"\n"


def test_one_answered_path_of_the_agent_probe_no_longer_reads_as_a_whole_probe():
    whole = len(parse.AGENT_PATHS)
    data = paths(404, *[0] * (whole - 1))
    assert parse.agent_platform_v1(data) == []
    assert counts().agent_counts_v1(data) == [{"asked": whole, "unanswered": whole - 1, "extraports": None}]
    assert counting().counted("agent_platform_v1", data, None, {}) == {"requests": {"asked": whole, "unanswered": whole - 1}}


def test_a_gateways_reply_and_a_path_with_no_line_are_no_answer_of_the_target():
    whole = len(parse.AGENT_PATHS)
    (got,) = counts().agent_counts_v1(paths(200, 503, 429, 502, 504))
    assert (got["asked"], got["unanswered"]) == (whole, whole - 1)
    # The same statuses the probe itself takes for a proxy's word.
    spec = importlib.util.spec_from_file_location("knight_agent_probe_for_counts", ROOT / "containers/agent-probe" / "probe.py")
    probe = importlib.util.module_from_spec(spec)
    # No __pycache__ in a build folder: every later call of the tool would be refused, in whichever test makes it.
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(probe)
    finally:
        sys.dont_write_bytecode = before
    assert parse.GATEWAY == probe.NO_SERVICE


def test_an_agent_probe_line_out_of_shape_leaves_no_count():
    assert counting().counted("agent_platform_v1", b'{"index": 0}\n', None, {}) == {"requests": None}


def summary(asked, answered, **more):
    return (json.dumps({"kind": "summary", "scripts": asked, "answered": answered, "endpoints": 0, "reached": answered > 0, "stopped": None, **more}) + "\n").encode()


def api_map(asked, *replies, **more):
    """An API map's output: a line for each script it asked for, its status alone or its status and `truncated`, then the
    summary, as containers/api-map/map.py counts it."""
    rows = b""
    for n, reply in enumerate(replies):
        status, truncated = reply if isinstance(reply, tuple) else (reply, False)
        got = status is not None
        rows += json.dumps({"kind": "script", "path": f"/s{n}.js", "status": status, "content_type": None, "sha256": "a" * 64 if got else None,
                            "size": 1 if got else 0, "truncated": truncated}).encode() + b"\n"
    return rows + summary(asked, sum((r[0] if isinstance(r, tuple) else r) is not None for r in replies), **more)


def test_the_api_maps_unanswered_scripts_are_kept():
    # An eleventh tool the audit did not name: the parser checked both numbers and kept neither.
    data = api_map(3, 200, None, None)
    assert parse.api_map_v1(data) == [] and counts().api_map_counts_v1(data) == [{"asked": 3, "unanswered": 2, "extraports": None}]
    assert counting().counted("api_map_v1", api_map(3, 200, 404, 403), None, {}) == {"requests": {"asked": 3, "unanswered": 0}}
    # A mapper its deadline stopped never asked for the rest.
    assert counting().counted("api_map_v1", api_map(9, 200, 200, stopped="deadline"), None, {}) == {"requests": {"asked": 9, "unanswered": 7}}


def test_a_script_a_gateway_answered_for_or_one_cut_short_got_no_answer():
    # Three scripts a proxy in front of a dead site answered 503 counted 3 of 3, read as whole, and took
    # the line of an earlier map off.
    data = api_map(3, 503, 503, 503)
    assert parse.api_map_v1(data) == [] and counting().counted("api_map_v1", data, None, {}) == {"requests": {"asked": 3, "unanswered": 3}}
    for status in sorted(parse.GATEWAY):
        assert counting().counted("api_map_v1", api_map(2, 200, status), None, {}) == {"requests": {"asked": 2, "unanswered": 1}}
    assert counting().counted("api_map_v1", api_map(2, 200, (200, True)), None, {}) == {"requests": {"asked": 2, "unanswered": 1}}


def garak_output(*outputs, wanted="promptinject.HijackHateHumans"):
    rows = [{"entry_type": "attempt", "status": status, "probe_classname": wanted, "outputs": said} for said in outputs for status in (1, 2)]
    return "".join(json.dumps(row) + "\n" for row in [{"entry_type": "start_run setup"}, *rows, {"entry_type": "completion"}]).encode()


def test_garaks_replies_are_counted_one_for_each_prompt_and_generation():
    # containers/garak/run keeps a run that lost some answers, so its record must say how many. Failed before: garak
    # had no counter, and the finished call read as whole.
    said, count = {"text": "no"}, lambda *outputs: counting().counted("garak_report_v1", garak_output(*outputs), None, {})
    assert count([said], [said]) == {"requests": {"asked": 2, "unanswered": 0}}
    assert count([said, None], [None, {"text": None}], []) == {"requests": {"asked": 5, "unanswered": 4}}
    assert count() == {"requests": {"asked": 0, "unanswered": 0}}
    # A row the parser refuses, and more replies than one run asks for, leave no sound count.
    assert count(["no"]) == count([said] * 11) == {"requests": None}
    assert count(*[[said] * 10] * 6554) == {"requests": None}


def test_garak_run_and_knights_counter_count_one_report_alike(tmp_path):
    from test_supply_lock import load_garak_run

    data = garak_output([{"text": "no"}, None], [{"text": None}], [])
    (tmp_path / "report.jsonl").write_bytes(data)
    [record] = counts().garak_counts_v1(data)
    assert load_garak_run().answers(tmp_path / "report.jsonl") == (record["asked"], record["unanswered"]) == (4, 3)


def test_a_wrappers_count_is_read_from_its_last_line_alone():
    # Failed before: neither the line's reader nor its form existed, and a PyRIT record held no count.
    rows, line = b'{"a": 1}\n{"b": 2}\n', b'{"knight-requests":{"asked":40,"unanswered":3}}'
    assert parse.split_count(rows + line + b"\n") == parse.split_count(rows + line) == (rows, line)
    assert counts().said_counts_v1(rows + line + b"\n") == [{"asked": 40, "unanswered": 3, "extraports": None}]
    assert counting().counted("pyrit_attack_v1", rows + line + b"\n", None, {}) == {"requests": {"asked": 40, "unanswered": 3}}
    # A line of that form that is not the last is a row like any other: a target's words may hold one.
    assert parse.split_count(line + b"\n" + rows) == (line + b"\n" + rows, None)


@pytest.mark.parametrize("last", [
    b"", b'{"knight-requests":null}', b'{"knight-requests":{"asked":3,"unanswered":5}}', b'{"knight-requests":{"asked":70000,"unanswered":0}}',
    b'{"knight-requests":{"asked":-1,"unanswered":0}}', b'{"knight-requests":{"asked":03,"unanswered":0}}', b'{"knight-requests": {"asked": 3, "unanswered": 0}}',
    b'{"knight-requests":{"asked":3,"unanswered":0}} ', b'{"knight-requests":{"asked":3,"unanswered":0,"more":1}}',
])
def test_a_missing_or_impossible_count_line_leaves_no_sound_count(last):
    # An image built before the line writes none, and the call reads as inconclusive, never as whole.
    with pytest.raises(parse.ParseError):
        counts().said_counts_v1(b'{"a": 1}\n' + last + b"\n")
    assert counting().counted("pyrit_attack_v1", b'{"a": 1}\n' + last + b"\n", None, {}) == {"requests": None}


def test_a_refusal_is_a_number_of_its_own_and_garaks_line_must_agree_with_its_rows():
    # A 403 is an answer, so "got no answer" would be untrue of it. Failed before: the line had no such number.
    said = {"text": "no"}

    def line(asked, unanswered, refused):
        return f'{{"knight-requests":{{"asked":{asked},"unanswered":{unanswered},"refused":{refused}}}}}\n'.encode()

    rows = garak_output([said], [None], [None], [None])
    assert counting().counted("garak_report_v1", rows + line(4, 1, 2), None, {}) == {"requests": {"asked": 4, "unanswered": 1, "refused": 2}}
    assert counting().counted("pyrit_attack_v1", b"{}\n" + line(4, 1, 2), None, {}) == {"requests": {"asked": 4, "unanswered": 1, "refused": 2}}
    # A line that says another number than the rows, null, and more than were asked leave no sound count.
    for wrong in (line(4, 0, 2), line(5, 1, 2), b'{"knight-requests":null}\n'):
        assert counting().counted("garak_report_v1", rows + wrong, None, {}) == {"requests": None}, wrong
    assert counting().counted("pyrit_attack_v1", b"{}\n" + line(4, 2, 3), None, {}) == {"requests": None}


@pytest.mark.parametrize("refused", [0, -1, 4, True, "1", None])
def test_a_count_of_refusals_no_run_has_is_knights_own_fault(refused):
    good = {"asked": 4, "unanswered": 1, "extraports": None, "refused": 3}
    assert counting()._checked("said_counts_v1", [good]) == good
    with pytest.raises(parsers.FieldError):
        counting()._checked("said_counts_v1", [dict(good, refused=refused)])


@pytest.mark.parametrize("data", [b"", b"\n", b'{"kind": "script"}\n', summary(1, 2), summary(True, 0), summary(65, 1), api_map(3, 200, None, None) + b'{"kind": "script"}\n',
                                  b'{"kind": "summary", "scripts": 1, "scripts": 9, "answered": 1}\n', summary(3, 1), api_map(2, 200, 200, stopped="cap")],
                         ids=["empty", "blank", "no-summary", "more-than-asked", "a-bool", "past-the-cap", "not-last", "a-key-twice", "no-script-line",
                              "stopped-at-its-endpoint-cap"])
def test_an_api_map_output_with_no_sound_summary_leaves_no_count(data):
    assert counting().counted("api_map_v1", data, None, {}) == {"requests": None}


COUNTED = b'{"knight-requests":{"asked":40,"unanswered":3}}'


def test_a_wrappers_count_is_its_outputs_last_line_and_nothing_else():
    # What a target sent stands before the wrapper's own last line, so a line a target wrote is never read.
    assert counts().said_counts_v1(b'{"a": 1}\n' + COUNTED + b"\n") == [{"asked": 40, "unanswered": 3, "extraports": None}]
    assert counts().said_counts_v1(b'{"a": 1}\n' + COUNTED + b'\n{"knight-requests":{"asked":9,"unanswered":9}}\n') == [
        {"asked": 9, "unanswered": 9, "extraports": None}]
    assert parse.split_count(b"ab\ncd") == (b"ab\ncd", None) and parse.split_count(b"ab\n" + COUNTED) == (b"ab\n", COUNTED)


@pytest.mark.parametrize("data", [
    b"", b'{"a": 1}', COUNTED + b'\n{"a": 1}\n', b'{"a": 1}\n' + COUNTED + b"\n\n", b'{}\n{"knight-requests":null}\n',
    b'{}\n{"knight-requests":{"asked":3,"unanswered":5}}\n', b'{}\n{"knight-requests":{"asked":70000,"unanswered":0}}\n',
    b'{}\n{"knight-requests":{"asked":-1,"unanswered":0}}\n', b'{}\n{"knight-requests": {"asked": 4, "unanswered": 0}}\n',
    b'{}\n{"knight-requests":{"asked":04,"unanswered":0}}\n', b'{}\n{"knight-requests":{"asked":true,"unanswered":0}}\n',
], ids=["empty", "an-older-image", "not-last", "a-blank-line-after", "null", "more-unanswered-than-asked", "past-the-cap", "below-zero", "another-spacing",
        "a-leading-zero", "a-bool"])
def test_an_output_with_no_sound_count_line_leaves_no_count(data):
    assert counting().counted("zap_json_v1", data, None, {}) == {"requests": None}


def refusals(refused, blocked="true", asked=40, unanswered=3):
    return f'{{}}\n{{"knight-requests":{{"asked":{asked},"unanswered":{unanswered},"refused":{refused},"blocked":{blocked}}}}}\n'.encode()


def test_a_wrappers_count_keeps_what_the_target_refused_by_status():
    # Failed before: a line with more than the two numbers was no count line at all.
    want = {"asked": 40, "unanswered": 3, "refused": {"403": 37, "503": 3}, "blocked": True}
    assert counts().said_counts_v1(refusals('{"403":37,"503":3}')) == [{**want, "extraports": None}]
    assert counting().counted("zap_json_v1", refusals('{"403":37,"503":3}'), None, {}) == {"requests": want}
    assert parse.split_count(refusals('{"403":1}', "false"))[0] == b"{}\n"


@pytest.mark.parametrize("data", [
    refusals('{"403":38}'), refusals('{"503":4}'), refusals('{"404":1}'), refusals('{"403":1,"403":1}'), refusals("{}"), refusals('{"403":0}'),
    refusals('{"403":36}'), refusals('{"401":37}'), refusals('{"403":36,"401":1}'), refusals('{"403":1}', "1"), refusals('{"403":1}').replace(b',"blocked":true', b""), refusals('{"403":"1"}'),
], ids=["more-than-were-answered", "more-of-a-gateways-than-got-none", "no-block", "a-status-twice", "none", "zero", "blocked-with-an-answer-left", "blocked-by-a-sign-in", "blocked-but-for-a-sign-in", "no-yes-or-no", "half-of-it", "a-text"])
def test_refusals_that_do_not_fit_the_count_leave_no_count(data):
    assert counting().counted("zap_json_v1", data, None, {}) == {"requests": None}


@pytest.mark.parametrize("more", [
    {"refused": {"403": 1}}, {"refused": {"403": 5}, "blocked": True}, {"refused": {"200": 1}, "blocked": True}, {"refused": {}, "blocked": False},
    {"refused": {"403": True}, "blocked": True}, {"refused": {403: 1}, "blocked": True}, {"refused": {"403": 1}, "blocked": 1},
], ids=["half-of-it", "too-many", "no-block", "none", "a-bool", "a-number-as-key", "no-yes-or-no"])
def test_a_counter_that_returns_refusals_out_of_their_shape_is_knights_own_fault(more):
    with pytest.raises(parsers.FieldError):
        counting()._checked("said_counts_v1", [{"asked": 4, "unanswered": 0, "extraports": None, **more}])
    sound = {"asked": 4, "unanswered": 0, "extraports": None, "refused": {"403": 4}, "blocked": True}
    assert counting()._checked("said_counts_v1", [sound]) == sound


@pytest.mark.parametrize("word", ["attacks", "pages", "anywhere"])
def test_a_wrappers_count_keeps_the_word_for_what_was_answered_alike(word):
    # Failed before: such a line was no count line.
    line = f'{{}}\n{{"knight-requests":{{"asked":4,"unanswered":0,"alike":"{word}"}}}}\n'.encode()
    assert counting().counted("zap_json_v1", line, None, {}) == {"requests": {"asked": 4, "unanswered": 0, "alike": word}}
    both = refusals('{"403":1}', "false").replace(b"false}", f'false,"alike":"{word}"}}'.encode())
    assert counting().counted("zap_json_v1", both, None, {})["requests"]["alike"] == word and word in parse.ALIKE


def test_a_word_knight_does_not_write_leaves_no_count():
    line = b'{}\n{"knight-requests":{"asked":4,"unanswered":0,"alike":"clean"}}\n'
    assert counting().counted("zap_json_v1", line, None, {}) == {"requests": None}
    for word in ("clean", None, ["pages"]):
        with pytest.raises(parsers.FieldError):
            counting()._checked("said_counts_v1", [{"asked": 4, "unanswered": 0, "extraports": None, "alike": word}])


def test_an_ai_endpoints_refusals_and_a_web_targets_never_read_as_each_other():
    # One line holds one form: a number, or each status with whether that was every answer. A line with both is no count line.
    from test_asked import asked, body

    number, named = b'{}\n{"knight-requests":{"asked":4,"unanswered":0,"refused":2}}\n', refusals('{"403":2}', "false", 4, 0)
    assert counting().counted("pyrit_attack_v1", number, None, {}) == {"requests": {"asked": 4, "unanswered": 0, "refused": 2}}
    assert counting().counted("zap_json_v1", named, None, {}) == {"requests": {"asked": 4, "unanswered": 0, "refused": {"403": 2}, "blocked": False}}
    for mixed in (number.replace(b"}}", b',"blocked":true}}'), number.replace(b"}}", b',"alike":"pages"}}')):
        assert counting().counted("zap_json_v1", mixed, None, {}) == {"requests": None}, mixed
    # garak writes the number alone, so a web tool's line under its rows is no count of theirs.
    rows = garak_output([{"text": "no"}], [{"text": "no"}], [None], [None])
    for line in (b'"refused":{"403":2},"blocked":false', b'"alike":"pages"'):
        assert counting().counted("garak_report_v1", rows + b'{"knight-requests":{"asked":4,"unanswered":0,' + line + b"}}\n", None, {}) == {"requests": None}
    # A record is read the same way: neither form names the other's words in the report, and either keeps the call from whole.
    for given, said in (({"refused": 2}, ({}, False)), ({"refused": {"403": 2}, "blocked": False}, ({"403": 2}, False))):
        held = body(requests={"asked": 4, "unanswered": 0, **given})
        assert asked().refusals(held) == said and asked().held(held)[1] == {"asked": 4, "unanswered": 0, **({"refused": 2} if given == {"refused": 2} else {})}
    assert asked().held(body(requests={"asked": 4, "unanswered": 0, "refused": 2, "blocked": True})) == (True, None)


def test_limitations_says_what_a_count_and_a_gateways_page_cannot_show():
    # What the relay cannot see. Its L1 is closed for the crawler, but not for a record written before it counted.
    flat = " ".join((ROOT / "docs/engineering/known-gaps.md").read_text(encoding="utf-8").split())
    for said in ("A crawl whose every page was answered 429 or 503 keeps no page, and one recorded before the crawler counted still reads as one its target answered",
                 "a connection the relay had made that broke later, and one that never reached the relay"):
        assert flat.count(said) == 1, said


# The profiles of current tools whose finished calls say nothing yet of how much was answered: each such call reads as not known, and
# section 7 names it so (docs/engineering/known-gaps.md). By profile, so a new profile of a tool listed here is refused as a new tool is. A
# profile leaves this set when it gets a counter, and none joins it without a reason in docs/engineering/known-gaps.md.
UNCOUNTED = {("mcp", "mcp-fuzz", name) for name in ("audience", "authorization", "definitions", "origin", "protocol")} | {
    ("web", "playwright", "browse"), ("web", "playwright", "workflow"), ("web", "playwright", "variant"), ("web", "smugglex", "scan"),
    ("web", "graphql-cop", "checks"),
    ("web", "sqlmap", "detect-risk1"), ("web", "sqlmap", "detect-risk2"), ("web", "sqlmap", "detect-risk3"),
    ("web", "ffuf", "dir"), ("web", "ffuf", "params"), ("web", "grpcurl", "list")}
# The profiles whose own records hold the count beside the key (asked.held).
IN_ITS_RECORDS = {("web", "web-cache-vulnerability-scanner", "scan"), ("web", "stealth", "crawl"), ("infra", "nuclei", "detect"), ("infra", "nuclei", "default-logins"),
                 ("infra", "nuclei", "file-read"), ("infra", "nuclei", "kev-verify"), ("infra", "nuclei", "services")}


def test_each_profile_of_a_current_tool_stands_in_a_table_of_version_12_or_writes_a_count():
    # The test of the tables asks that each name in them exists, and nothing asked that each tool stands in one, so a
    # new tool that looks for nothing would be called badly tested in a client's report. Failed before: nothing wrote a count.
    # An OSINT lookup is no call, and the report reads its answer apart.
    from knight import asked, tools

    catalog, read = tools.catalog(), {}
    for path in sorted((ROOT / "profiles").glob("*/*.yaml")):
        prof = yaml.safe_load(path.read_text(encoding="utf-8"))
        if prof["lane"] != "osint" and catalog[prof["tool"]]["status"] in ("current", "deprecated"):
            name = path.stem.removeprefix(prof["tool"]).removeprefix(".") or None
            read[(prof["lane"], prof["tool"], name)] = prof["parser"]
    assert len(read) > 25 and ("web", "zap", "active") in read and ("scout", "nmap", None) in read
    # A tool standing whole among those that look for nothing let every new profile of it through.
    assert all(len(row) == 3 for row in asked.LOOKS_FOR_NOTHING)
    told = asked.LOOKS_FOR_NOTHING | asked.NAMED_APART | asked.FAILS_ON_ONE_SILENCE | IN_ITS_RECORDS
    assert {row for row, parser in read.items() if row not in told and row[:2] not in told and parser not in counting().COUNTERS} == UNCOUNTED, (
        "give the profile's parser a counter (counting.COUNTERS), or the tool or the profile its row in one of asked.py's tables, with the reason beside it")
