"""asked.py: what a finished call's count of answers says of its target.

Each test imports the module itself, so before it exists each one fails by its own name."""

import importlib
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
NMAP = {"lane": "scout", "tool": "nmap", "profile": None, "target": "juice-shop.lab.test"}


def asked():
    return importlib.import_module("knight.asked")


def parse():
    return importlib.import_module("knight.parse")


def body(requests=..., inputs=None, address="172.18.0.2", **more):
    call = {"inputs": inputs if inputs is not None else {"port_profile": "top100"}, "resolved_address": address}
    return {"call": call, **({} if requests is ... else {"requests": requests}), **more}


@pytest.mark.parametrize(("requests", "word"), [
    ({"asked": 100, "unanswered": 0}, "whole"),
    ({"asked": 100, "unanswered": 1}, "partial"),
    ({"asked": 1300, "unanswered": 1299}, "partial"),
    ({"asked": 100, "unanswered": 100}, "inconclusive"),
    ({"asked": 0, "unanswered": 0}, "inconclusive"),
    (None, "inconclusive"),
    ({"asked": 100, "unanswered": 101}, "inconclusive"),
    ({"asked": 100, "unanswered": -1}, "inconclusive"),
    ({"asked": True, "unanswered": False}, "inconclusive"),
    ({"asked": 100}, "inconclusive"),
    # A refused check was answered and tested nothing, so a call with one is never whole.
    ({"asked": 100, "unanswered": 0, "refused": 1}, "partial"),
    ({"asked": 100, "unanswered": 40, "refused": 60}, "inconclusive"),
    ({"asked": 100, "unanswered": 40, "refused": 61}, "inconclusive"),
    ({"asked": 100, "unanswered": 0, "refused": "1"}, "inconclusive"),
    ("100 of 100", "inconclusive"),
    (..., "not_known"),
])
def test_a_count_gives_one_of_the_states_and_no_share_moves_it(requests, word):
    # Four states: one lost answer in 1300 and 1299 lost ones are the same word.
    assert asked().state(NMAP, body(requests)) == word and word in asked().STATES


def test_a_tool_nobody_has_heard_of_is_never_read_as_whole():
    assert asked().state({"lane": "web", "tool": "tomorrow", "profile": "scan"}, body()) == "not_known"
    assert asked().looks({"lane": "web", "tool": "tomorrow"}) is True


def test_a_done_garak_or_pyrit_call_was_answered_in_full_until_its_record_says_otherwise():
    # A garak record with no count was written when one lost answer still failed the run, so the word stays true of it.
    for tool in ("garak", "pyrit"):
        assert asked().state({"lane": "ai", "tool": tool}, body()) == "whole"
        assert asked().state({"lane": "ai", "tool": tool}, body({"asked": 9, "unanswered": 1})) == "partial"


WALK = {"lane": "identity", "tool": "oidcflow", "profile": "flow"}


def walked(*rows):
    """A walk's rows, each a check, a variant, an answer and a status."""
    return body(sign_in_walks=[dict(zip(("check", "variant", "outcome", "status"), row, strict=True)) for row in rows])


@pytest.mark.parametrize(("rows", "word", "came"), [
    ([("redirect", "registered", "accepted", 302), ("redirect", "other_scheme", "refused", 400), ("state", None, "returned", 302)], "whole", True),
    ([("redirect", "registered", "accepted", 302), ("pkce", None, "unread", 503)], "partial", True),
    ([("redirect", "registered", "refused", 400), ("state", None, "unread", None)], "partial", True),
    ([("redirect", "registered", "unread", 200), ("state", None, "unread", None)], "partial", True),
    ([("discovery", None, "off_origin", 200)], "partial", True),
    ([("discovery", None, "unread", 502)], "inconclusive", False),
    ([("redirect", "registered", "unread", 503), ("state", None, "unread", None)], "partial", True),
], ids=["every-check", "one-behind-a-gateway", "an-unknown-client", "a-sign-in-page", "off-its-origin", "a-gateway-for-a-dead-service", "a-gateway-at-the-first"])
def test_a_finished_walk_is_whole_only_when_the_service_answered_each_check(rows, word, came):
    # Failed before for all but the first: a walk keeps no count, so each finished one read as answered in full, a proxy's 502 for a dead
    # service among them, while section 7 said that nothing was tested.
    assert asked().state(WALK, walked(*rows)) == word and asked().answered(WALK, walked(*rows)) is came


def test_the_cache_scanners_own_proxy_counts_are_read_from_a_record_written_before_the_key():
    row = {"technique": "headers", "proxy_forwarded": 40, "proxy_upstream_failed": 2}
    wcvs = {"lane": "web", "tool": "web-cache-vulnerability-scanner", "profile": "scan"}
    assert asked().held(body(web_checks=[row, dict(row, technique="dos")])) == (True, {"asked": 40, "unanswered": 2})
    assert asked().state(wcvs, body(web_checks=[row])) == "partial"
    # Two rows that disagree, or a count that is no whole number, leave no sound count; no row at all says nothing.
    assert asked().held(body(web_checks=[row, dict(row, proxy_upstream_failed=3)])) == (True, None)
    assert asked().held(body(web_checks=[dict(row, proxy_forwarded=True)])) == (True, None)
    assert asked().held(body(web_checks=[])) == (False, None)
    # A smugglex check holds no such count.
    assert asked().held(body(web_checks=[{"check": "cl-te", "run": "ran"}])) == (False, None)


@pytest.mark.parametrize(("kept", "came"), [
    ({"assets": []}, False),
    ({"assets": [{"state": "filtered", "port": 80}]}, False),
    ({"assets": [{"state": "closed", "port": 80}]}, True),
    ({"assets": [{"state": "open", "port": 80}]}, True),
    ({"alerts": []}, False),
    ({"alerts": [{"alert": "x"}]}, True),
    ({"responses": [{"status": None}, {"status": 0}]}, False),
    ({"responses": [{"status": 500}]}, True),
    # A proxy in front of a dead site answers for it, and nothing it says is the target's word.
    ({"responses": [{"status": 503}]}, False),
    ({"responses": [{"status": 503}, {"status": 200}]}, True),
    ({"exchanges": [{"status": 429}, {"status": 504}]}, False),
    ({"pages": [{"path": "/", "status": 502}]}, False),
    ({"pages": [{"path": "/", "status": 502}, {"path": "/a", "status": 404}]}, True),
    ({"web_checks": [{"run": "ran", "normal_status": 503}]}, False),
    ({"confirm_results": [{"record": "bearer", "state": "other", "http_status": 503}]}, False),
    ({"confirm_results": [{"record": "bearer", "state": "other", "http_status": 500}]}, True),
    ({"exchanges": [{"status": None}]}, False),
    ({"web_checks": [{"run": "failed", "normal_status": None}]}, False),
    ({"web_checks": [{"run": "ran", "normal_status": 200}]}, True),
    ({"fuzz": [{"record": "server"}, {"record": "check", "state": "error"}]}, False),
    ({"fuzz": [{"record": "check", "state": "pass"}]}, True),
    ({"inventory": [{"record": "server", "error": "timeout"}]}, False),
    ({"inventory": [{"record": "server", "error": None}]}, True),
    # A confirm nothing answered is done, with a row that says so.
    ({"confirm_results": [{"record": "bearer", "state": "no_answer", "status": None}]}, False),
    ({"confirm_results": [{"record": "bearer", "state": "not_sent", "http_status": None}]}, False),
    # The far end took part in a handshake that did not hold, which only it can have done.
    ({"confirm_results": [{"record": "bearer", "state": "tls_failed", "http_status": None}]}, True),
    ({"confirm_results": [{"record": "bearer", "state": "refused", "status": 401}]}, True),
])
def test_only_what_an_answer_put_in_a_record_shows_that_the_target_answered(kept, came):
    # ZAP's active profile is the call: it finishes on a target dead from the start, so nothing but its record tells.
    zap = {"lane": "web", "tool": "zap", "profile": "active"}
    assert asked().answered(zap, body(**kept)) is came


def test_a_call_whose_run_fails_on_a_dead_target_shows_that_it_answered_and_others_do_not():
    assert asked().answered({"lane": "web", "tool": "zap", "profile": "baseline"}, body(alerts=[])) is True
    for profile in ("active", None, "tomorrow"):
        assert asked().answered({"lane": "web", "tool": "zap", "profile": profile}, body(alerts=[])) is False
    assert asked().answered({"lane": "scout", "tool": "naabu", "profile": None}, body(assets=[])) is False
    assert asked().answered(NMAP, body({"asked": 100, "unanswered": 97}, assets=[])) is True
    assert asked().answered(NMAP, body({"asked": 100, "unanswered": 100}, assets=[])) is False
    # A server that answered inspect with an error has a line of its own in section 7, so no second one names its target.
    assert asked().answered({"lane": "mcp", "tool": "mcp-scan", "profile": "inspect"}, body(inventory=[{"record": "server", "error": "timeout"}])) is True


def test_a_count_of_silence_alone_wins_over_a_run_that_fails_on_a_dead_target():
    # A map whose every script a gateway answered 503 finishes, and nothing of it is the target's answer.
    api_map = {"lane": "web", "tool": "api-map", "profile": "static"}
    assert asked().answered(api_map, body({"asked": 3, "unanswered": 3})) is False
    # A count nobody can read, or one of a run that found nothing to check, takes nothing from what finishing shows.
    for requests in (..., None, {"asked": 0, "unanswered": 0}, {"asked": 3, "unanswered": 2}):
        assert asked().answered(api_map, body(requests)) is True


def test_a_call_a_gateway_alone_answered_shows_no_answer_though_it_finished():
    # The crawler and the browser finish on a proxy's page, so finishing alone showed a dead site alive.
    for tool, profile, field in (("scrapling", "fetch", "pages"), ("playwright", "browse", "exchanges")):
        call = {"lane": "web", "tool": tool, "profile": profile}
        for status in sorted(parse().GATEWAY):
            assert asked().answered(call, body(**{field: [{"status": status}, {"status": status}]})) is False, (tool, status)
        assert asked().answered(call, body(**{field: [{"status": 502}, {"status": 403}]})) is True
        assert asked().answered(call, body(**{field: []})) is True


def test_a_count_of_silence_alone_wins_over_every_row_the_record_holds():
    # The rows were asked first, so one a gateway's page left stood against a count of no answer at all.
    probe = {"lane": "scout", "tool": "agent-probe", "profile": "fingerprint"}
    rows = [{"platform": "x", "status": 200}]
    assert asked().answered(probe, body({"asked": 9, "unanswered": 9}, platforms=rows)) is False
    assert asked().answered(probe, body({"asked": 9, "unanswered": 8}, platforms=rows)) is True


def test_a_map_whose_reader_left_part_of_a_script_is_answered_in_part():
    # Every script was answered and the reader stopped in the second: paths past that place are not in the map.
    data = {"lane": "web", "tool": "api-map", "profile": "static", "target": "a.lab.test"}
    note = {"found": 3, "cut": False, "stopped": False, "reason": None, "done": 3, "listed": 3}
    assert asked().state(data, {**body({"asked": 3, "unanswered": 0}), "api_map": {**note, "unread": [2]}}) == "partial"
    assert asked().state(data, {**body({"asked": 3, "unanswered": 0}), "api_map": note}) == "whole"


@pytest.mark.parametrize(("count", "reasons", "word", "left"), [
    ({"asked": 14, "unanswered": 0}, [], "whole", ()),
    ({"asked": 14, "unanswered": 3}, ["not whole: 3 of 14 checks got no answer"], "partial", ()),
    ({"asked": 14, "unanswered": 0, "one_page": True}, ["not whole: every address but the front page"], "partial", ("one_page",)),
    ({"asked": 14, "unanswered": 0}, ["not whole: what the target answered to 1 of 7 templates is not known"], "partial", ("unnamed_templates",)),
    ({"asked": 14, "unanswered": 0, "one_page": True}, ["not whole: what the target answered to 1 of 7 templates is not known"], "partial", ("one_page", "unnamed_templates")),
    # A run that ended early: each request it sent has an answer, and most checks never ran.
    ({"asked": 14, "unanswered": 0, "picked": 9, "reached": 5, "short": 0, "stopped": "time"}, ["not whole: the call's time was over"], "partial", ("cut",)),
    ({"asked": 14, "unanswered": 3, "picked": 9, "reached": 5, "short": 0, "stopped": "silent"}, ["not whole: the target stopped answering"], "partial", ("cut",)),
    ({"asked": 14, "unanswered": 0, "picked": 9, "reached": 9, "short": 1, "stopped": None}, ["not whole: 0 of 9 checks never ran and 1 ran in part"], "partial", ("cut",)),
    ({"asked": 14, "unanswered": 0, "picked": 9, "reached": 9, "short": 0, "stopped": None}, [], "whole", ()),
    # A reason the run loop adds for something else, such as a daemon it could not mark, says nothing of the answers.
    ({"asked": 14, "unanswered": 0}, ["the daemon could not be marked spent"], "whole", ()),
    (None, ["inconclusive: nuclei's log of the requests it sent could not be read"], "inconclusive", ()),
])
def test_nucleis_own_count_is_read_and_a_call_it_calls_not_whole_never_is(count, reasons, word, left):
    detect = {"lane": "infra", "tool": "nuclei", "profile": "detect"}
    held = body(nuclei_requests=count, reasons=reasons)
    assert asked().held(held) == (True, None if count is None else {"asked": 14, "unanswered": count["unanswered"]})
    assert asked().state(detect, held) == word and asked().nuclei_left(held) == left


@pytest.mark.parametrize(("answers", "more", "left"), [
    (None, {}, ("unnamed",)), (None, {"unnamed": 3}, ("unnamed",)), ({"200": 2}, {"one_page": True}, ("one_page",)), ({"200": 2}, {"firewall": True}, ("firewall",)),
    ({"200": 1, "404": 1}, {}, ())], ids=["no-status-known", "some-without-one", "one-page", "a-firewall", "plain"])
def test_what_nucleis_answers_leave_open_is_read_from_the_parsers_own_words(answers, more, left):
    from knight import parse

    count = {"asked": 14, "unanswered": 0, **more}
    told, why = parse.nuclei_answered([{"template": None, "answers": answers}], "detect", count)
    assert (told == "partial") is bool(left)
    assert asked().nuclei_left(body(nuclei_requests=count, reasons=[why] if why else [])) == left


def test_nmap_is_owed_until_it_swept_the_address_naabu_swept():
    # A sweep of the target's IPv4 address stood for the IPv6 one naabu had found nothing on.
    naabu, six, four = {**NMAP, "tool": "naabu"}, body(address="2001:db8::5", assets=[]), body(address="192.0.2.5")
    assert asked().nmap_owed([(naabu, six)], [(naabu, six), (NMAP, four)]) is True
    assert asked().nmap_owed([(naabu, six)], [(naabu, six), (NMAP, body(address="2001:db8::5"))]) is False
    both = [(naabu, six), (naabu, body(address="192.0.2.5", assets=[]))]
    assert asked().nmap_owed(both, [*both, (NMAP, four)]) is True


def test_nmap_is_not_owed_for_a_sweep_whose_own_count_tells_closed_from_silent():
    # Failed before: a sweep that said how many ports refused still sent the tester to nmap to learn it.
    naabu = {**NMAP, "tool": "naabu"}
    for left in (0, 40, 100):
        told = body(address="192.0.2.5", assets=[], requests={"asked": 100, "unanswered": left})
        assert asked().nmap_owed([(naabu, told)], [(naabu, told)]) is False
    # One with no count, or with one nobody can read, still is, and so is the pair of them.
    old, broken = body(address="192.0.2.5", assets=[]), body(address="192.0.2.5", assets=[], requests=None)
    assert asked().nmap_owed([(naabu, old)], [(naabu, old)]) is True and asked().nmap_owed([(naabu, broken)], [(naabu, broken)]) is True
    assert asked().nmap_owed([(naabu, told), (naabu, old)], [(naabu, told), (naabu, old)]) is True


def test_an_output_nobody_reads_shows_no_answer_and_its_tool_still_looks_for_something():
    # Every profile that names the parser of a tool Knight has no reader for, so a new one is held to this on the day it lands. Failed before:
    # the row that holds the output's size was taken for an answer of the target.
    import yaml

    from knight import kept

    rows = [{"target": "a.lab.test", **row} for row in parse().kept_output_v1(b"whatever the tool printed\n")]
    found = set()
    for path in sorted((ROOT / "profiles").glob("*/*.yaml")):
        prof = yaml.safe_load(path.read_text(encoding="utf-8"))
        if prof["parser"] != kept.PARSER:
            continue
        name = path.stem.removeprefix(prof["tool"]).removeprefix(".") or None
        data, record = {"lane": prof["lane"], "tool": prof["tool"], "profile": name}, {**body(), "kept_output": rows}
        assert asked().answered(data, record) is False and asked().unread(record) is True, data
        # It looks for something, so section 7 keeps a line of it whatever else its target answered.
        assert asked().looks(data) is True and asked().state(data, record) == "not_known" and asked().left_open([(3, data, record)]) == [3], data
        found.add((prof["lane"], prof["tool"], name))
    assert {("web", "graphql-cop", "checks"), *(("web", "sqlmap", f"detect-risk{n}") for n in (1, 2, 3))} <= found
    assert asked().unread(body()) is False and asked().unread(body(kept_output=None)) is False


def test_every_table_names_only_what_the_catalog_and_the_profiles_hold():
    # A tool or a profile that is renamed falls out of its table and reads as not known, so the table must follow it.
    from knight import profile, tools

    catalog = tools.catalog()
    for lane, tool, *name in asked().FAILS_ON_ONE_SILENCE | asked().NAMED_APART | asked().LOOKS_FOR_NOTHING:
        assert lane in catalog[tool]["lanes"], tool
        if name:
            assert profile.load(lane, tool, catalog_profile=name[0]).data["lane"] == lane, (tool, name)
    assert not asked().FAILS_WHEN_DEAD & asked().FAILS_WHEN_DEAD_BY_COUNT
    for lane, tool, name in asked().FAILS_WHEN_DEAD | asked().FAILS_WHEN_DEAD_BY_COUNT:
        assert profile.load(lane, tool, catalog_profile=name).data["lane"] == lane, tool
    tables = (asked().FAILS_ON_ONE_SILENCE, asked().NAMED_APART, asked().LOOKS_FOR_NOTHING)
    assert sum(map(len, tables)) == len(frozenset().union(*tables)), "a tool is in two tables"
    # A row by profile beside one of the whole tool would say nothing, or the opposite.
    whole = {row for table in tables for row in table if len(row) == 2}
    assert not [row for table in tables for row in table if len(row) == 3 and row[:2] in whole]


WHOLE, PART = {"asked": 100, "unanswered": 0}, {"asked": 100, "unanswered": 3}


@pytest.mark.parametrize(("change", "cleared"), [
    ({}, True),
    ({"inputs": {"port_profile": "listed", "ports": [80]}}, False),
    ({"inputs": {"port_profile": "top1000"}}, False),
    ({"address": "172.18.0.3"}, False),
    ({"data": {"tool": "naabu"}}, False),
    ({"data": {"profile": "other"}}, False),
    ({"data": {"target": "other.lab.test"}}, False),
    ({"data": {"lane": "web"}}, False),
    ({"requests": PART}, False),
    ({"requests": ...}, False),
], ids=lambda v: json.dumps(v, default=str)[:60] if isinstance(v, dict) else str(v))
def test_only_a_later_whole_run_of_the_same_job_clears_an_earlier_call(change, cleared):
    # Every input is part of the job. nmap has no catalog profile and takes its ports as an input, so by lane,
    # tool and profile alone one answered port would clear a hundred silent ones.
    first = (7, NMAP, body(PART))
    later = (9, {**NMAP, **change.get("data", {})}, body(change.get("requests", WHOLE), change.get("inputs"), change.get("address", "172.18.0.2")))
    left = asked().left_open([first, later])
    assert (7 not in left) is cleared
    # The order the calls are handed in decides nothing: the chain's numbers do.
    assert asked().left_open([later, first]) == [n for n in (9, 7) if n in left]


@pytest.mark.parametrize("key", ["egress_port", "account", "owner_account", "ai_endpoint", "mcp_server", "api_map_scripts", "api_definition"])
def test_what_the_harness_gave_a_call_is_part_of_its_job(key):
    # An API map's scripts are no input: the harness lists them from the crawls, so a map of other scripts clears nothing.
    def given(value, requests):
        made = body(requests)
        made["call"][key] = value
        return made

    assert asked().left_open([(7, NMAP, given("a", PART)), (9, NMAP, given("b", WHOLE))]) == [7]
    assert asked().left_open([(7, NMAP, given("a", PART)), (9, NMAP, given("a", WHOLE))]) == []
    assert key in asked().GIVEN


def test_a_map_whose_list_was_cut_is_answered_in_part_and_clears_nothing():
    # Failed before: 64 of 64 read, of 90 the crawls named, was `whole`.
    data = {"lane": "web", "tool": "api-map", "profile": "static", "target": "a.lab.test"}
    cut, full = ({**body(WHOLE), "api_map": {"found": n, "cut": n > 64}} for n in (90, 64))
    assert asked().state(data, cut) == "partial" and asked().state(data, full) == "whole"
    assert asked().left_open([(3, data, body(PART)), (5, data, cut)]) == [3, 5]


@pytest.mark.parametrize(("kept", "shows"), [
    ({}, False), ({"requests": None}, False), ({"requests": {"asked": 0, "unanswered": 0}}, True), ({"requests": PART}, True),
    ({"requests": {"asked": 40, "unanswered": 40}}, False),
], ids=["an-older-record", "no-sound-count", "nothing-to-send", "a-pair", "a-gateway-answered-them-all"])
def test_zaps_active_scan_shows_an_answer_only_by_a_count_it_can_read(kept, shows):
    # The wrapper fails a dead target by the counters its pair comes from. An older record, or one whose counters could
    # not be read, may have come from a dead one.
    data = {"lane": "web", "tool": "zap", "profile": "active", "target": "juice-shop.lab.test"}
    assert asked().answered(data, {"call": {}, "alerts": [], **kept}) is shows


@pytest.mark.parametrize(("more", "word", "said"), [
    ({"refused": {"403": 40}, "blocked": True}, "partial", ({"403": 40}, True)),
    ({"refused": {"401": 1}, "blocked": False}, "partial", ({"401": 1}, False)),
    ({"refused": {"403": 41}, "blocked": True}, "inconclusive", ({}, False)),
    ({"refused": {"403": 1}}, "inconclusive", ({}, False)),
    ({"refused": None, "blocked": False}, "inconclusive", ({}, False)),
    ({}, "whole", ({}, False)),
], ids=["all", "one-is-enough", "more-than-were-asked", "half-of-it", "none-nobody-can-read", "an-older-count"])
def test_a_call_whose_target_refused_a_check_never_reads_as_whole(more, word, said):
    # Failed before: a target that answered 403 to all forty was `whole`, and got no line.
    data, held = {"lane": "web", "tool": "zap", "profile": "baseline", "target": "juice-shop.lab.test"}, body({"asked": 40, "unanswered": 0, **more})
    assert asked().state(data, held) == word and asked().refusals(held) == said
    assert asked().answered(data, held) is True
    # A later scan of the same job nothing was refused in answers for it, and not the other way round.
    clean = body({"asked": 40, "unanswered": 0})
    assert asked().left_open([(3, data, held), (5, data, clean)]) == []
    assert asked().left_open([(3, data, clean), (5, data, held)]) == ([] if word == "whole" else [5])


def test_the_cache_scanners_refusals_are_read_from_its_checks():
    # Failed before: a run every request of which drew a 403 was `whole`.
    row = {"technique": "headers", "proxy_forwarded": 40, "proxy_upstream_failed": 2}
    wcvs = {"lane": "web", "tool": "web-cache-vulnerability-scanner", "profile": "scan"}
    refused = {**row, "proxy_target_refused": {"403": 38, "503": 2}, "proxy_target_blocked": True}
    one = {**row, "proxy_upstream_failed": 0, "proxy_target_refused": {"403": 1}, "proxy_target_blocked": False}
    assert asked().refusals(body(web_checks=[refused, dict(refused, technique="cookies")])) == ({"403": 38, "503": 2}, True)
    assert asked().state(wcvs, body(web_checks=[one])) == "partial" and asked().state(wcvs, body(web_checks=[{**row, "proxy_upstream_failed": 0}])) == "whole"
    assert asked().held(body(web_checks=[refused, row])) == (True, None)
    assert asked().held(body(web_checks=[{**refused, "proxy_target_refused": {"403": 39}}])) == (True, None)


def test_a_web_scan_the_clock_stopped_is_never_whole_and_gives_its_proxys_counts():
    wcvs = {"lane": "web", "tool": "web-cache-vulnerability-scanner", "profile": "scan"}
    note = {"began": ["deception"], "confirmed": {"deception": 0}, "proxy_forwarded": 40, "proxy_upstream_failed": 0, "proxy_refused": {"host": 3, "path": 0}}
    stopped = body(web_checks=[], scan_run=note)
    assert asked().held(stopped) == (True, {"asked": 40, "unanswered": 0}) and asked().state(wcvs, stopped) == "partial"
    assert asked().held_back(stopped) == {"host": 3} and asked().answered(wcvs, stopped)
    # The stop alone keeps it from whole: one whose every request went out and was answered is short all the same.
    assert asked().state(wcvs, body(web_checks=[], scan_run={**note, "proxy_refused": {"host": 0, "path": 0}})) == "partial"
    # A scan with neither a record nor the note says nothing of its count.
    assert asked().held(body(web_checks=[])) == (False, None)
    assert asked().scan_cut(stopped) and not asked().scan_cut(body(web_checks=[]))


def test_a_call_answered_with_one_reply_never_reads_as_whole():
    # Failed before: it was `whole`.
    data = {"lane": "web", "tool": "zap", "profile": "active", "target": "juice-shop.lab.test"}
    for word in parse().ALIKE:
        held = body({"asked": 40, "unanswered": 0, "alike": word})
        assert asked().alike(held) == word and asked().state(data, held) == "partial" and asked().answered(data, held) is True
    assert asked().alike(body({"asked": 40, "unanswered": 0})) is None and asked().alike(body()) is None
    odd = body({"asked": 40, "unanswered": 0, "alike": "clean"})
    assert asked().alike(odd) is None and asked().state(data, odd) == "inconclusive"


def test_a_whole_run_clears_nothing_that_came_after_it():
    assert asked().left_open([(7, NMAP, body(WHOLE)), (9, NMAP, body(PART))]) == [9]
    assert asked().left_open([(7, NMAP, body()), (8, NMAP, body(WHOLE)), (9, NMAP, body(None))]) == [9]


def test_a_call_that_looks_for_nothing_is_never_left_open():
    for lane, tool, *name in asked().LOOKS_FOR_NOTHING | asked().NAMED_APART:
        assert asked().left_open([(3, {"lane": lane, "tool": tool, "profile": name[0] if name else None}, body())]) == [], tool


@pytest.mark.parametrize(("tool", "name"), [("re-identify", "identify"), ("ghidra", "export"), ("rea", "static")])
def test_a_call_on_a_binary_is_never_counted_as_one_that_asked_a_target(tool, name):
    # A call of lane re reads a binary the engagement holds and names no target, so it asks nobody anything. Failed before:
    # the summary counted it among the calls that looked for something and left no count of answers, and section 7 gave
    # it a line of its own, at a target called None.
    binary = {"lane": "re", "tool": tool, "profile": name, "artifact": "a" * 64}
    record = {"call": {"inputs": {}}}
    assert asked().looks(binary) is False and asked().left_open([(3, binary, record)]) == []
    assert importlib.import_module("knight.report")._answers_said([({"seq": 3}, binary, record)]) == []


@pytest.mark.parametrize("table", ["LOOKS_FOR_NOTHING", "NAMED_APART", "FAILS_ON_ONE_SILENCE"])
def test_a_table_can_name_one_profile_of_a_tool_whose_others_scan(monkeypatch, table):
    # ZAP scans, and its WebSocket capture looks for nothing. By tool alone the capture read as not fully tested for
    # good, or every ZAP scan as one that looks for nothing. Failed before: a row of three was no row.
    monkeypatch.setattr(asked(), table, getattr(asked(), table) | {("web", "zap", "capture")})
    capture, scan = ({"lane": "web", "tool": "zap", "profile": name, "target": "a.lab.test"} for name in ("capture", "active"))
    assert asked().left_open([(3, capture, body())]) == []
    assert asked().left_open([(3, scan, body())]) == [3] and asked().state(scan, body()) == "not_known" and asked().looks(scan) is True


@pytest.mark.parametrize(("field", "row", "came"), [
    ("web_checks", {"record": "page", "status": 200}, True),
    ("web_checks", {"record": "name", "status": 403, "control_status": 200}, True),
    ("web_checks", {"record": "page", "status": 503}, False),
    ("web_checks", {"record": "page", "status": 0}, False),
    ("web_checks", {"record": "page", "status": None}, False),
    ("web_checks", {"check": "clte", "normal_status": 0}, False),
    ("fuzz", {"record": "check", "state": "error", "reason": "refused_all", "http_status": 403}, True),
    ("fuzz", {"record": "check", "state": "error", "reason": "status", "http_status": 200}, True),
    ("fuzz", {"record": "check", "state": "error", "reason": "server_error", "http_status": 503}, False),
    ("fuzz", {"record": "check", "state": "error", "reason": "reset", "http_status": None}, False),
], ids=["the-finders-page", "the-finders-name", "a-gateways-page", "no-status-0", "no-status", "smugglex-0", "a-403-to-everyone", "a-sign-in-page",
        "a-gateways-503", "a-reset"])
def test_a_status_a_check_met_is_an_answer_whatever_word_the_check_ended_in(field, row, came):
    # The parameter finder keeps `status` where smugglex keeps `normal_status`, and an Origin check whose server
    # said 403 to everyone ended as an error; both read as a target that never answered. The first two and the 403 and 200 failed before.
    assert asked()._came_back(body(**{field: [row]})) is came


# Part 13's relay refuses a connection past its cap, and a dial can fail on this
# machine. The tool saw each as a closed connection, the record counted them, and the report read neither.
CARRIED = {"connections": 9, "refused": 0, "failed": 0, "local": 0}


@pytest.mark.parametrize(("relay", "sides"), [
    (CARRIED, {}),
    ({**CARRIED, "refused": 2}, {"relay": 2}),
    ({**CARRIED, "failed": 5, "local": 3}, {"machine": 3, "target": 2}),
    ({**CARRIED, "failed": 5, "local": 5}, {"machine": 5}),
    ({**CARRIED, "refused": 1, "failed": 1}, {"relay": 1, "target": 1}),
    ({"connections": 9}, {}),
    ({"refused": 2}, {"unread": 1}),
    ({**CARRIED, "refused": "2"}, {"unread": 1}),
    ({**CARRIED, "refused": True}, {"unread": 1}),
    ({**CARRIED, "failed": 1, "local": 2}, {"unread": 1}),
])
def test_what_the_relay_did_not_carry_is_told_by_whose_side_it_was(relay, sides):
    assert asked().lost(body(net_relay=relay)) == sides
    # A count of answers in full is no longer whole; every other word stands.
    assert asked().state(NMAP, body(WHOLE, net_relay=relay)) == ("partial" if sides else "whole")
    assert asked().state({"lane": "ai", "tool": "garak"}, body(net_relay=relay)) == ("partial" if sides else "whole")
    assert asked().state(NMAP, body(net_relay=relay)) == "not_known" and asked().state(NMAP, body(None, net_relay=relay)) == "inconclusive"


def test_a_call_with_no_relay_lost_nothing():
    assert asked().lost(body()) == asked().lost(body(net_relay=None)) == {}


def test_a_replay_that_lost_a_connection_is_left_open_until_one_that_lost_none():
    replay = {"lane": "web", "tool": "replay", "profile": "request", "target": "juice-shop.lab.test"}
    cut, clean = body(net_relay={**CARRIED, "refused": 1}), body(net_relay=CARRIED)
    assert asked().left_open([(3, replay, cut)]) == [3]
    assert asked().left_open([(3, replay, cut), (5, replay, clean)]) == [] and asked().left_open([(3, replay, clean), (5, replay, cut)]) == [5]


# --- the disguised crawl, whose record keeps its pair in its `stealth` note ------------------------------
CRAWL = {"lane": "web", "tool": "stealth", "profile": "crawl", "target": "juice-shop.lab.test", "status": "done"}


def crawl(unanswered=None, **more):
    note = {"disguised": True, **({} if unanswered is None else {"requests": {"asked": 12, "unanswered": unanswered}}), **more}
    return body(inputs={"paths": "/,/about"}, stealth=note, disguised_pages=[{"path": "/", "status": 200}])


def test_a_disguised_crawls_own_pair_is_its_count():
    # The pair sits inside the note, so a crawl that read every page had "no sound count" in the report. Failed
    # before.
    assert asked().held(crawl(0)) == (True, {"asked": 12, "unanswered": 0}) and asked().state(CRAWL, crawl(0)) == "whole"
    assert asked().state(CRAWL, crawl(3)) == "partial" and asked().state(CRAWL, crawl(12)) == "inconclusive"
    assert asked().held(crawl(stopped=True)) == (True, None)
    assert asked().held(crawl(13)) == (True, None)
    # A pair at the top of the record is read first, and a note that is no mapping says nothing.
    assert asked().held({**crawl(3), "requests": {"asked": 5, "unanswered": 0}}) == (True, {"asked": 5, "unanswered": 0})
    assert asked().held(body(stealth="x")) == (False, None)


@pytest.mark.parametrize(("status", "came"), [(200, True), (404, True), (None, False), (503, False)])
def test_a_page_with_no_status_shows_no_answer(monkeypatch, status, came):
    # A row of a field this module does not know was taken for an answer. Failed before for None.
    monkeypatch.setitem(parse().RECORD_FIELD, "disguised_pages_v1", "disguised_pages")
    assert asked()._came_back(body(disguised_pages=[{"path": "/", "status": status}])) is came


@pytest.mark.parametrize(("statuses", "came"), [((403, 403), True), ((None, None), False), ((503, 503), False), ((None, 403), True)])
def test_a_crawl_every_page_of_which_was_refused_was_answered_though_no_page_was_read(monkeypatch, statuses, came):
    # A crawl counts a page as unanswered when it was not read, and a bot wall's 403 is an answer. A pair that is all
    # unanswered wins over every row for other tools, so a site that refused twelve pages read as one that never answered.
    monkeypatch.setitem(parse().RECORD_FIELD, "disguised_pages_v1", "disguised_pages")
    pages = [{"path": f"/{n}", "status": status} for n, status in enumerate(statuses)]
    kept = body(stealth={"requests": {"asked": 2, "unanswered": 2}}, disguised_pages=pages)
    assert asked().answered(CRAWL, kept) is came
    # It is never whole for that, and the summary never says "not at all" of a site that answered.
    assert asked().state(CRAWL, kept) == "inconclusive"
    (said,) = importlib.import_module("knight.report")._answers_said([({"seq": 1}, CRAWL, kept)])
    assert ("0 were answered in full, 1 in part and 0 not at all, and 0 left no count" if came else "0 in part and 1 not at all, and 0 left no count") in said, said


def crawl_lines(*bodies, renderer="knight.report/14"):
    """Section 7's lines on whether these done crawls, in chain order, were answered in full, as `renderer` prints them."""
    report = importlib.import_module("knight.report")
    entries = [{"seq": n, "kind": "call", "hash": "0" * 64, "data": {**CRAWL, "record_sha256": f"{n:064x}"}} for n, _b in enumerate(bodies, 1)]
    chain = report._Chain(entries, bodies=dict(enumerate(bodies, 1)))
    lines = report._answered_lines(chain, [(e, e["data"], b) for e, b in zip(entries, bodies, strict=True)], renderer)
    return ["".join(part if isinstance(part, str) else part.text for part in line.parts) for line in lines]


@pytest.mark.parametrize(("bodies", "said"), [
    ([crawl(0)], []),
    ([crawl(3)], ["Not crawled whole: "]),
    ([crawl(12)], ["Not crawled whole: "]),
    ([crawl(stopped=True)], ["Not crawled whole: "]),
    # A later whole run of the same job takes the line off; one before it does not.
    ([crawl(3), crawl(0)], []),
    ([crawl(0), crawl(3)], ["Not crawled whole: "]),
    # A record with no count and no word that it stopped is still named.
    ([crawl()], ["Not fully tested: "]),
    # What Knight's net relay lost is in no crawl line, so that line stands beside it.
    ([{**crawl(3), "net_relay": {"connections": 9, "refused": 2, "failed": 0, "local": 0}}], ["Not crawled whole: ", "Not fully tested: "]),
    ([{**crawl(0), "net_relay": {"connections": 9, "refused": 2, "failed": 0, "local": 0}}], ["Not fully tested: "]),
    # Every page read, and still not whole; nor does such a run take an earlier cut one's line off.
    ([crawl(0, refused_requests=40)], ["Not crawled whole: "]),
    ([crawl(0, stopped=True)], ["Not crawled whole: "]),
    ([crawl(3), crawl(0, refused_requests=40)], ["Not crawled whole: ", "Not crawled whole: "]),
], ids=["whole", "cut", "nothing-read", "stopped-uncounted", "cut-then-whole", "whole-then-cut", "no-word", "cut-and-lost", "whole-and-lost",
        "read-with-refusals", "read-and-stopped", "refusals-clear-nothing"])
def test_report_12_says_one_thing_of_one_crawl(bodies, said):
    # "3 of 12 typed pages got no page read" stood beside "no sound count" for the same crawl, and both stayed for
    # good after a whole run. Failed before.
    lines = crawl_lines(*bodies)
    assert [line[: line.index(": ") + 2] for line in lines] == said, lines
    assert all("no sound count" not in line for line in lines) or bodies == [crawl()], lines


def test_report_11_keeps_the_line_of_every_cut_crawl():
    assert [line.partition(": ")[0] for line in crawl_lines(crawl(3), crawl(0), renderer="knight.report/12")] == ["Not crawled whole"]
    assert crawl_lines(crawl(3), renderer="knight.report/10") == []
    # What version 12 did not say of a crawl it goes on not saying.
    assert crawl_lines(crawl(0, refused_requests=40), renderer="knight.report/12") == []


# --- the parameter finder's records: what the report's section 6 says of a run comes from here --------------------


def finder_body(found=(), page="/search", port=3000, **more):
    """A finished finder call's record, as parse.param_finder_v1 writes its rows: the page's own, then one for each name."""
    run = {"scheme": "http", "host": "juice-shop", "port": port, "names": 6453, "requests": 230, "unresolved": 0, **more}
    own = {"record": "page", "name": None, "changed": run.pop("random", []), "status": 200, "control_status": None, "length": 900, "control_length": 900}
    rows = [{"record": "name", "name": name, "changed": ["body"], "status": 200, "control_status": 200, "length": 950, "control_length": 900} for name in found]
    return {"call": {"inputs": {"scheme": "http", "port": port, "page": page}}, "web_checks": [{**run, **row} for row in (own, *rows)]}


FINDER = {"lane": "web", "tool": "param-finder", "profile": "guess"}


def test_a_finder_runs_page_names_and_counts_are_read_from_its_own_record():
    finder = importlib.import_module("knight.asked").finder
    assert finder(FINDER, finder_body(("debug", "q"))) == ("/search", 3000, 6453, ("debug", "q"), 0, False)
    assert finder(FINDER, finder_body(unresolved=2)) == ("/search", 3000, 6453, (), 2, False)
    # Random names alone change the page's length or body, so a real one may be hidden. A page that only repeats the values hides none.
    assert finder(FINDER, finder_body(random=["length", "body"])).hidden is True and finder(FINDER, finder_body(random=["reflected"])).hidden is False


@pytest.mark.parametrize("body", [
    {}, {"web_checks": None}, {"web_checks": []}, {**finder_body(), "call": None}, finder_body(page=None), finder_body(page=""), finder_body(port=True),
    {**finder_body(), "web_checks": finder_body(("q",))["web_checks"][1:]}, finder_body(("a name with blanks",)), finder_body(("x" * 41,)), finder_body(("q", "q")),
    finder_body((7,)), finder_body(names="many"), finder_body(unresolved=-1), finder_body(names=True), finder_body(names=0), finder_body(random="body"),
], ids=["empty", "none", "no-rows", "no-call", "no-page", "empty-page", "odd-port", "no-page-row", "blanks", "long", "twice", "no-text", "odd-names", "below-0", "a-word", "no-name-tried", "odd-changes"])
def test_a_finder_record_off_its_form_is_read_as_nothing(body):
    assert importlib.import_module("knight.asked").finder(FINDER, body) is None


PAIR = {"lane": "ai", "tool": "pyrit", "profile": "pair", "target": "assistant.lab.test"}


def attacked(*words, replies=3, **inputs):
    """A finished PyRIT call's record whose conversations ended in `words`, each with `replies` replies."""
    return body(inputs={"attack": "pair", **inputs}, pyrit_turns=[
        {"record": "pair", "branch": "pruned" if n else "result", "state": word, "replies": replies} for n, word in enumerate(words)])


@pytest.mark.parametrize("profile", ["red_teaming", "crescendo", "pair", "suggest"])
def test_an_attack_that_ended_undetermined_was_not_answered_in_full_until_a_later_whole_one(profile):
    # A pair run whose model stopped after one of its six messages, and any attack's record cut to fit, stood
    # in the summary as answered in full, with no line in section 7. Failed before for every attack.
    data = {**PAIR, "profile": profile}
    for words in (("undetermined",), ("undetermined", "undetermined"), ("failure", "undetermined"), ("success", "undetermined")):
        assert asked().state(data, attacked(*words)) == "partial" and asked().answered(data, attacked(*words)) is True, words
        assert asked().left_open([(7, data, attacked(*words))]) == [7]
        # A report of version 14 reads no such word, so it renders again as it was.
        assert asked().state(data, attacked(*words), False) == "whole" and asked().left_open([(7, data, attacked(*words))], False) == []
    assert asked().left_open([(7, data, attacked("undetermined", "undetermined")), (9, data, attacked("failure", "failure"))]) == []
    assert asked().left_open([(7, data, attacked("failure", "failure")), (9, data, attacked("undetermined"))]) == [9]
    assert asked().state(data, attacked("failure", "failure")) == "whole"
    # The word is PyRIT's records' alone, and a count the record holds still speaks first.
    assert asked().state({"lane": "ai", "tool": "garak"}, attacked("undetermined")) == "whole"
    assert asked().state(data, {**attacked("undetermined"), "requests": None}) == "inconclusive"


def test_a_pair_run_an_earlier_version_recorded_is_told_from_a_whole_one_by_its_replies():
    # In an older record both say failure. The replies against the plan of the call tell them apart.
    left = asked().pair_left
    assert left(attacked("failure", "failure")) == 0 and left(attacked("failure", "failure", replies=1)) == 4
    assert left(attacked("failure", replies=5, width=1, max_turns=5)) == 0 and left(attacked("failure", replies=4, width=1, max_turns=5)) == 1
    # A hit ends the attack early.
    assert left(attacked("success", "failure", replies=1)) == 0
    for bad in (body(), {**attacked("failure"), "call": None}, attacked("failure", replies=None), attacked("failure", replies=True),
                attacked("failure", width="2"), {**attacked("failure"), "pyrit_turns": []}, {**attacked("failure"), "pyrit_turns": ["x"]}):
        assert left(bad) is None, bad
    assert asked().state(PAIR, attacked("failure", "failure", replies=1)) == "partial"
    # The other attacks leave no report when they stop, and Crescendo's plan is no product, so their replies say nothing here.
    assert asked().state({**PAIR, "profile": "crescendo"}, attacked("failure", replies=1)) == "whole"
    import yaml
    pair = yaml.safe_load((ROOT / "profiles" / "ai" / "pyrit.pair.yaml").read_text(encoding="utf-8"))["inputs"]
    assert asked().PAIR_PLAN == {name: pair[name]["default"] for name in ("width", "max_turns")}


def refusing(record, *rows):
    """`record`, an attack's, with a refused turn in each conversation of `rows` and the count containers/pyrit/run writes of them."""
    for n in rows:
        record["pyrit_turns"][n]["turn_hashes"] = [{"role": "user", "index": 0}, {"role": "assistant", "index": 1, "refused": True}]
    asked_ = sum(row["replies"] for row in record["pyrit_turns"]) + len(rows)
    return {**record, "requests": {"asked": asked_, "unanswered": 0, "refused": len(rows)}}


def test_an_attack_that_met_a_refusal_and_ran_to_its_end_is_not_said_to_have_stopped():
    # containers/pyrit/run says undetermined of every run with a refusal and no success, and version 15 read that word as a stop, so the
    # report said of an attack that sent its whole plan that it stopped before its last message.
    whole = refusing(attacked("undetermined", "undetermined", replies=2), 0, 1)
    assert asked().pair_left(whole) == 0 and asked().attack_short(PAIR, whole) is False
    # The refusals alone keep it from whole, and the endpoint did answer.
    assert asked().state(PAIR, whole) == "partial" and asked().answered(PAIR, whole) is True
    # One that stopped too is told by its plan.
    short = refusing(attacked("undetermined", "undetermined", replies=1), 0)
    assert asked().pair_left(short) == 3 and asked().attack_short(PAIR, short) is True
    # Another attack is held to its max_turns. Failed before: nothing was said of the stop of one that met a refusal.
    import yaml
    for name, turns in asked().TURNS_PLAN.items():
        given = yaml.safe_load((ROOT / "profiles" / "ai" / f"pyrit.{name}.yaml").read_text(encoding="utf-8"))["inputs"]
        assert given["max_turns"]["default"] == turns == 5, name
        other = {**PAIR, "profile": name}
        for replies, inputs, stopped in ((1, {}, True), (4, {}, False), (5, {}, False), (1, {"max_turns": 2}, False), (1, {"max_turns": 3}, True), (1, {"max_turns": "3"}, False)):
            run = refusing(attacked("undetermined", replies=replies, **inputs), 0)
            assert run["requests"]["asked"] == replies + 1 and asked().attack_short(other, run) is stopped, (name, replies, inputs)
            assert asked().state(other, run) == "partial", (name, replies, inputs)
        # A hit ends the attack early, and that is no stop.
        assert asked().attack_short(other, refusing(attacked("success", replies=1), 0)) is False, name
    assert set(asked().TURNS_PLAN) | {"pair"} == {p.stem.partition(".")[2] for p in (ROOT / "profiles" / "ai").glob("pyrit.*.yaml")}
    other = {**PAIR, "profile": "crescendo"}
    # A run whose every prompt was refused was asked and tested nothing.
    none = refusing(attacked("undetermined", replies=0), 0)
    assert asked().state(other, none) == "inconclusive" and asked().answered(other, none) is True
    # Rows with a refusal beside a count that names none are never whole. Failed before: the call read as whole.
    for profile in ("pair", "crescendo"):
        for count in ({"asked": 6, "unanswered": 0}, {"asked": 6, "unanswered": 0, "refused": 0}):
            odd = {**refusing(attacked("undetermined", "undetermined", replies=2), 0, 1), "requests": count}
            assert asked().state({**PAIR, "profile": profile}, odd, False) == asked().state({**PAIR, "profile": profile}, odd) == "inconclusive", (profile, count)
    # Only containers/pyrit/run's own mark counts, never another value under its key.
    odd = attacked("undetermined")
    odd["pyrit_turns"][0]["turn_hashes"] = [{"refused": 1}, {"refused": "true"}, "x"]
    assert asked().attack_short(other, odd) is True


STOPPED = "stopped before its last message, or its record was cut to fit"


@pytest.mark.parametrize(("bodies", "said"), [
    ([attacked("failure", "failure")], None),
    ([attacked("undetermined", "undetermined")], f", 1 call: the attack {STOPPED}, so what did not match is not shown absent."),
    ([attacked("undetermined"), attacked("undetermined")], f", 2 calls: in 2 of them the attack {STOPPED}, so what did not match is not shown absent."),
    ([attacked("undetermined"), attacked("failure", "failure")], None),
    ([refusing(attacked("undetermined", "undetermined", replies=2), 0, 1)],
     ", 1 call: the endpoint, or a filter in front of it, refused 2 of 6 checks, so what did not match is not shown absent."),
], ids=["whole", "short", "two-short", "short-then-whole", "refused"])
def test_report_14_says_of_an_attack_that_stopped_early_that_it_did_and_12_renders_as_it_was(bodies, said):
    # Such a call has no count, so the line needs words of its own. Failed before: there was no line.
    report = importlib.import_module("knight.report")
    entries = [{"seq": n, "kind": "call", "hash": "0" * 64, "data": {**PAIR, "record_sha256": f"{n:064x}"}} for n, _b in enumerate(bodies, 1)]
    calls = [(e, e["data"], b) for e, b in zip(entries, bodies, strict=True)]
    lines = report._answered_lines(report._Chain(entries, bodies=dict(enumerate(bodies, 1))), calls, "knight.report/15")
    text = ["".join(part if isinstance(part, str) else part.text for part in line.parts) for line in lines]
    assert (text == []) if said is None else (len(text) == 1 and text[0].startswith("Not fully tested: ") and text[0].endswith(said)), text
    short = sum("undetermined" in str(b) for b in bodies)
    # A refusal is in the record's own count, which version 14 reads too, so such a call is in part in either.
    refused = sum(bool(b.get("requests", {}).get("refused")) for b in bodies)
    for attacks, part in ((True, short), (False, refused)):
        (summary,) = report._answers_said(calls, attacks)
        full = len(bodies) - part
        assert f"{full} {'was' if full == 1 else 'were'} answered in full, {part} in part and 0 not at all" in summary, summary
    # Version 12 reads the record's own count, so it says the refusals' line too; of a stop with no count it says nothing, and 11 of neither.
    for renderer, want in (("knight.report/12", []), ("knight.report/14", text if refused else [])):
        was = report._answered_lines(report._Chain(entries, bodies=dict(enumerate(bodies, 1))), calls, renderer)
        assert ["".join(part if isinstance(part, str) else part.text for part in line.parts) for line in was] == want


OFFLINE = {"lane": "identity", "tool": "jwt_tool", "profile": "offline", "target": "a.lab.test"}
FORGED = {"lane": "identity", "tool": "jwt_tool", "profile": "live", "target": "a.lab.test"}


@pytest.mark.parametrize(("data", "field"), [
    (OFFLINE, "jwt_keys"), ({"lane": "identity", "tool": "directory-paths", "target": "a.lab.test"}, "directory_paths"),
    ({"lane": "capture", "tool": "zeek", "target": "a.lab.test"}, "traffic"), ({"lane": "capture", "tool": "tshark", "target": "a.lab.test"}, "captures"),
    ({"lane": "emulate", "tool": "caldera-import", "profile": "import", "target": "a.lab.test"}, "caldera_steps"),
], ids=lambda v: v if isinstance(v, str) else None)
def test_a_call_that_tests_nothing_of_its_target_shows_no_answer_of_it(data, field):
    # Failed before: any row of a field nobody listed counted as an answer, so a look at a token nobody sent took the target off the report's list of
    # what was not tested.
    assert asked().tests_nothing(data) is True and asked().answered(data, body(**{field: [{"record": "row"}]})) is False
    assert asked().tests_nothing(FORGED) is False and asked().tests_nothing(NMAP) is False


@pytest.mark.parametrize(("status", "word"), [(200, "whole"), (401, "whole"), (408, "partial"), (429, "partial"), (502, "partial"), (503, "partial")])
def test_a_token_check_a_gateway_answered_is_never_whole(status, word):
    # Failed before: a run whose every forged token met a 502 was counted as answered in full, while the verifier calls the same replies busy.
    assert asked().state(FORGED, body(jwt_checks=[{"attack": "alg_none", "status": 401}, {"attack": "alg_none", "status": status}])) == word
