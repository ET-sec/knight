"""The run loop's script list for the static API mapper (plan-adds-attack.md section 2).

The api-map static profile's only work list is script paths, and the harness builds it: the same-origin script paths
of every finished scrapling fetch of the engagement that the audit chain vouches for, for the call's target, port and
scheme. No operator and no model types a path: the profile has no input for one, and a caller's own harness field is
dropped before anything reads it. Each test here failed before the fix: no api-map profile and no script list.
"""

from __future__ import annotations

import hashlib
import inspect
import json
from dataclasses import replace
from pathlib import Path

import pytest

import conftest
import fakebackend
import sealed
from knight import advisor, audit, binding, guard, keystore, parse, parsers, profile, records, relaycall, run, tools
from opabin import needs_opa
from test_parse_api_map import browser_page, browser_request, browser_summary
from test_parse_api_map import output as map_output
from test_run import SCAN, docker, home, net_scope, verified  # noqa: F401 (fixtures)
from test_run_egress import allow

ENGAGEMENT = "lab-001"
TARGET = "juice-shop.lab.test"
MAP = {"engagement": ENGAGEMENT, "run_id": "m1", "lane": "web", "tool": "api-map", "profile": "static", "target": TARGET,
       "inputs": {"scheme": "http", "port": 3000}}
# The address the lab name has in this module, where the crawls below were read unless one says another.
AT = "172.18.0.2"


def page(path="/", *scripts):
    return {"target": TARGET, "path": path, "status": 200, "content_type": "text/html", "server": None, "powered_by": None,
            "location": None, "title": None, "forms": [], "scripts": list(scripts), "truncated": False,
            "basis": {"status": "observed"}}


def crawl(pages, run_id="c1", output=b"crawl", status="done", **over):
    """A finished crawl written as run.execute writes one: its evidence kept, its record written and named in the
    chain. `over` changes the recorded call."""
    sealed.key(ENGAGEMENT)
    inputs = {"scheme": over.pop("scheme", "http"), "port": over.get("egress_port", 3000), "max_pages": 50}
    call = {"engagement": ENGAGEMENT, "run_id": run_id, "lane": "web", "tool": "scrapling", "profile": "fetch",
            "target": TARGET, "egress_port": 3000, "inputs": inputs, "resolved_address": AT, **over}
    result = run.Result(status, call, evidence_sha256=run.store_evidence(ENGAGEMENT, output + run_id.encode()), pages=pages)
    return run.write_record(result, {})


def scripts(call=MAP, scheme="http", port=3000):
    return run.api_map_scripts(call, scheme, port)[0]


# The list.


def test_the_list_is_the_same_origin_script_paths_of_vouched_crawls_sorted_once_each(home):
    crawl([page("/", "/main.js", "runtime.js", "/main.js"), page("/shop/index.html", "js/cart.js?v=3", "../vendor.js")])
    crawl([page("/admin/", "/main.js", "/admin.js")], run_id="c2")
    assert scripts() == ["/admin.js", "/main.js", "/runtime.js", "/shop/js/cart.js?v=3", "/vendor.js"]


@pytest.mark.parametrize("script", [
    "http://juice-shop.lab.test:3000/main.js", "https://cdn.example.test/lib.js", "//cdn.example.test/lib.js",
    "/a b.js", "/a,b.js", "/café.js", "/x\\y.js", "/app.js;jsessionid={loot:url_secret}", "{loot:secret}/app.js",
    "/" + "a" * 256 + ".js", "javascript:void(0)", "data:text/javascript,alert(1)", "", "?v=1", "#top",
])
def test_a_script_that_is_not_a_plain_path_of_the_origin_is_never_listed(home, script):
    crawl([page("/", script, "/kept.js")])
    assert scripts() == ["/kept.js"]


@pytest.mark.parametrize("over", [{"target": "other.lab.test"}, {"egress_port": 8080}, {"scheme": "https"},
                                  {"tool": "zap", "profile": "baseline"}, {"lane": "scout"}])
def test_a_crawl_of_another_origin_tool_or_lane_gives_no_script(home, over):
    crawl([page("/", "/other.js")], **over)
    crawl([page("/", "/mine.js")], run_id="c2")
    assert scripts() == ["/mine.js"]


def test_a_failed_crawl_and_a_planted_record_give_no_script(home):
    crawl([page("/", "/mine.js")])
    crawl([page("/", "/failed.js")], run_id="c2", status="failed")
    planted = {"status": "done", "call": {"lane": "web", "tool": "scrapling", "profile": "fetch", "target": TARGET,
                                          "egress_port": 3000, "inputs": {"scheme": "http"}},
               "pages": [page("/", "/planted.js")]}
    sealed.write(records.run_dir(ENGAGEMENT, "c1") / "20990101T000000000000Z-scrapling-done.json", json.dumps(planted))
    assert scripts() == ["/mine.js"]


def test_a_crawl_record_changed_after_the_call_refuses_the_list(home):
    path = crawl([page("/", "/mine.js")])
    sealed.write(path, sealed.text(path).replace("/mine.js", "/evil.js"))
    with pytest.raises(profile.ProfileError, match="does not match the hash"):
        scripts()


def test_the_list_is_capped_and_an_engagement_with_no_crawl_has_none(home):
    sealed.key(ENGAGEMENT)
    assert scripts() == []
    crawl([page(f"/p{i}", *(f"/s{i}-{j}.js" for j in range(8))) for i in range(12)])
    got = scripts()
    assert len(got) == run.parse.MAX_API_SCRIPTS == 64 and got == sorted(got)


# The profile and the call.


def test_the_profile_is_recon_one_origin_and_takes_no_script_input():
    prof = profile.load("web", "api-map", catalog_profile="static")
    entry = tools.catalog()["api-map"]
    assert prof.tool_class == "recon" and entry["profiles"]["static"] == "recon" and "static" in entry["single_port"]
    assert (entry["origin"], entry["status"], entry["lanes"], entry["code"]) == ("in_house", "current", ["web"], "api-map/")
    assert sorted(prof.data["inputs"]) == ["port", "scheme"] and prof.data["parser"] == "api_map_v1"
    for argv in prof.data["argv_by_profile"].values():
        assert argv[argv.index("--scripts") + 1] == "{api_map.scripts}" and "--method" not in argv
    for own in ({"scripts": ["/evil.js"]}, {"scripts": "/evil.js"}, {"method": "POST"}, {"paths": "/x"}):
        with pytest.raises(profile.ProfileError):
            prof.values({"scheme": "http", "port": 3000, **own})
    assert "api_map_scripts" in run.HARNESS_ONLY


def test_a_call_runs_on_the_harnesss_list_and_a_callers_own_list_is_dropped(home, verified):
    crawl([page("/", "/main.js", "/vendor.js")])
    result = run.execute(dict(MAP, api_map_scripts=["/evil.js"]), verified[0], verified[2], dry_run=True)
    assert result.status == "dry_run", result.reasons
    assert result.argv[result.argv.index("--scripts") + 1] == "/main.js,/vendor.js"
    assert result.call["api_map_scripts"] == ["/main.js", "/vendor.js"] and "evil" not in json.dumps(result.argv)
    assert result.argv[:2] == ["api-map", "--address"] and "--rate" in result.argv


def test_a_call_that_brings_a_script_input_is_refused_before_the_gate(home, verified, monkeypatch):
    crawl([page("/", "/main.js")])
    monkeypatch.setattr(run.gate, "ask", lambda *a, **k: pytest.fail("the gate was asked"))
    call = dict(MAP, inputs={"scheme": "http", "port": 3000, "scripts": ["/evil.js"]})
    result = run.execute(call, verified[0], verified[2], dry_run=True)
    assert result.status == "refused" and result.failure_class == run.failure.POLICY, result.reasons


def test_a_call_with_no_vouched_crawl_of_its_origin_is_refused_before_the_gate(home, verified, monkeypatch):
    sealed.key(ENGAGEMENT)
    monkeypatch.setattr(run.gate, "ask", lambda *a, **k: pytest.fail("the gate was asked"))
    result = run.execute(dict(MAP), verified[0], verified[2], dry_run=True)
    assert result.status == "refused" and result.reasons == [run.NO_API_MAP_SCRIPTS]
    assert result.failure_class == run.failure.POLICY


def test_the_list_is_inside_the_argument_hash(home, verified):
    crawl([page("/", "/main.js")])
    one = run.execute(dict(MAP), verified[0], verified[2], dry_run=True)
    crawl([page("/", "/later.js")], run_id="c2")
    two = run.execute(dict(MAP), verified[0], verified[2], dry_run=True)
    assert one.call["args_sha256"] != two.call["args_sha256"]
    with pytest.raises(run.RunError, match="args_sha256"):
        run.execute(dict(MAP, args_sha256=one.call["args_sha256"]), verified[0], verified[2], dry_run=True)



MAP_READER_WORDS = ("an API map call reads its script or page list from the engagement's sealed evidence, and this run was given no "
                    "reader that holds lab-001's key; run it from knight run, which unlocks the key once before the first call")


def passphrase_custody(verified, monkeypatch) -> list[str]:
    """ENGAGEMENT's key under passphrase custody with one crawl of 96 script paths, the process holding no unwrapped
    key, and a terminal whose every passphrase prompt lands in the list this returns."""
    keystore.create(ENGAGEMENT, keystore.PassphraseCustody(lambda new: conftest.TEST_PASSPHRASE), scope=verified[0])
    crawl([page(f"/p{i}", *(f"/s{i}-{j}.js" for j in range(8))) for i in range(12)])
    records.forget()
    asked: list[str] = []
    monkeypatch.setattr(keystore, "passphrase_prompt", conftest.REAL_PASSPHRASE_PROMPT)
    monkeypatch.setattr(keystore.getpass, "getpass", lambda prompt: asked.append(prompt) or conftest.TEST_PASSPHRASE.decode())
    # A terminal is there to ask on, so a run that opened its own reader would reach getpass and show in `asked`.
    monkeypatch.setattr(keystore.sys.stdin, "isatty", lambda: True)
    return asked


def test_a_call_under_passphrase_custody_never_asks_inside_the_run(home, verified, monkeypatch):
    # Failed before its fix: the list builder opened its own reader, so under passphrase custody the run loop
    # asked for the passphrase in the middle of the run and then held the evidence key its command never asked for.
    asked = passphrase_custody(verified, monkeypatch)
    monkeypatch.setattr(run.gate, "ask", lambda *a, **k: pytest.fail("the gate was asked"))
    alone = run.execute(dict(MAP), verified[0], verified[2])
    assert alone.status == "refused" and alone.failure_class == run.failure.INFRA_FATAL, (alone.failure_class, alone.reasons)
    assert alone.reasons == [MAP_READER_WORDS] == [run.NO_MAP_READER.format(engagement=ENGAGEMENT)]
    assert asked == [] and not records.open(ENGAGEMENT).unlocked
    # Refused before the list was read: the call names no script and its record has no count.
    assert "api_map_scripts" not in alone.call and alone.record is not None
    # An unlocked reader for another engagement is no reader for this call.
    sealed.key("lab-002")
    other = records.open("lab-002").unlock()
    assert other.unlocked
    stranger = run.execute(dict(MAP), verified[0], verified[2], reader=other)
    assert stranger.status == "refused" and stranger.reasons == [MAP_READER_WORDS], stranger.reasons
    assert stranger.failure_class == run.failure.INFRA_FATAL and asked == [] and not records.open(ENGAGEMENT).unlocked


def test_the_command_unlocks_its_reader_once_for_a_batch_that_holds_an_api_map_call(home, verified, monkeypatch):
    # Failed before its fix: replay_reader gave None for a batch with no replay, so no api-map call had a reader.
    asked = passphrase_custody(verified, monkeypatch)
    crawling = {"engagement": ENGAGEMENT, "run_id": "c9", "lane": "web", "tool": "scrapling", "profile": "fetch", "target": TARGET,
                "inputs": {"scheme": "http", "port": 3000}}
    assert run.replay_reader([crawling], ENGAGEMENT) is None and asked == [] and not records.open(ENGAGEMENT).unlocked
    reader = run.replay_reader([crawling, dict(MAP)], ENGAGEMENT)
    assert reader is not None and reader.engagement == ENGAGEMENT and reader.unlocked and len(asked) == 1
    # The reader the command unlocked serves the list, and the run asks nothing more.
    noted: dict = {}
    call = dict(MAP)
    prof = profile.load("web", "api-map", catalog_profile="static")
    slots = run.api_map_slots(prof, call, {"scheme": "http"}, 3000, reader, noted)
    assert slots == {profile.API_MAP_SLOT: ",".join(call["api_map_scripts"])} and len(asked) == 1


def static_map(r) -> bytes:
    """The mapper's answer for the scripts on its command line: each fetched, and one path named by the first."""
    listed = r.argv[r.argv.index("--scripts") + 1].split(",")
    digest = hashlib.sha256(b"script").hexdigest()
    lines = [{"kind": "script", "path": path, "status": 200, "content_type": "text/javascript", "sha256": digest, "size": 6,
              "truncated": False} for path in listed]
    lines.insert(1, {"kind": "endpoint", "script": listed[0], "script_sha256": digest, "path": "/rest/products/search",
                     "method": "GET", "offset": 0})
    lines.append({"kind": "summary", "scripts": len(listed), "answered": len(listed), "endpoints": 1, "reached": True,
                  "stopped": None})
    return map_output(*lines)


@needs_opa
def test_a_call_given_the_commands_reader_passes_the_real_gate_and_its_record_counts_the_paths_found(home, verified, monkeypatch):
    # Failed before the fix: with a reader or without, the run opened its own; and the
    # record named the 64 paths asked for with nothing to say 96 were found.
    asked = passphrase_custody(verified, monkeypatch)
    reader = run.replay_reader([dict(MAP)], ENGAGEMENT)
    assert len(asked) == 1
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={TARGET: "172.18.0.2"}))
    fake.answers["api-map.static"] = static_map
    result = run.execute(dict(MAP), verified[0], verified[2], reader=reader)
    # The real gate reads the real catalog row, which is current, so the map runs once and its candidates are kept.
    assert result.status == "done", result.reasons
    assert [r.profile_id for r in fake.runs if r.profile_id == "api-map.static"] == ["api-map.static"] and len(asked) == 1
    assert [c["path_template"] for c in result.api_endpoints] == ["/rest/products/search"]
    (entry,) = [e for e in records.chain(ENGAGEMENT) if e.get("kind") == "call" and e["data"].get("tool") == "api-map"]
    body = reader.read_record(entry["data"])
    # The harness's note, and the summary of a map that ran: every one of the 64 scripts answered, none read in part.
    assert body["api_map"] == {"found": 96, "cut": True, "address": AT, "stopped": False, "reason": None, "done": 64,
                               "listed": 64}
    assert len(body["call"]["api_map_scripts"]) == 64
    assert len(asked) == 1


@needs_opa
@pytest.mark.parametrize("given", [{}, {"inputs": None}], ids=["no inputs", "null inputs"])
def test_a_map_called_with_no_inputs_is_recorded_as_any_other(home, verified, monkeypatch, given):
    # Its scheme and port have defaults. The mapper ran, and the call then raised with no record and no entry of its end.
    sealed.key(ENGAGEMENT)
    crawl([page("/", "/main.js")], egress_port=80)
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={TARGET: "172.18.0.2"}))
    fake.answers["api-map.static"] = static_map
    call = {k: v for k, v in MAP.items() if k != "inputs"} | given
    reader = run.replay_reader([dict(call)], ENGAGEMENT)  # as knight run unlocks it, once, before the first call
    result = run.execute(call, verified[0], verified[2], reader=reader)
    assert len(fake.runs) >= 1 and result.status == "done" and [c["path_template"] for c in result.api_endpoints] == ["/rest/products/search"], result.reasons
    assert [e["data"]["status"] for e in records.chain(ENGAGEMENT) if e.get("kind") == "call" and e["data"].get("tool") == "api-map"] == ["done"]


def test_the_advisor_menu_offers_the_static_map_and_never_the_browser_map():
    """The gate refuses the browser map while the catalog holds it back (proposed_profiles), so the menu leaves it out, and
    offers the static map with its port and scheme."""
    (item,) = [m for m in advisor.menu() if m["tool"] == "api-map"]
    assert (item["lane"], item["profile"], item["class"]) == ("web", "static", "recon")
    assert set(item["inputs"]) == {"port", "scheme"}


def test_the_slot_notes_how_many_paths_were_found_and_whether_the_cap_cut_the_list(home):
    # The read's first note, failed before its fix: nothing beside the list said how many paths the crawls named.
    prof = profile.load("web", "api-map", catalog_profile="static")
    crawl([page("/", "/a.js", "/b.js", "https://cdn.example.test/lib.js")])
    noted: dict = {}
    run.api_map_slots(prof, dict(MAP), {"scheme": "http"}, 3000, None, noted)
    assert noted == {"api_map": {"found": 2, "cut": False, "address": AT}}
    crawl([page(f"/p{i}", *(f"/s{i}-{j}.js" for j in range(8))) for i in range(8)], run_id="c2")
    call, noted = dict(MAP), {}
    run.api_map_slots(prof, call, {"scheme": "http"}, 3000, None, noted)
    assert noted == {"api_map": {"found": 66, "cut": True, "address": AT}} and len(call["api_map_scripts"]) == 64
    # The builder gives the count beside the list it cut.
    assert run.api_map_scripts(MAP, "http", 3000)[1] == 66
    # A profile with no script slot notes nothing and reads no record.
    other, noted = profile.load("web", "scrapling", catalog_profile="fetch"), {}
    assert run.api_map_slots(other, dict(MAP), {"scheme": "http"}, 3000, None, noted) == {} and noted == {}


# --- one pin for each mutant of run.py no test caught ----------------


def test_a_page_path_that_is_not_text_gives_no_script_and_stops_nothing(home):
    # run.py 3152, the first "or" made "and": a page path that is not text went on to startswith and raised.
    crawl([page("/", "/ok.js"), dict(page("/", "/never.js"), path=None), dict(page("/", "/never.js"), path=7)])
    assert scripts() == ["/ok.js"]


def test_an_empty_script_source_lists_no_script(home):
    # run.py 3153 deleted: an empty source resolved to the page's own path, which was then listed as a script.
    crawl([page("/shop/index.html", "", "/ok.js")])
    assert scripts() == ["/ok.js"]


def test_a_script_source_the_url_reader_refuses_lists_no_script_and_stops_nothing(home):
    # run.py 3157 deleted: a source urlsplit refuses (an unclosed IPv6 bracket) left its parts unset and raised.
    crawl([page("/", "http://[::1/x.js", "/ok.js")])
    assert scripts() == ["/ok.js"]


def test_the_list_builder_refuses_a_reader_of_another_engagement(home):
    # run.py 3183 deleted: the builder read through another engagement's reader; only the run loop's own check, before
    # the builder, refused it.
    crawl([page("/", "/ok.js")])
    sealed.key("lab-002")
    other = records.open("lab-002").unlock()
    with pytest.raises(profile.ProfileError, match="another engagement"):
        run.api_map_scripts(MAP, "http", 3000, reader=other)


def test_a_chain_entry_that_is_not_a_call_is_never_read_as_a_crawl(home, monkeypatch):
    # run.py 3189, the first "or" made "and": an entry of another kind whose data held a done crawl was read as one.
    crawl([page("/", "/mine.js")])
    crawl([page("/", "/other.js")], run_id="c2", status="failed")
    real = records.counted

    def counted(engagement, upto=None):
        head, entries = real(engagement, upto)
        failed = [e for e in entries if e.get("kind") == "call" and e["data"].get("status") == "failed"]
        planted = [{**e, "kind": "note", "data": {**e["data"], "status": "done"}} for e in failed]
        return head, [*entries, *planted]

    monkeypatch.setattr(records, "counted", counted)
    assert scripts() == ["/mine.js"]


@pytest.mark.parametrize(("recorded", "given"), [(3000.0, 3000), (1, True)])
def test_a_port_that_is_not_a_whole_number_on_either_side_matches_no_crawl(home, recorded, given):
    # run.py 3196, the first "or" made "and": a port that is not an int on one side went on to compare equal.
    crawl([page("/", "/other.js")], egress_port=recorded)
    assert scripts(port=given) == []


def test_a_crawl_whose_stored_evidence_is_missing_refuses_the_list(home):
    # run.py 3200 deleted: a crawl record was listed with no check that the evidence it cites is still stored.
    sealed.key(ENGAGEMENT)
    call = {"engagement": ENGAGEMENT, "run_id": "c1", "lane": "web", "tool": "scrapling", "profile": "fetch",
            "target": TARGET, "egress_port": 3000, "inputs": {"scheme": "http", "port": 3000, "max_pages": 50}}
    run.write_record(run.Result("done", call, evidence_sha256="0" * 64, pages=[page("/", "/mine.js")]), {})
    with pytest.raises(profile.ProfileError, match="is missing"):
        scripts()


def test_a_page_that_is_not_a_record_or_whose_scripts_are_not_a_list_gives_no_script(home):
    # run.py 3202, "and" made "or": a scripts field that is text was read one character at a time, and a page that is
    # not a record raised.
    crawl([page("/", "/ok.js"), dict(page("/shop/index.html"), scripts="app.js")])
    crawl([page("/", "/ok.js"), "/junk.js"], run_id="c2")
    assert scripts() == ["/ok.js"]


def _refused_record(verified, monkeypatch):
    """An api-map call on passphrase_custody's crawl of 96 paths, refused after its list is built: the result and its
    record, read from the chain."""
    passphrase_custody(verified, monkeypatch)
    reader = run.replay_reader([dict(MAP)], ENGAGEMENT)
    result = run.execute(dict(MAP), verified[0], verified[2], reader=reader)
    entries = [e for e in records.chain(ENGAGEMENT) if e.get("kind") == "call" and e["data"].get("tool") == "api-map"]
    assert len(entries) == 1, entries
    return result, reader.read_record(entries[0]["data"])


def test_a_call_the_binding_refuses_is_recorded_with_what_its_list_found(home, verified, docker, monkeypatch):
    # run.py 3600 deleted: a call whose exec hash could not be built was refused with no record, and so with no count of
    # the paths its list found.

    def refuse(bound):
        raise run.binding.BindingError("pinned: the binding refuses this call")

    monkeypatch.setattr(run.binding, "output_cap", refuse)
    result, body = _refused_record(verified, monkeypatch)
    assert result.status == "refused" and result.reasons == ["pinned: the binding refuses this call"] and docker.calls == []
    assert body["api_map"] == {"found": 96, "cut": True, "address": AT}


def test_a_call_a_control_refuses_is_recorded_with_what_its_list_found(home, verified, docker, monkeypatch):
    # run.py 3610 deleted: a call a change or control rule refused before the dry run returned had no record, and so no
    # count of the paths its list found.
    monkeypatch.setattr(run, "control_refusal", lambda *a, **k: "pinned: a control refuses this call")
    result, body = _refused_record(verified, monkeypatch)
    assert result.status == "refused" and result.reasons == ["pinned: a control refuses this call"] and docker.calls == []
    assert body["api_map"] == {"found": 96, "cut": True, "address": AT}


# run._hold_to_call once had no arm for the API map, so
# a candidate could name a script the harness never listed for the call, and it was filed. Each candidate's script is
# now held to the call's own list. Failed before: nothing was refused.
def test_a_candidate_of_a_script_the_call_did_not_list_refuses_the_output():
    def candidate(script):
        return {"method": "GET", "path_template": "/api/me", "template_truncated": False,
                "source": {"path": script, "sha256": "0" * 64}, "offset": 6, "via": "static",
                "basis": {"path_template": "inferred", "method": "inferred"}}

    def hold(found, call):
        # The parser's summary, as run.note_summary joins it, counts the list the call holds.
        noted = {"api_map": {"stopped": False, "reason": None, "done": 1, "listed": len(call.get("api_map_scripts") or [])}}
        run._hold_to_call("api_endpoints", found, call, None, {}, {}, {}, noted, {})

    listed = {"api_map_scripts": ["/static/app.js", "/static/vendor.js"]}
    hold([candidate("/static/app.js"), candidate("/static/vendor.js")], listed)
    for found, call in (([candidate("/static/app.js"), candidate("/static/other.js")], listed),
                        ([candidate("/static/app.js")], {}),
                        ([{**candidate("/static/app.js"), "source": "/static/app.js"}], listed)):
        with pytest.raises(parse.ParseError, match="names a script the harness did not list for the call"):
            hold(found, call)


# Through the run loop: the record Knight files keeps another script's candidate
# whole. An nmap call whose parser is the api map's stands in for an api-map call; the stand-in's script list is the two
# scripts its output names, set where the run loop sets an api-map call's, so the hold of that list (the test above) runs as it does for a real map, before the scrub. The test first
# stood the hold down, so a hold that lost the
# list would have refused every honest map and no test would have seen it. Failed before: the second template read
# /{loot:secret}/{}/orders in the record.
def test_the_run_loop_scrubs_an_api_map_output_by_script(home, verified, monkeypatch):
    lines = []
    for script, template in (("/static/upload.js", "/a&key=api/v1/users"), ("/static/app.js", "/api/v1/users/{}/orders")):
        digest = hashlib.sha256(script.encode()).hexdigest()
        lines += [{"kind": "script", "path": script, "status": 200, "content_type": "text/javascript", "sha256": digest,
                   "size": 1, "truncated": False},
                  {"kind": "endpoint", "script": script, "script_sha256": digest, "path": template, "method": None,
                   "offset": 0}]
    lines.append({"kind": "summary", "scripts": 2, "answered": 2, "endpoints": 2, "reached": True, "stopped": None})
    output = b"".join(json.dumps(line).encode() + b"\n" for line in lines)
    monkeypatch.setitem(parsers.REGISTRY, "nmap_xml_v1", parsers.REGISTRY["api_map_v1"])
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    def listed(prof, call, values, port, reader, noted):
        call["api_map_scripts"] = ["/static/upload.js", "/static/app.js"]
        return {}

    monkeypatch.setattr(run, "api_map_slots", listed)
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={TARGET: "172.18.0.2"}))
    fake.answers["nmap.service_scan"] = lambda r: output
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    assert [c["path_template"] for c in result.api_endpoints] == ["/a&key={loot:url_secret}", "/api/v1/users/{}/orders"]


# api-map's browser profile, built from containers/browser/, the one extra folder
# an in_house tool may name; and its page list from the same vouched crawls. Its calls were refused until the relay was
# wired into them, which W3b of 17B's relay wiring did (below). Each test failed before 6d: no browser profile, no page list.

BROWSER = dict(MAP, run_id="m2", profile="browser")


def pages(call=BROWSER, scheme="http", port=3000):
    return run.api_map_pages(call, scheme, port)[0]


def test_the_browser_profile_is_a_scan_class_browser_on_one_origin_built_from_browser_with_no_page_input():
    prof = profile.load("web", "api-map", catalog_profile="browser")
    entry = tools.catalog()["api-map"]
    assert prof.tool_class == "scan" and entry["profiles"] == {"static": "recon", "browser": "scan"}
    assert entry["single_port"] == ["static", "browser"] and entry["browser_profiles"] == ["browser"]
    assert (entry["origin"], entry["status"], entry["code"]) == ("in_house", "current", "api-map/")
    assert (prof.data["build"], prof.data["binary"], prof.data["seccomp"]) == ("browser", "/opt/knight/apimap.py", "browser")
    assert sorted(prof.data["inputs"]) == ["port", "scheme"] and prof.data["parser"] == "api_map_v1"
    for argv in prof.data["argv_by_profile"].values():
        assert argv[argv.index("--pages") + 1] == "{api_map.pages}" and "--scripts" not in argv and "--steps" not in argv
    for own in ({"pages": ["/admin"]}, {"pages": "/admin"}, {"steps": "[]"}, {"scripts": "/x.js"}):
        with pytest.raises(profile.ProfileError):
            prof.values({"scheme": "http", "port": 3000, **own})
    assert "api_map_pages" in run.HARNESS_ONLY
    assert run.maps_pages(prof) and not run.maps_scripts(prof) and run.maps_origin(prof)
    static = profile.load("web", "api-map", catalog_profile="static")
    assert run.maps_scripts(static) and not run.maps_pages(static) and run.maps_origin(static)
    # The exec hash binds the image built from containers/browser/, the folder the browse profile builds.
    image = binding.members("web", "api-map", "browser", {"scheme": "http", "port": 3000})["image"]
    assert image.startswith("build:browser@")
    assert image == binding.members("web", "playwright", "browse", {"scheme": "http", "port": 3000, "steps": [{"type": "open", "path": "/"}]})["image"]


def test_the_page_list_is_the_page_paths_of_vouched_crawls_sorted_once_each(home):
    crawl([page("/", "/main.js"), page("/shop/index.html"), page("/admin/")])
    crawl([page("/"), page("/search?q=1")], run_id="c2")
    # The path part alone: a crawled link's query is never handed on.
    assert pages() == ["/", "/admin/", "/search", "/shop/index.html"]


@pytest.mark.parametrize("path", [
    "//cdn.example.test/x", "http://juice-shop.lab.test:3000/", "/a b", "/café", "/x\\y", "/a b;jsessionid={loot:url_secret}",
    "{loot:secret}/", "/" + "a" * 256, "", "?v=1", "#top", None, 7,
])
def test_a_page_that_is_not_a_plain_path_of_the_origin_is_never_listed(home, path):
    crawl([page("/ok"), dict(page("/"), path=path)])
    assert pages() == ["/ok"]


def test_a_crawl_of_another_origin_gives_no_page_and_the_list_is_capped_and_counted(home):
    crawl([page("/elsewhere")], target="other.lab.test")
    crawl([page("/other-port")], run_id="c2", egress_port=8080)
    assert pages() == []
    crawl([page(f"/p{i:02}") for i in range(20)], run_id="c3")
    listed, found, dropped, queries, params = run.api_map_pages(BROWSER, "http", 3000)
    assert listed == [f"/p{i:02}" for i in range(16)] and found == 20 and dropped == queries == params == 0


# A crawled page whose path held a comma was dropped, since the comma joins the script list,
# which the page list, one JSON array, has no need of; and a page dropped for its shape was counted nowhere, so found
# was the kept paths alone, cut false, and the map read as whole. The comma is allowed now, and the pages dropped for
# their shape are counted, each once, in the note's `dropped`. Failed before: /news/1,2.html was not listed, and
# api_map_pages gave two values.
def test_a_page_path_may_hold_a_comma_and_the_pages_dropped_for_their_shape_are_counted(home):
    crawl([page("/news/1,2.html"), page("/list[1]"), page("/{loot:url_secret}"), page("/ok")])
    crawl([page("/list[1]")], run_id="c2")
    listed, found, dropped, queries, _params = run.api_map_pages(BROWSER, "http", 3000)
    assert listed == ["/news/1,2.html", "/ok"] and found == 2 and queries == 0
    assert dropped == 2, "the bracketed and the scrubbed path, each once"
    noted: dict = {}
    run.api_map_slots(profile.load("web", "api-map", catalog_profile="browser"), dict(BROWSER), {"scheme": "http", "port": 3000},
                      3000, None, noted)
    assert noted == {"api_map": {"found": 2, "cut": False, "dropped": 2, "address": AT}}
    # A script path still refuses the comma, which joins the script list on the command line.
    assert run.API_MAP_PAGE.fullmatch("/a,b") and not run.API_MAP_SCRIPT.fullmatch("/a,b.js")


# A crawled link can hold a one time token in its query (a password reset, an
# invite, a session link). api_map_pages handed the browser the path whole, so it opened the link a second time with
# scripts running and the token went into the call, the container's command line and the relay's capture. The path
# part alone is handed on now, once per path, and the note counts the crawled paths that lost their query. Failed
# before: the reset link was listed whole, with its token.
def test_a_crawled_reset_link_is_handed_on_without_its_query_and_the_cut_is_counted(home):
    token = "-".join(("once", "only", "reset", "value"))  # built, so no file holds a token literal
    crawl([page(f"/reset-password?token={token}"), page("/reset-password"), page("/invite?code=1,2#top"), page("/map?bbox=1,2"),
           page("/list?f[]=1"), page("/ok")])
    crawl([page(f"/reset-password?token={token}")], run_id="c2")
    listed, found, dropped, queries, _params = run.api_map_pages(BROWSER, "http", 3000)
    assert listed == ["/invite", "/list", "/map", "/ok", "/reset-password"] and found == 5 and dropped == 0
    assert queries == 4, "each crawled path that held a query, once"
    call = dict(BROWSER)
    noted: dict = {}
    slots = run.api_map_slots(profile.load("web", "api-map", catalog_profile="browser"), call, {"scheme": "http", "port": 3000},
                              3000, None, noted)
    assert token not in json.dumps(slots) and token not in json.dumps(call) and all("?" not in p for p in call["api_map_pages"])
    assert noted == {"api_map": {"found": 5, "cut": False, "queries_cut": 4, "address": AT}}


# A page path is cut at a ';' too, whose parameters (a jsessionid) can hold a session as a query can,
# and the cut is counted beside queries_cut (params_cut). Failed before: /app;jsessionid=... was dropped or listed whole,
# and api_map_pages gave four values.
def test_a_crawled_path_is_handed_on_without_its_semicolon_parameters_and_the_cut_is_counted(home):
    session = "-".join(("not", "a", "real", "session"))  # built, so no file holds a session literal
    crawl([page(f"/app;jsessionid={session}"), page(f"/cart;jsessionid={session}?step=2"), page("/ok")])
    listed, found, dropped, queries, params = run.api_map_pages(BROWSER, "http", 3000)
    assert listed == ["/app", "/cart", "/ok"] and found == 3 and dropped == 0 and queries == 1 and params == 2
    call, noted = dict(BROWSER), {}
    run.api_map_slots(profile.load("web", "api-map", catalog_profile="browser"), call, {"scheme": "http", "port": 3000},
                      3000, None, noted)
    assert session not in json.dumps(call) and noted == {"api_map": {"found": 3, "cut": False, "queries_cut": 1, "params_cut": 2, "address": AT}}


# The query and the ';' parameters were cut, since they can hold
# a one time token, while a token in a path segment was handed on whole, and the scrub (loot) rewrites a JSON Web Token
# and the vendor shapes it knows there, none of these. A page whose path holds a segment that is a one time value by its
# shape is dropped now and counted in `dropped`, the way a path the scrub rewrote is. A segment of
# 20 or more characters is a name only when every part between - _ . ~ is a word, a number or a short mix, so an
# ordinary slug is mapped and a long token is not, a dash inside it or none. A number, a word and a short id are no
# such value and stay. Each value here is made up, and built, so no file holds a token literal. Failed before: every
# tokened path was listed, and dropped was 0. Failed on 2217's first rule: both slugs were dropped. Failed on 2221's
# split rule: the dashed base64url token was listed, each of its parts short.
def test_a_crawled_page_whose_path_holds_a_one_time_value_in_a_segment_is_dropped_and_counted(home):
    uuid = "-".join(("3f2a9c1e", "7b4d", "4e8a", "9c21", "5d6e7f809a1b"))
    hexed = "9f86d081" + "884c7d65"
    mixed = "".join(("Ab3k", "Z9qL", "m2Xp", "7Rt5", "Vw8Y"))
    address = "alice" + "@" + "example.test"
    dashed = "-".join(("Xk9aQ3Lm", "7vR2Tz8pWq1", "Yb4"))  # base64url with a dash, every part under 20
    shouting = "".join(("QK7ZP3MX", "9TR2LW8V", "N4HY"))  # upper case letters and digits
    grouped = "-".join(("ab3d", "x9k", "m4p", "q8r", "z5w"))  # a key in groups, each a short mix
    tokened = [f"/reset/{uuid}", f"/invite/{hexed}-accept", f"/reset/{mixed}", f"/u/{address}", "/u/alice%40example.test/",
               f"/reset/{dashed}", f"/confirm/{hexed.upper()}", f"/verify/{shouting}", f"/activate/{grouped}"]
    kept = ["/item/42", "/order/2026-12-23", "/users/alice", "/v2/docs", "/x/ab12cd34", "/ok",
            "/blog/top-10-security-tips-for-2026", "/products/iphone-15-pro-max-256gb", "/blog/how-we-moved-to-k8s-in-2024"]
    crawl([page(path) for path in (*tokened, *kept)])
    crawl([page(f"/reset/{uuid}")], run_id="c2")
    listed, found, dropped, queries, params = run.api_map_pages(BROWSER, "http", 3000)
    assert listed == sorted(kept) and found == len(kept) and queries == params == 0
    assert dropped == len(tokened), "each crawled path with a one time value in a segment, once"
    call, noted = dict(BROWSER), {}
    run.api_map_slots(profile.load("web", "api-map", catalog_profile="browser"), call, {"scheme": "http", "port": 3000},
                      3000, None, noted)
    shown = json.dumps(call)
    assert not [value for value in (uuid, hexed, mixed, address, "alice%40", dashed, hexed.upper(), shouting, grouped)
                if value in shown]
    assert noted == {"api_map": {"found": len(kept), "cut": False, "dropped": len(tokened), "address": AT}}


# A crawl whose every page is left off for its shape lists no page, and the
# refusal told the operator to run the crawl, which had run. Failed before: the words named no page left off.
def test_a_crawl_whose_every_page_is_left_off_for_its_shape_is_refused_in_words_that_say_so(home):
    uuid = "-".join(("3f2a9c1e", "7b4d", "4e8a", "9c21", "5d6e7f809a1b"))
    crawl([page(f"/reset/{uuid}")])
    assert run.api_map_pages(BROWSER, "http", 3000)[:3] == ([], 0, 1)
    with pytest.raises(profile.ProfileError) as refused:
        run.api_map_slots(profile.load("web", "api-map", catalog_profile="browser"), dict(BROWSER), {"scheme": "http", "port": 3000},
                          3000, None, {})
    assert str(refused.value) == run.NO_API_MAP_PAGES and "every page it lists was left off for its shape" in str(refused.value)


# A's run-loop reds went red at b393e6e94 on S1's `loaded` key, before A was reached.
# This one asks A's wiring alone: note_summary writes past_wall beside the summary when the relay forwarded more than
# the mapper let through. Failed before: no past_wall (KeyError).
def test_note_summary_writes_past_wall_beside_the_summary():
    extra = {"api_map": {"found": 2, "cut": False}, "relay": {"counts": {"requests_forwarded": 4}}}
    summary = {"stopped": False, "reason": None, "done": 2, "listed": 2, "passed": 1}
    assert run.note_summary(extra, [], summary, "api_map_v1") == []
    assert extra["api_map"]["past_wall"] == 3 and extra["api_map"]["passed"] == 1


@pytest.fixture
def installed(monkeypatch):
    """The relay's image as installed (knight tools install's manifest row, which no test home holds), so a call
    reaches its page list."""
    monkeypatch.setattr(run, "relay_installed", lambda: True)


def test_a_browser_map_call_is_refused_before_the_gate_while_the_relays_image_is_not_installed(home, verified, docker, monkeypatch):
    """Before the gate, before any sealed record is read and before any docker command."""
    # The fake install holds every third-party folder's row, the relay's among them since W1a: this host has none.
    fakebackend.uninstalled("proxy")
    crawl([page("/"), page("/shop")])
    monkeypatch.setattr(run.gate, "ask", lambda *a, **k: pytest.fail("the gate was asked"))
    result = run.execute(dict(BROWSER, api_map_pages=["/evil"]), verified[0], verified[2], dry_run=True)
    assert result.status == "refused" and result.reasons == [run.RELAY_NOT_INSTALLED], result.reasons
    assert result.failure_class == run.failure.POLICY
    # No page list was read, and a caller's was dropped all the same.
    assert "api_map_pages" not in result.call and docker.calls == []


def test_a_browser_map_call_with_its_relay_installed_is_no_longer_refused_once_its_page_list_is_built(home, verified, installed):
    """A call past the first three refusals builds its page list and runs its dry run, refused no more."""
    crawl([page("/"), page("/shop")])
    result = run.execute(dict(BROWSER, api_map_pages=["/evil"]), verified[0], verified[2], dry_run=True)
    assert result.status == "dry_run", result.reasons
    # The harness built its own list first, and a caller's was dropped.
    assert result.call["api_map_pages"] == ["/", "/shop"]


def test_a_browser_map_call_with_no_vouched_crawl_is_refused_for_its_page_list(home, verified, installed, monkeypatch):
    sealed.key(ENGAGEMENT)
    monkeypatch.setattr(run.gate, "ask", lambda *a, **k: pytest.fail("the gate was asked"))
    result = run.execute(dict(BROWSER), verified[0], verified[2], dry_run=True)
    assert result.status == "refused" and result.reasons == [run.NO_API_MAP_PAGES]


def test_a_browser_map_call_needs_the_commands_reader_as_the_static_one_does(home, verified, installed, monkeypatch):
    asked = passphrase_custody(verified, monkeypatch)
    monkeypatch.setattr(run.gate, "ask", lambda *a, **k: pytest.fail("the gate was asked"))
    alone = run.execute(dict(BROWSER), verified[0], verified[2])
    assert alone.status == "refused" and alone.reasons == [MAP_READER_WORDS] and alone.failure_class == run.failure.INFRA_FATAL
    assert asked == [] and "api_map_pages" not in alone.call
    reader = run.replay_reader([dict(BROWSER)], ENGAGEMENT)
    assert reader is not None and reader.unlocked and len(asked) == 1
    # With the reader, the call builds its page list from the sealed crawls and goes on to the gate (W3b).
    monkeypatch.setattr(run.gate, "ask", lambda *a, **k: run.gate.Decision(False, ["stub gate says no"]))
    given = run.execute(dict(BROWSER), verified[0], verified[2], reader=reader)
    assert given.reasons == ["stub gate says no"] and given.call["api_map_pages"] and len(asked) == 1


# A browser map
# meets its fixed-words refusals in this order, the first three before the gate, before any sealed record is read and
# before any docker command: https, since the relay ends no TLS; the relay's image not installed; and then its page
# list, from the sealed crawl records. Failed before: every call was refused after its page list.
def test_a_browser_map_meets_its_refusals_in_order_before_the_gate_with_no_docker_command(home, net_scope, docker, monkeypatch):
    monkeypatch.setattr(run.gate, "ask", lambda *a, **k: pytest.fail("the gate was asked"))
    monkeypatch.setattr(run, "on_macos", lambda: True)
    # The fake install holds every third-party folder's row, the relay's among them since W1a: this host has none.
    fakebackend.uninstalled("proxy")
    scope, public = net_scope
    https = run.execute(dict(BROWSER, inputs={"scheme": "https", "port": 3000}), scope, public, dry_run=True)
    assert (https.reasons, https.failure_class) == ([run.RELAY_HTTPS], run.failure.POLICY)
    # A Mac no longer holds a knight-net call before the gate; there, as off a Mac, the daemon's own
    # word decides once it is asked after the gate (relay_held), and the image's refusal is next.
    assert run.execute(dict(BROWSER), scope, public, dry_run=True).reasons == [run.RELAY_NOT_INSTALLED]
    monkeypatch.setattr(run, "on_macos", lambda: False)
    assert run.execute(dict(BROWSER), scope, public, dry_run=True).reasons == [run.RELAY_NOT_INSTALLED]
    monkeypatch.setattr(run, "relay_installed", lambda: True)
    sealed.key(ENGAGEMENT)
    assert run.execute(dict(BROWSER), scope, public, dry_run=True).reasons == [run.NO_API_MAP_PAGES]
    assert docker.calls == []


def test_on_a_mac_a_browser_map_meets_the_images_refusal_before_the_gate_and_no_other_profile_meets_any(home, verified, monkeypatch):
    """A Mac holds no browser map before the gate any more; one whose image is not
    installed meets the image's refusal, and a call of another profile meets none of the relay's refusals."""
    monkeypatch.setattr(run.gate, "ask", lambda *a, **k: pytest.fail("the gate was asked"))
    monkeypatch.setattr(run, "on_macos", lambda: True)
    assert run.execute(dict(BROWSER), verified[0], verified[2], dry_run=True).reasons == [run.RELAY_NOT_INSTALLED]
    for prof in (profile.load("web", "api-map", catalog_profile="static"), profile.load("web", "scrapling", catalog_profile="fetch")):
        assert run.relay_refusal(prof, {"scheme": "https"}, "web", {"web_daemon": "knight-net"}) is None


def test_no_shipped_profile_maps_pages_behind_the_egress_proxy_so_its_knight_net_refusal_never_names_a_relay_call():
    """PROXY_KNIGHT_NET stays keyed on the egress proxy's trust file, which a relay call has none of; the
    browser map is the one profile that maps pages, and run.maps_pages reads it as profile.maps_pages does."""
    root = Path(__file__).resolve().parents[1] / "profiles"
    mapping = []
    for path in sorted(root.glob("*/*.yaml")):
        tool, _, named = path.stem.partition(".")
        prof = profile.load(path.parent.name, tool, catalog_profile=named or None)
        assert run.maps_pages(prof) is profile.maps_pages(prof), path.name
        if profile.maps_pages(prof):
            mapping.append(path.name)
            assert prof.proxy is None, path.name
    assert mapping == ["api-map.browser.yaml"]


def test_a_real_run_with_no_reader_meets_the_relays_refusal_before_the_reader_check_and_counts_it_as_policy(home, verified, monkeypatch):
    """The order holds on a real run, which the reader check is not skipped on, so
    a call with no reader and no relay image is refused as the image's, never as the reader's; and both of the relay's
    harness refusals count as policy refusals, the safe side, as the page list's refusal does. The one tested
    platform check is run.on_macos, which relay_held reads past the gate."""
    monkeypatch.setattr(run.gate, "ask", lambda *a, **k: pytest.fail("the gate was asked"))
    crawl([page("/"), page("/shop")])
    result = run.execute(dict(BROWSER), verified[0], verified[2])
    assert (result.status, result.reasons, result.failure_class) == ("refused", [run.RELAY_NOT_INSTALLED], run.failure.POLICY)
    entry = [e["data"] for e in records.chain(ENGAGEMENT) if e.get("kind") == "call" and e["data"].get("profile") == "browser"][-1]
    assert entry["failure_class"] == run.failure.POLICY and run.failure.counted(entry)
    assert not hasattr(run, "on_mac")


# W3b of 17B's relay wiring: the browser map behind its relay. Once a call is past
# its refusals, the run loop hands the backend a relay for the call's one address, port and name with the browser's
# fixed markers, puts the page list on the browser's command line, seals what the relay captured, keeps the relay's
# report in the run record and the call entry, and fails a call whose relay did not say it was done whole. Off macOS,
# a knight-net daemon is held on its own word. Each failed before W3b: every browser map past its refusals was refused
# once its page list was built (API_MAP_NO_RELAY).

RELAY_IMAGE = "knight-proxy:test"
CAPTURE = b'{"log":{"entries":[]}}'
RELAY_REPORT = relaycall.Report(refused={"read_only_refused:cookie": 2, "authority_refused": 1}, complete=True,
                                unstopped=False, counts=dict.fromkeys(relaycall.COUNTS, 1), capture=CAPTURE)
# The mapper's answer as it writes one (containers/browser/apimap.py Mapper.map): a line for each page the harness handed it, /p0
# and /p1 of the crawl behind_relay seals, then its requests, then its summary.
# The mapper let both page loads through (passed), as many as or more than its relay forwards in every test but the ones
# that say otherwise.
MAPPED = map_output(browser_page("/p0"), browser_page("/p1"), browser_request(page="/p0"),
                    browser_summary(pages=2, opened=2, passed=2, answered=1))


def behind_relay(verified, monkeypatch, report=RELAY_REPORT, mac=False, **fake_set):
    """A browser map call past its refusals, behind the fake backend, whose relay says `report` at its close; `fake_set`
    sets attributes of the fake (its daemon, rootless, userns). `mac` is the machine the call runs on, said here for every
    call: the fake's daemon is rootful unless told, which runs behind the relay off a Mac and never on one.
    Returns the fake and the command's reader."""
    monkeypatch.setattr(run, "on_macos", lambda: mac)
    crawl([page("/p0"), page("/p1")])
    monkeypatch.setattr(run, "relay_installed", lambda: True)
    monkeypatch.setattr(run, "relay_image", lambda box, engagement, bound: RELAY_IMAGE)
    allow(monkeypatch)
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={TARGET: "172.18.0.2"}))
    # The guard let connections out in both families and dropped one, which is no connection.
    fake.relay_guard = guard.Counts(v4=3, v6=2, dropped4=1, dropped6=0, cb4=0, cb6=0)
    for key, value in fake_set.items():
        setattr(fake, key, value)
    fake.answers["api-map.browser"] = lambda r: MAPPED
    fake.relay_report = report
    return fake, run.replay_reader([dict(BROWSER)], ENGAGEMENT)


def call_entry() -> dict:
    return [e["data"] for e in audit.read(ENGAGEMENT) if e["kind"] == "call" and e["data"]["run_id"] == BROWSER["run_id"]][-1]


def test_a_browser_map_runs_behind_its_relay_and_its_record_keeps_what_the_relay_said(home, verified, monkeypatch):
    fake, reader = behind_relay(verified, monkeypatch)
    result = run.execute(dict(BROWSER), verified[0], verified[2], reader=reader)
    assert result.status == "done", result.reasons
    [ran] = [r for r in fake.runs if r.profile_id == "api-map.browser"]
    # The relay dials the call's one address and port for its one name, with the browser's own fixed markers.
    # The harness hands it the mapper's request cap and room for refusals.
    assert ran.relay_spec == relaycall.Spec("172.18.0.2", 3000, TARGET, run.API_MAP_MARKERS,
                                            max_requests=relaycall.MAP_MAX_REQUESTS) and ran.relay_image == RELAY_IMAGE
    # The page list the harness built rides on the browser's command line as one JSON array.
    assert ran.argv[ran.argv.index("--pages") + 1] == json.dumps(result.call["api_map_pages"], separators=(",", ":"))
    said = call_entry()["relay"]
    assert said == {"read_only": True, "markers": 4, "refused": {"read_only_refused:cookie": 2, "authority_refused": 1},
                    "counts": dict.fromkeys(relaycall.COUNTS, 1), "error": None, "complete": True, "garbled": False,
                    "unstopped": False, "capture_sha256": hashlib.sha256(CAPTURE).hexdigest(), "guard": {"connections": 5},
                    # The guard let out 5 and the relay dialled 1: said, not judged.
                    "guard_disagrees": True}
    # The capture is sealed as the call's evidence, never parsed, and the run record keeps the same report.
    assert sealed.evidence_bytes(ENGAGEMENT, said["capture_sha256"]) == CAPTURE
    assert result.record is not None and reader.read_record(call_entry())["relay"] == said
    # The map itself is kept: the endpoint a relay not done whole never keeps, below.
    assert reader.read_record(call_entry()).get("api_endpoints")


@pytest.mark.parametrize("report", [
    replace(RELAY_REPORT, complete=False, counts={}),
    replace(RELAY_REPORT, complete=False, garbled=True, capture=b""),
    replace(RELAY_REPORT, complete=False, error="call_failed", counts={}),
], ids=["no-done", "garbled", "error"])
def test_a_browser_map_whose_relay_did_not_say_it_was_done_whole_fails_and_keeps_no_endpoint(home, verified, monkeypatch, report):
    """A capture the relay did not close whole cannot say what the browser sent: the map fails, whatever it printed. A
    garbled report's refusals and counts are not believed, and an empty capture names no hash."""
    _, reader = behind_relay(verified, monkeypatch, report=report)
    result = run.execute(dict(BROWSER), verified[0], verified[2], reader=reader)
    assert result.status == "failed" and result.reasons == [run.RELAY_INCOMPLETE], result.reasons
    said = call_entry()["relay"]
    assert said["complete"] is False and not reader.read_record(call_entry()).get("api_endpoints")
    assert (said["refused"], said["counts"]) == ((None, None) if report.garbled else (dict(report.refused), dict(report.counts)))
    assert said["error"] == report.error and (said["capture_sha256"] is None) is (not report.capture)


def test_a_lane_stop_that_killed_the_starting_relay_unconfirmed_is_filed_as_that_stop(home, verified, monkeypatch):
    # The relay's road, as the proxy's (test_run_egress). Failed before: it read "the
    # call's recording relay did not start", infra_transient.
    fake, reader = behind_relay(verified, monkeypatch)
    fake.relay_left = "docker kill exited with 1, and docker ps still lists it"
    fake.relay_fails = f"the relay for juice-shop.lab.test ended before it was ready, and it may still run: {fake.relay_left}"
    stop = "lane web stopped: call 0 reached a flagged decoy (lure.lab.test)"
    started = lambda: any(e[0] == "start" and str(e[1]).endswith("-relay") for e in fake.events)  # noqa: E731
    result = run.execute(dict(BROWSER), verified[0], verified[2], reader=reader, lane_stopped=lambda: stop if started() else None)
    assert (result.status, result.failure_class) == ("refused", run.failure.DECOY), result.reasons
    assert result.reasons[0] == f"{stop}; the call's recording relay was killed before it was ready, so no tool ran: {fake.relay_fails}"
    assert call_entry().get("unstopped") is True
    assert not [r for r in fake.runs if r.profile_id == "api-map.browser" and r.tool_box is not None]


@pytest.mark.parametrize("left", [None, "docker kill exited with 1, and docker ps still lists it"])
def test_a_browser_map_whose_relay_did_not_start_is_refused_with_nothing_sent(home, verified, monkeypatch, left):
    fake, reader = behind_relay(verified, monkeypatch)
    fake.relay_fails, fake.relay_left = "the relay for juice-shop.lab.test did not say it was ready within 15 seconds and was killed", left
    result = run.execute(dict(BROWSER), verified[0], verified[2], reader=reader)
    assert result.status == "refused" and result.reasons[0].startswith("the call's recording relay did not start, so no tool ran")
    assert result.failure_class == run.failure.INFRA_TRANSIENT and not [r for r in fake.runs if r.profile_id == "api-map.browser" and r.tool_box is not None]
    assert bool(call_entry().get("unstopped")) is (left is not None)


# The listed rootless shape (True, False) runs under a listed guard; every shape here is
# held, whatever the guard (stood in as listed, so the hold is the daemon's word's alone).
@pytest.mark.parametrize("rootless, userns", [(True, True), (False, True), (None, False), (False, None), (True, None)])
def test_a_knight_net_daemon_of_no_listed_shape_holds_a_browser_map_before_any_guard(home, verified, monkeypatch, rootless, userns):
    """The half off macOS: the daemon's own word, read where the gVisor check reads it, after the
    gate and before any holder, guard or claim; a userns-remapped daemon is held too (its notes), and so is one that
    says nothing of a remap, as Docker's reply with no options says it. The hold counts as a
    policy refusal, as the relay's refusals before the gate do (the safe side)."""
    monkeypatch.setattr(run, "on_macos", lambda: False)
    monkeypatch.setattr(run, "_guard_measured", lambda: True)
    fake, reader = behind_relay(verified, monkeypatch, rootless=rootless, userns=userns,
                                daemon=run.daemons.Daemon(run.daemons.KNIGHT_NET, conftest.TEST_DAEMON.host))
    result = run.execute(dict(BROWSER), verified[0], verified[2], reader=reader)
    assert (result.reasons, result.failure_class) == ([run.RELAY_KNIGHT_NET_UNMEASURED], run.failure.POLICY)
    assert run.failure.counted(call_entry()) and not fake.runs and not fake.events


def test_past_the_gate_a_relay_image_not_installed_is_refused_in_the_relays_words_and_counts_as_policy(home, verified, monkeypatch):
    """Past the gate: with no manifest row, relay_image refuses as the relay's image not installed,
    in the words and the class the refusal before the gate has, never as a tool not installed (operator, not counted)."""
    real = run.relay_image
    fake, reader = behind_relay(verified, monkeypatch)
    monkeypatch.setattr(run, "relay_image", real)
    # The fake install holds every third-party folder's row, the relay's among them since W1a: this host has none.
    fakebackend.uninstalled("proxy")
    asked, ask = [], run.gate.ask
    monkeypatch.setattr(run.gate, "ask", lambda *a, **k: asked.append(a) or ask(*a, **k))
    result = run.execute(dict(BROWSER), verified[0], verified[2], reader=reader)
    assert (result.status, result.reasons, result.failure_class) == ("refused", [run.RELAY_NOT_INSTALLED], run.failure.POLICY)
    # Past the gate: it was asked before the image's refusal.
    assert asked and run.failure.counted(call_entry()) and not [r for r in fake.runs if r.profile_id == "api-map.browser"]


@pytest.mark.parametrize("mac", [False, True])
def test_relay_held_reads_the_daemons_own_word_on_every_daemon(monkeypatch, mac):
    # Every daemon is held on its own word, never let through on its name. Off
    # a Mac, a daemon that says rootful with no remap runs a call behind the relay, whatever its name, and nothing else
    # does: a rootless daemon there is no shape anyone measured. On a Mac, exactly the measured shape runs it:
    # knight-net's rootless daemon with no remap under a listed guard folder (stood in here, so no case hangs on this
    # checkout's guard folder). Failed before: a rootless knight-net under a listed guard
    # ran off a Mac too, and a daemon of another name was never held.
    browser = profile.load("web", "api-map", catalog_profile="browser")
    static = profile.load("web", "api-map", catalog_profile="static")
    net = {"name": run.daemons.KNIGHT_NET, "host": "unix:///knight-net.sock", "rootless": False, "userns": False}
    lanes = {**net, "name": "lanes", "host": "unix:///var/run/docker.sock"}
    held = run.RELAY_KNIGHT_NET_UNMEASURED
    monkeypatch.setattr(run, "on_macos", lambda: mac)
    monkeypatch.setattr(run, "_guard_measured", lambda: True)
    # A call that runs behind no relay is never held.
    assert run.relay_held(static, {**net, "rootless": True}) is None and run.relay_held(static, {**lanes, "userns": None}) is None
    # Rootful with no remap: off a Mac on any daemon; never on a Mac.
    assert run.relay_held(browser, net) == (held if mac else None)
    assert run.relay_held(browser, lanes) == (held if mac else None)
    # Rootless with no remap under a listed guard: on a Mac's knight-net alone.
    assert run.relay_held(browser, {**net, "rootless": True}) == (None if mac else held)
    assert run.relay_held(browser, {**lanes, "rootless": True}) == held
    for word in ({"userns": True}, {"rootless": None}, {"userns": None}, {"rootless": True, "userns": True},
                 {"rootless": True, "userns": None}):
        assert run.relay_held(browser, {**net, **word}) == held, word
        assert run.relay_held(browser, {**lanes, **word}) == held, word
    # An unlisted guard folder holds the measured shape too.
    monkeypatch.setattr(run, "_guard_measured", lambda: False)
    assert run.relay_held(browser, {**net, "rootless": True}) == held


@pytest.mark.parametrize("mac", [False, True])
def test_the_lift_lets_no_signed_in_workflow_onto_a_macs_knight_net(monkeypatch, mac):
    # A signed-in workflow map (playwright.workflow and playwright.variant) stays held on a
    # Mac's knight-net, in the measured shape too, until a run has shown it; off a Mac the hold is the plain one.
    browser = profile.load("web", "api-map", catalog_profile="browser")
    net = {"name": run.daemons.KNIGHT_NET, "host": "unix:///knight-net.sock", "rootless": True, "userns": False}
    monkeypatch.setattr(run, "on_macos", lambda: mac)
    monkeypatch.setattr(run, "_guard_measured", lambda: True)
    assert run.MAC_UNSHOWN_PROFILES == (*profile.WORKFLOW_PROFILES, "stealth.crawl") and "playwright.workflow" in run.MAC_UNSHOWN_PROFILES
    for workflow_id in profile.WORKFLOW_PROFILES:
        workflow = profile.load("web", "playwright", catalog_profile=workflow_id.partition(".")[2])
        assert profile.behind_relay(workflow)
        assert run.relay_held(workflow, net) == (run.RELAY_WORKFLOW_UNSHOWN if mac else run.RELAY_KNIGHT_NET_UNMEASURED)
        assert run.relay_held(workflow, {**net, "rootless": False}) == (run.RELAY_KNIGHT_NET_UNMEASURED if mac else None)
    # The browser map itself runs in the measured shape on a Mac.
    assert run.relay_held(browser, net) == (None if mac else run.RELAY_KNIGHT_NET_UNMEASURED)


def test_relay_held_asks_the_one_predicate_that_covers_every_profile_behind_the_relay(monkeypatch):
    # Two names for "runs behind the relay" could stand side by side, and one
    # covers all four profiles (the browser map, the disguised crawl, the workflow and its variant). The hold asks that
    # one, profile.behind_relay, never maps_pages: a profile it names is held though it maps no pages. Failed before:
    # relay_held asked maps_pages.
    static = profile.load("web", "api-map", catalog_profile="static")
    monkeypatch.setattr(run, "on_macos", lambda: True)
    monkeypatch.setattr(run, "_guard_measured", lambda: True)
    monkeypatch.setattr(run.profile, "behind_relay", lambda prof: True)
    net = {"name": run.daemons.KNIGHT_NET, "host": "unix:///knight-net.sock", "rootless": False, "userns": False}
    assert not run.maps_pages(static) and run.relay_held(static, net) == run.RELAY_KNIGHT_NET_UNMEASURED
    assert "maps_pages" not in inspect.getsource(run.relay_held) and "profile.behind_relay(prof)" in inspect.getsource(run.relay_held)


def test_each_listed_guard_names_its_record_in_a_file_that_names_it():
    # A listed hash carries the date and the words of its record, and the record file names the
    # hash on the row with that date. The list is never what a red test asks to grow: no test here asks for this
    # checkout's guard folder to be listed.
    records = (Path(run.__file__).resolve().parents[2] / run.RELAY_GUARD_RECORDS).read_text(encoding="utf-8")
    assert run.RELAY_LISTED_GUARDS and "4e7442a11c78149c" in run.RELAY_LISTED_GUARDS
    for guard_hash, (date, said) in run.RELAY_LISTED_GUARDS.items():
        rows = [line for line in records.splitlines() if line.startswith(f"| {guard_hash} | {date} |")]
        assert len(rows) == 1, guard_hash
        assert ("**Measured.**" in rows[0]) is said.startswith("measured:"), guard_hash
    # An older folder is read, not measured. The entries not begun
    # "measured:" are exactly it.
    assert run.RELAY_LISTED_GUARDS["6e16f22d9fd2a96d"][1].startswith("read as unchanged")
    assert {h for h, (_, said) in run.RELAY_LISTED_GUARDS.items() if not said.startswith("measured:")} == {"6e16f22d9fd2a96d"}


@pytest.mark.parametrize("mac", [False, True])
def test_the_lift_lets_no_disguised_crawl_onto_a_macs_knight_net(monkeypatch, mac):
    """The disguised crawl, stealth.crawl, runs behind the relay too, and no one
    has run one on a Mac's knight-net, so it stays held there in the measured shape until a run has shown it, as the
    signed-in workflow maps do. Asked of the crawl's own profile. Failed before: the measured shape
    on a Mac let it through (None)."""
    net = {"name": run.daemons.KNIGHT_NET, "host": "unix:///knight-net.sock", "rootless": True, "userns": False}
    monkeypatch.setattr(run, "on_macos", lambda: mac)
    monkeypatch.setattr(run, "_guard_measured", lambda: True)
    crawl = profile.load("web", "stealth", catalog_profile="crawl")
    assert crawl.data["id"] == "stealth.crawl"
    assert profile.behind_relay(crawl) and "stealth.crawl" in run.MAC_UNSHOWN_PROFILES
    assert run.relay_held(crawl, net) == (run.RELAY_CRAWL_UNSHOWN if mac else run.RELAY_KNIGHT_NET_UNMEASURED)
    assert "disguised crawl is not yet shown on a Mac's knight-net" in run.RELAY_CRAWL_UNSHOWN


def test_this_trees_guard_folder_is_held_on_a_macs_knight_net(monkeypatch):
    """The lift rides with the Mac still held. This tree's guard folder,
    4a7fb433bc7efdd4, is on no list, so a browser map on a Mac's knight-net in the measured shape is refused, and the
    record file says so. It goes red if the folder joins RELAY_LISTED_GUARDS with no row of its own, and asks again if
    sandbox/guard/ changes, since then this is no longer the folder it holds."""
    today = run.images.tag("guard").split(":")[1]
    assert today == "4a7fb433bc7efdd4", today
    assert today not in run.RELAY_LISTED_GUARDS and run._guard_measured() is False
    monkeypatch.setattr(run, "on_macos", lambda: True)
    browser = profile.load("web", "api-map", catalog_profile="browser")
    net = {"name": run.daemons.KNIGHT_NET, "host": "unix:///knight-net.sock", "rootless": True, "userns": False}
    assert run.relay_held(browser, net) == run.RELAY_KNIGHT_NET_UNMEASURED
    records = (Path(run.__file__).resolve().parents[2] / run.RELAY_GUARD_RECORDS).read_text(encoding="utf-8")
    assert "**Today, on a Mac, every browser map is still refused.** This tree's guard folder, 4a7fb433bc7efdd4, has no row" in records
    assert not [line for line in records.splitlines() if line.startswith(f"| {today} |")]


def test_guard_measured_holds_a_folder_whose_hash_cannot_be_read_or_is_not_listed(monkeypatch):
    # _guard_measured is True for a listed hash alone; an unlisted one and one that cannot be read
    # are a hold.
    monkeypatch.setattr(run.images, "tag", lambda folder, root=None: "knight-guard:4e7442a11c78149c")
    assert run._guard_measured() is True
    monkeypatch.setattr(run.images, "tag", lambda folder, root=None: "knight-guard:0000000000000000")
    assert run._guard_measured() is False

    def unreadable(folder, root=None):
        raise run.images.ImageError("build folder guard holds a symbolic link")

    monkeypatch.setattr(run.images, "tag", unreadable)
    assert run._guard_measured() is False

    def unreachable(folder, root=None):
        raise OSError("sandbox/guard/ could not be read")

    monkeypatch.setattr(run.images, "tag", unreachable)
    assert run._guard_measured() is False


# The run loop itself, off a Mac, on knight-net's rootless daemon with no remap under a listed guard:
# no one measured that shape off a Mac, so the call is held before any guard, counted. Failed before: it was let through.
def test_off_a_mac_a_rootless_knight_net_is_held_under_a_listed_guard_too(home, verified, monkeypatch):
    monkeypatch.setattr(run, "on_macos", lambda: False)
    monkeypatch.setattr(run, "_guard_measured", lambda: True)
    fake, reader = behind_relay(verified, monkeypatch, rootless=True, userns=False,
                                daemon=run.daemons.Daemon(run.daemons.KNIGHT_NET, conftest.TEST_DAEMON.host))
    result = run.execute(dict(BROWSER), verified[0], verified[2], reader=reader)
    assert (result.reasons, result.failure_class) == ([run.RELAY_KNIGHT_NET_UNMEASURED], run.failure.POLICY)
    assert run.failure.counted(call_entry()) and not fake.runs and not fake.events


# The Mac arm, through the run loop. On a Mac, with knight-net's confinement rows stood in as
# clean and a listed guard, a rootless daemon with no remap is not held: the call starts its guard, whose owner is the
# relay's user (65531), and its relay beside the tool.
def test_on_a_mac_a_rootless_knight_net_runs_a_browser_map_behind_its_relay_under_a_listed_guard(home, verified, monkeypatch):
    monkeypatch.setattr(run.confine, "net_problems", lambda *a, **k: [])
    monkeypatch.setattr(run, "_guard_measured", lambda: True)
    said, real = [], run.relay_held
    monkeypatch.setattr(run, "relay_held", lambda prof, ident: said.append(real(prof, ident)) or said[-1])
    fake, reader = behind_relay(verified, monkeypatch, mac=True, rootless=True, userns=False,
                                daemon=run.daemons.Daemon(run.daemons.KNIGHT_NET, conftest.TEST_DAEMON.host))
    result = run.execute(dict(BROWSER), verified[0], verified[2], reader=reader)
    assert said == [None], said
    [ran] = [r for r in fake.runs if r.profile_id == "api-map.browser"]
    assert ran.relay_spec is not None and ("start", f"{ran.name}-guard") in fake.events, fake.events
    assert ("start", f"{ran.name}-relay") in fake.events, fake.events
    # The guard Docker starts beside a relay opens the target to the relay's user alone (container._guard_owner).
    assert run.container._guard_owner(None, None, object()) == {"owner": 65531}
    assert run.RELAY_KNIGHT_NET_UNMEASURED not in result.reasons, result.reasons


def test_on_a_mac_a_rootless_knight_net_holds_a_browser_map_under_an_unlisted_guard(home, verified, monkeypatch):
    monkeypatch.setattr(run.confine, "net_problems", lambda *a, **k: [])
    monkeypatch.setattr(run, "_guard_measured", lambda: False)
    fake, reader = behind_relay(verified, monkeypatch, mac=True, rootless=True, userns=False,
                                daemon=run.daemons.Daemon(run.daemons.KNIGHT_NET, conftest.TEST_DAEMON.host))
    result = run.execute(dict(BROWSER), verified[0], verified[2], reader=reader)
    assert (result.reasons, result.failure_class) == ([run.RELAY_KNIGHT_NET_UNMEASURED], run.failure.POLICY)
    assert run.failure.counted(call_entry()) and not fake.runs and not fake.events


def test_the_harness_markers_are_the_browser_mappers_own():
    """The relay refuses on sight what the browser plants: the markers the harness hands it are apimap.markers()."""
    from test_api_map_browser import load
    assert run.API_MAP_MARKERS == load().markers() and len(run.API_MAP_MARKERS) == 4


def test_a_relay_calls_guard_count_that_was_not_read_is_recorded_as_unread_never_as_zero(home, verified, monkeypatch):
    """The guard's count is the backend's reading or why there is none, and fails nothing yet. Why
    can be a line of the daemon's own (guard.counts' error), so the sealed run record keeps it and the call entry in the
    audit chain says only that the count was unread."""
    fake, reader = behind_relay(verified, monkeypatch)
    fake.relay_guard = "guard counts unread: docker exec exited with 1"
    result = run.execute(dict(BROWSER), verified[0], verified[2], reader=reader)
    assert result.status == "done", result.reasons
    assert call_entry()["relay"]["guard"] == {"unread": True}
    assert reader.read_record(call_entry())["relay"]["guard"] == {"unread": "guard counts unread: docker exec exited with 1"}


def test_a_browser_map_whose_tool_ran_out_of_time_keeps_what_its_relay_said(home, verified, monkeypatch):
    """The relay's report is kept on every way out from the run, a tool killed at its timeout
    (a RunError) too, as a proxied call keeps its proxy's: its capture sealed, its guard's count read."""
    fake, reader = behind_relay(verified, monkeypatch)
    fake.hang = lambda r: not r.resolving
    result = run.execute(dict(BROWSER), verified[0], verified[2], reader=reader)
    assert result.status == "failed" and "did not finish in" in result.reasons[0], result.reasons
    said = call_entry()["relay"]
    assert said["capture_sha256"] == hashlib.sha256(CAPTURE).hexdigest() and said["guard"] == {"connections": 5}
    assert sealed.evidence_bytes(ENGAGEMENT, said["capture_sha256"]) == CAPTURE and reader.read_record(call_entry())["relay"] == said


# Report lint re-read the egress proxy's sealed log but never a
# relay's capture, so a browser map's record of what its pages sent could be lost or changed and the report still
# linted; and section 9 had a line for a proxied call and none for a relayed one, so the relay's refusals showed nowhere.
def test_report_lint_rehashes_a_relays_sealed_capture(home, verified, monkeypatch):
    from knight import report

    _, reader = behind_relay(verified, monkeypatch)
    result = run.execute(dict(BROWSER), verified[0], verified[2], reader=reader)
    assert result.status == "done", result.reasons
    (entry,) = [e for e in audit.read(ENGAGEMENT) if e["kind"] == "call" and e["data"].get("run_id") == BROWSER["run_id"]
                and e["data"].get("relay")][-1:]
    capture = entry["data"]["relay"]["capture_sha256"]
    assert report._rehash(ENGAGEMENT, entry, entry["seq"], []) is None
    sealed.write_evidence(ENGAGEMENT, capture, b"other bytes under the capture's keyed name")
    altered = report._rehash(ENGAGEMENT, entry, entry["seq"], [])
    assert altered is not None and "relay capture" in altered and "no longer matches" in altered, altered
    sealed.evidence_file(ENGAGEMENT, capture).unlink()
    gone = report._rehash(ENGAGEMENT, entry, entry["seq"], [])
    assert gone is not None and "relay capture" in gone and "is missing" in gone, gone


def test_section_9_names_a_relayed_call_its_refusals_its_end_and_its_capture(home, verified, monkeypatch):
    import test_report as tr

    _, reader = behind_relay(verified, monkeypatch)
    assert run.execute(dict(BROWSER), verified[0], verified[2], reader=reader).status == "done"
    (entry,) = [e for e in audit.read(ENGAGEMENT) if e["kind"] == "call" and e["data"].get("run_id") == BROWSER["run_id"]
                and e["data"].get("relay")][-1:]
    capture = entry["data"]["relay"]["capture_sha256"]
    full, clean = tr.mcp_both_tiers(verified)
    (row,) = tr.rows_with(full, 9, "Relayed call")
    assert row[0] == (
        f"Relayed call at audit chain entry {entry['seq']}, run m2, tool api-map, profile browser: a read-only relay with "
        f"4 markers; refusals: authority_refused 1, read_only_refused:cookie 2; 1 request forwarded over 1 upstream "
        f"connection; its relay ended whole; its guard let out 5 connections; its guard and its relay counted the "
        f"connections differently; capture SHA-256 {capture}.")
    assert tr.seqs_of(full, row[1]) == {entry["seq"]}
    assert len(tr.rows_with(clean, 9, "Relayed call")) == 1 and capture in tr.text_of(tr.section(clean, 9).encode())


# The mutant "an unknown refusal word is printed": section 9 prints only Knight's own words, so a
# refusal word the harness does not read, or a read-only refusal by a shape it does not read, is left out of the line.
def test_section_9_leaves_out_a_refusal_word_or_shape_the_harness_does_not_read(home, verified, monkeypatch):
    import test_report as tr

    refused = {**RELAY_REPORT.refused, "not_a_knight_word": 3, "read_only_refused:not_a_shape": 4}
    _, reader = behind_relay(verified, monkeypatch, report=replace(RELAY_REPORT, refused=refused))
    assert run.execute(dict(BROWSER), verified[0], verified[2], reader=reader).status == "done"
    assert call_entry()["relay"]["refused"] == refused
    full, clean = tr.mcp_both_tiers(verified)
    for tier in (full, clean):
        (row,) = tr.rows_with(tier, 9, "Relayed call")
        assert "; refusals: authority_refused 1, read_only_refused:cookie 2; " in row[0], row[0]
        text = tr.text_of(tr.section(tier, 9).encode())
        assert "not_a_knight_word" not in text and "not_a_shape" not in text


# A relay that ended at its request or capture cap was filed as infra_transient and harness,
# which nothing counts, even though the pages chose how many requests they made: a target could block its own mapping
# for ever and it never counted. Such an end is the target's doing; any other end of the relay stays the harness's.
# A target that stalls its replies holds the relay's threads until it ends with thread_refused,
# so that end is the target's doing too.
@pytest.mark.parametrize("error, cls", [("request_cap", "target_caused"), ("capture_cap", "target_caused"),
                                        ("thread_refused", "target_caused"), ("call_failed", "infra_transient")])
def test_a_relay_that_ended_at_its_cap_fails_the_map_as_the_targets_doing(home, verified, monkeypatch, error, cls):
    report = replace(RELAY_REPORT, complete=False, error=error, counts={})
    _, reader = behind_relay(verified, monkeypatch, report=report)
    result = run.execute(dict(BROWSER), verified[0], verified[2], reader=reader)
    assert result.status == "failed" and result.reasons[0].startswith(run.RELAY_INCOMPLETE), result.reasons
    assert result.failure_class == cls
    assert reader.read_record(call_entry())["failure"] == ("relay_cap" if cls == "target_caused" else "harness")


# A relay that ended on a request the browser framed two ways (call_failed after a
# browser_framing_ambiguous refusal) was filed as harness and infra_transient, which nothing counts; the pages steer what
# the browser sends. It is target_caused now, under relay_framing. A call_failed with no such refusal stays the
# harness's. Failed before: harness.
def test_a_relay_ended_by_a_request_the_browser_framed_two_ways_counts_as_the_targets_doing(home, verified, monkeypatch):
    report = replace(RELAY_REPORT, complete=False, error="call_failed", counts={},
                     refused={"browser_framing_ambiguous": 1})
    _, reader = behind_relay(verified, monkeypatch, report=report)
    result = run.execute(dict(BROWSER), verified[0], verified[2], reader=reader)
    assert result.status == "failed" and result.failure_class == "target_caused", result.reasons
    assert result.reasons == [f"{run.RELAY_INCOMPLETE}: the browser framed a request two ways"]
    assert reader.read_record(call_entry())["failure"] == "relay_framing" and "relay_framing" in run.FAILURES
    assert run.failure.counted({"status": "refused", "failure_class": result.failure_class})


# The guard's count of connections let out was compared with nothing. The record says
# guard_disagrees when it is not the relay's own count of the connections it dialled; equal, or a count not read, says
# nothing. Failed before: no guard_disagrees.
def test_the_guards_count_is_held_to_the_connections_the_relay_dialled(home):
    from knight import guard as kguard

    report = replace(RELAY_REPORT, counts={**dict.fromkeys(relaycall.COUNTS, 1), "upstream_connections": 3})
    same = kguard.Counts(v4=2, v6=1, dropped4=0, dropped6=0, cb4=0, cb6=0)
    other = kguard.Counts(v4=4, v6=0, dropped4=0, dropped6=0, cb4=0, cb6=0)
    sealed.key(ENGAGEMENT)
    assert "guard_disagrees" not in run.relay_facts(ENGAGEMENT, report, same)
    assert run.relay_facts(ENGAGEMENT, report, other)["guard_disagrees"] is True
    assert "guard_disagrees" not in run.relay_facts(ENGAGEMENT, report, "guard counts unread: docker exec exited with 1")
    assert "guard_disagrees" not in run.relay_facts(ENGAGEMENT, replace(report, garbled=True), other)


# A browser map that stopped early is kept, its endpoints with it, and its record's
# api_map note says it stopped, why, and how many of its pages it opened of those it was given, so the report can say the
# map is not whole. Failed before: the note held found and cut alone, and the stop was nowhere.
def test_a_browser_map_that_stopped_early_keeps_its_endpoints_and_notes_the_stop(home, verified, monkeypatch):
    fake, reader = behind_relay(verified, monkeypatch)
    fake.answers["api-map.browser"] = lambda r: map_output(
        browser_page("/p0"), browser_page("/p1", status=None), browser_request(page="/p0"),
        browser_summary(pages=2, opened=1, passed=1, answered=1, stopped="cap"))
    result = run.execute(dict(BROWSER), verified[0], verified[2], reader=reader)
    assert result.status == "done", result.reasons
    record = reader.read_record(call_entry())
    assert record.get("api_endpoints")
    assert record["api_map"] == {"found": 2, "cut": False, "address": AT, "stopped": True, "reason": "cap", "done": 1, "listed": 2, "passed": 1}


# A request a page sends as it closes (a keepalive fetch), or one the browser makes on its
# own, meets no handler of the mapper, and a same-origin plain GET of one passes the relay's read-only mode. The mapper
# counted what it let through and the relay what it forwarded, both reached the harness, and nothing compared them, so
# the record said nothing while the docs said no such request is sent. The record's note now says how many more the
# relay forwarded (`past_wall`), a floor. Failed before: no `passed` in the note and no `past_wall`.
@pytest.mark.parametrize(("forwarded", "past"), [(5, 3), (2, None), (1, None)])
def test_a_browser_map_whose_relay_forwarded_more_than_the_mapper_let_through_says_so(home, verified, monkeypatch, forwarded, past):
    report = relaycall.Report(refused={}, complete=True, unstopped=False,
                              counts={**dict.fromkeys(relaycall.COUNTS, 1), "requests_forwarded": forwarded}, capture=CAPTURE)
    fake, reader = behind_relay(verified, monkeypatch, report=report)
    result = run.execute(dict(BROWSER), verified[0], verified[2], reader=reader)
    assert result.status == "done", result.reasons
    note = reader.read_record(call_entry())["api_map"]
    assert note["passed"] == 2 and note.get("past_wall") == past, note


def test_past_wall_is_read_only_from_whole_counts_of_a_browser_map():
    relay = {"counts": {"requests_forwarded": 4}}
    assert run.api_map_past_wall({"api_map": {"passed": 1}, "relay": relay}) == 3
    # A static map's summary has no passed; a garbled relay's counts are None; a count that is no whole number is not read.
    for extra in ({"api_map": {"listed": 1}, "relay": relay}, {"api_map": {"passed": 1}, "relay": {"counts": None}},
                  {"api_map": {"passed": True}, "relay": relay}, {"api_map": {"passed": 1}, "relay": {"counts": {"requests_forwarded": "4"}}},
                  {"api_map": {"passed": 1}}, {"relay": relay}):
        assert run.api_map_past_wall(extra) == 0, extra


# A mapper whose summary counts another number of pages than the harness handed it is refused as
# the parser's, so a map that wrote one page line of the call's two never reads as the map of what it was given.
def test_a_browser_map_whose_summary_counts_other_pages_than_the_call_listed_is_refused(home, verified, monkeypatch):
    fake, reader = behind_relay(verified, monkeypatch)
    fake.answers["api-map.browser"] = lambda r: map_output(
        browser_page("/p0"), browser_request(page="/p0"), browser_summary(pages=1, opened=1, answered=1))
    result = run.execute(dict(BROWSER), verified[0], verified[2], reader=reader)
    # The parser's words go to the detail; the reason is the fixed "parser refused the output" (run.PARSER_REFUSED).
    assert result.status == "failed" and result.reason_code == run.PARSER_REFUSED, result.reasons
    assert result.detail == [f"parser refused the output: {run.API_MAP_LISTED}"], result.detail
    assert not reader.read_record(call_entry()).get("api_endpoints")


# Every api map parser hands a summary on (parsers.SUMMARIES), so a call whose record holds none, or
# a note with no count of what the mapper was given, is refused as the parser's, never held to the call's list unseen.
def test_an_api_map_call_with_no_summary_is_refused():
    static = profile.load("web", "api-map", catalog_profile="static")
    found = [{"method": "GET", "path_template": "/api/me", "template_truncated": False,
              "source": {"path": "/static/app.js", "sha256": "0" * 64}, "offset": 6, "via": "static",
              "basis": {"path_template": "inferred", "method": "inferred"}}]
    call = {"api_map_scripts": ["/static/app.js"]}
    for extra in ({}, {"api_map": {"found": 1, "cut": False}}, {"api_map": "no note"}):
        with pytest.raises(parse.ParseError, match=run.API_MAP_NO_SUMMARY):
            run._hold_to_call("api_endpoints", found, call, static, {}, {}, {}, extra, {})
    run._hold_to_call("api_endpoints", found, call, static, {}, {}, {}, {"api_map": {"found": 1, "cut": False, "listed": 1}}, {})


# The containers a relayed call may leave standing name its relay's too, so an unrecorded call's
# words say every container to stop.
def test_the_containers_a_browser_map_may_leave_name_its_relay(home, verified, monkeypatch):
    # A finished call writes through write_kept with no names, so the failed way is the one that hands them on: a
    # relay that did not end whole.
    _, reader = behind_relay(verified, monkeypatch, report=replace(RELAY_REPORT, complete=False, error="call_failed", counts={}))
    named: list[list[str]] = []
    real = run.write_record

    def spy(result, extra, may_run=None):
        named.append(list(may_run or []))
        return real(result, extra, may_run)

    monkeypatch.setattr(run, "write_record", spy)
    assert run.execute(dict(BROWSER), verified[0], verified[2], reader=reader).status == "failed"
    last = named[-1]
    tool = next(n for n in last if n.endswith("-guard")).removesuffix("-guard")
    assert f"{tool}-relay" in last, last


def test_relay_for_names_the_target_in_lower_case_with_no_trailing_dot():
    """The relay serves the name the gate approved as the browser sends it in a Host header."""
    launch = run.relay_for(profile.load("web", "api-map", catalog_profile="browser"), RELAY_IMAGE, "172.18.0.2", 3000, "Juice-Shop.Lab.Test.")
    assert launch.spec == relaycall.Spec("172.18.0.2", 3000, "juice-shop.lab.test", run.API_MAP_MARKERS,
                                         max_requests=relaycall.MAP_MAX_REQUESTS)
    assert launch.image == RELAY_IMAGE and launch.key is None  # a Launch is never compared


def test_a_browser_map_of_a_target_the_relay_cannot_name_is_refused_before_the_gate(home, net_scope, docker, monkeypatch):
    """The relay serves one origin by a name `relaycall.NAME` takes, which
    an IPv6 address or a name with another character is not. Such a call is refused before the gate, as policy, in
    fixed words, where it met the relay's refusal at its start, after the gate, as a transient one."""
    monkeypatch.setattr(run.gate, "ask", lambda *a, **k: pytest.fail("the gate was asked"))
    # The fake install holds every third-party folder's row, the relay's among them since W1a: this host has none.
    fakebackend.uninstalled("proxy")
    browser = profile.load("web", "api-map", catalog_profile="browser")
    # A trailing dot is refused too, since the browser keeps it in each request's
    # authority while the relay is handed the name without it. Failed before: "juice-shop.lab.test." passed.
    for target in ("2001:db8::7", "juice_shop.lab.test", "juice shop.lab.test", "juice-shop.lab.test.", "Juice-Shop.Lab.Test."):
        assert run.relay_refusal(browser, {"scheme": "http"}, "web", {}, target) == (run.RELAY_NAME_REFUSED, run.failure.POLICY), target
        # https comes first, since the relay ends no TLS for any name.
        assert run.relay_refusal(browser, {"scheme": "https"}, "web", {}, target)[0] == run.RELAY_HTTPS, target
    for named in ("Juice-Shop.Lab.Test", "172.18.0.2"):
        assert run.relay_refusal(browser, {"scheme": "http"}, "web", {}, named) == (run.RELAY_NOT_INSTALLED, run.failure.POLICY), named
    scope, public = net_scope
    result = run.execute(dict(BROWSER, target="juice_shop.lab.test"), scope, public, dry_run=True)
    assert (result.status, result.reasons, result.failure_class) == ("refused", [run.RELAY_NAME_REFUSED], run.failure.POLICY)
    assert docker.calls == []


def test_a_browser_map_held_once_its_guard_is_up_is_handed_back_before_its_relay_starts(home, verified, monkeypatch):
    """The caller's hold (knightd's pause) is asked at every check up to a browser map's commit, as for any call, so a
    hold that lands once the tool's guard is up hands the call back with no relay started and no tool run. Failed
    before its fix: _execute kept relay_held's answer under the hold's own name, so no hold was asked past the
    daemon's identity, for any call (W3b's named set, the holds of tests/test_run.py)."""
    fake, reader = behind_relay(verified, monkeypatch)
    armed = []
    fake.on_guard_start = lambda r: None if r.resolving else armed.append(r.name)
    result = run.execute(dict(BROWSER), verified[0], verified[2], reader=reader, held=lambda: bool(armed))
    assert result.held_back and result.reasons == [run.HELD_BEFORE_COMMIT], result.reasons
    assert armed and fake.tools == [] and not [e for e in fake.events if len(e) > 1 and str(e[1]).endswith("-relay")]


# The re-anchor onto main 99da4d804: main held every api map candidate's source to the
# call's api_map_scripts, and a browser map lists pages, so every browser map's output was refused as the parser's.
# A page-mapping profile's candidate is held to the call's api_map_pages with no digest, and every other map keeps
# main's rule with a text digest. Failed before: the browser candidate was refused, and a digestless or page-shaped
# candidate of a static map passed.
def test_a_browser_candidate_is_held_to_the_calls_pages_and_a_static_one_to_its_scripts_with_a_digest():
    browser = profile.load("web", "api-map", catalog_profile="browser")
    static = profile.load("web", "api-map", catalog_profile="static")

    def candidate(path, digest):
        return {"method": "GET", "path_template": "/api/me", "template_truncated": False,
                "source": {"path": path, "sha256": digest}, "offset": None, "via": "browser",
                "basis": {"path_template": "observed", "method": "observed"}}

    def hold(prof, found, call):
        # The parser's summary, as run.note_summary joins it, counts the list the call holds.
        key = "api_map_pages" if run.maps_pages(prof) else "api_map_scripts"
        noted = {"api_map": {"stopped": False, "reason": None, "done": 1, "listed": len(call.get(key) or [])}}
        run._hold_to_call("api_endpoints", found, call, prof, {}, {}, {}, noted, {})

    pages = {"api_map_pages": ["/account", "/shop"]}
    hold(browser, [candidate("/account", None), candidate("/shop", None)], pages)
    for found, call in (([candidate("/account", None), candidate("/elsewhere", None)], pages),
                        ([candidate("/account", None)], {}),
                        ([candidate("/account", None)], {"api_map_scripts": ["/account"]}),
                        ([candidate("/account", "0" * 64)], pages),
                        ([{**candidate("/account", None), "source": "/account"}], pages)):
        with pytest.raises(parse.ParseError, match="names a page the harness did not list for the call"):
            hold(browser, found, call)
    scripts = {"api_map_scripts": ["/static/app.js"]}
    hold(static, [candidate("/static/app.js", "0" * 64)], scripts)
    for found, call in (([candidate("/static/app.js", None)], scripts),
                        ([candidate("/account", "0" * 64)], {"api_map_pages": ["/account"]})):
        with pytest.raises(parse.ParseError, match="names a script the harness did not list for the call"):
            hold(static, found, call)


# A crawl was matched on its target, port and scheme alone, so the pages and scripts of a machine that had the
# target's name before were handed to the mapper, which opened them on the machine that has the name now. The list comes
# from the crawls of one address, the newest crawl's, and a call that reaches another is refused. Failed before: the first,
# the second, the one of a call that reaches another address; the others hold the mend.
ELSEWHERE = "172.18.0.9"


def test_a_crawl_read_at_another_address_gives_no_page_and_no_script(home):
    crawl([page("/old-machine", "/old.js")], resolved_address=ELSEWHERE)
    crawl([page("/shop", "/shop.js")], run_id="c2")
    crawl([page("/cart", "/cart.js")], run_id="c3", resolved_address="::ffff:" + AT)  # the same address, spelled another way
    assert pages() == ["/cart", "/shop"] and scripts() == ["/cart.js", "/shop.js"]


def test_the_pages_of_another_address_never_push_the_targets_own_off_the_capped_list(home):
    crawl([page(f"/a{i:02}") for i in range(16)], resolved_address=ELSEWHERE)
    crawl([page("/shop")], run_id="c2")
    listed, found, *_rest = run.api_map_pages(BROWSER, "http", 3000)
    assert (listed, found) == (["/shop"], 1)


def test_a_crawl_whose_entry_names_no_address_gives_nothing(home):
    crawl([page("/shop", "/shop.js")], resolved_address=None)
    assert pages() == [] and scripts() == []
    crawl([page("/cart", "/cart.js")], run_id="c2")
    crawl([page("/late", "/late.js")], run_id="c3", resolved_address=None)
    assert pages() == ["/cart"] and scripts() == ["/cart.js"]


@pytest.mark.parametrize(("name", "field", "listed"), [("browser", "api_map_pages", ["/old-machine"]), ("static", "api_map_scripts", ["/old.js"])])
def test_the_address_noted_for_a_list_is_of_the_same_read_as_the_list(home, monkeypatch, name, field, listed):
    crawl([page("/old-machine", "/old.js")], resolved_address=ELSEWHERE)
    real, reads = run._vouched_crawl_pages, []

    def read_then_a_crawl_ends(*args):
        reads.append(real(*args))
        crawl([page("/shop", "/shop.js")], run_id=f"late{len(reads)}")
        return reads[-1]

    monkeypatch.setattr(run, "_vouched_crawl_pages", read_then_a_crawl_ends)
    call, noted = dict(MAP, profile=name), {}
    run.api_map_slots(profile.load("web", "api-map", catalog_profile=name), call, {"scheme": "http", "port": 3000}, 3000, None, noted)
    assert (call[field], noted["api_map"]["address"], len(reads)) == (listed, ELSEWHERE, 1)


def test_a_browser_map_that_reaches_another_address_than_its_crawls_is_refused_before_it_starts(home, verified, monkeypatch):
    fake, reader = behind_relay(verified, monkeypatch)
    fake.names[TARGET] = ELSEWHERE
    result = run.execute(dict(BROWSER), verified[0], verified[2], reader=reader)
    assert result.status == "refused" and result.reasons == [run.MAP_CRAWLED_ELSEWHERE], (result.status, result.reasons)
    assert result.failure_class == run.failure.POLICY and AT not in run.MAP_CRAWLED_ELSEWHERE
    assert [r for r in fake.runs if r.profile_id == "api-map.browser"] == []
    assert "call_started" not in [e["kind"] for e in audit.read(ENGAGEMENT)]


def test_a_map_whose_target_moved_to_a_decoy_still_stops_its_lane(home, verified, monkeypatch):
    # Only the gate's second look, at the address, knows a decoy of the lab, so the map's own refusal comes after it.
    fake, reader = behind_relay(verified, monkeypatch)
    fake.names[TARGET] = ELSEWHERE
    before = run.gate.ask

    def ask(call, *args, **kwargs):
        if call.get("resolved_address") == ELSEWHERE:
            return run.gate.Decision(False, ["the address is a flagged decoy"], stop_lane=True)
        return before(call, *args, **kwargs)

    monkeypatch.setattr(run.gate, "ask", ask)
    result = run.execute(dict(BROWSER), verified[0], verified[2], reader=reader)
    assert (result.status, result.failure_class, result.stop_lane) == ("refused", run.failure.DECOY, True), result.reasons
    assert call_entry()["decoy"] is True and "call_started" not in [e["kind"] for e in audit.read(ENGAGEMENT)]


def test_only_a_map_is_held_to_its_crawls_address():
    assert run.crawled_elsewhere({"api_map": {"found": 1, "address": AT}}, ELSEWHERE) is True
    assert run.crawled_elsewhere({"api_map": {"found": 1, "address": AT}}, "::ffff:" + AT) is False
    assert run.crawled_elsewhere({}, ELSEWHERE) is False


# A map or a crawl whose every page was over Knight's own cap exits 4 as target_unreached, and the call was
# filed as the tool's own exit, which counts against the job, though the target was reached and answered. Failed before.
@pytest.mark.parametrize(("refused", "output", "word"), [
    ({"reply_over_max:length": 1}, True, "relay_over_max"), ({"reply_over_max:unsent": 4, "upstream_failed": 1}, True, "relay_over_max"),
    ({"upstream_failed": 1}, True, "tool_exit"), ({"reply_over_max:length": 1}, False, "tool_exit")])
def test_a_call_that_read_no_page_for_knights_own_cap_fails_in_its_own_word(home, verified, monkeypatch, refused, output, word):
    from knight import graph

    fake, reader = behind_relay(verified, monkeypatch, report=replace(RELAY_REPORT, refused=refused))
    # Of the refusals that exit 4 only the unreached target prints its lines, so an empty output is another refusal's.
    fake.answers["api-map.browser"] = lambda r: (4, MAPPED if output else b"", b"")
    result = run.execute(dict(BROWSER), verified[0], verified[2], reader=reader)
    assert (result.status, result.exit_code, result.failure_class) == ("failed", 4, "tool")
    assert reader.read_record(call_entry())["failure"] == word
    assert (result.reasons == [run.RELAY_OVER]) is (word == "relay_over_max") and "Knight's own cap" in run.RELAY_OVER
    assert "relay_over_max" in run.FAILURES and "relay_over_max" not in graph.COUNTED_FAILURES


# A request refused at the cap is among those the mapper let through and never among those the relay forwarded, so a page
# could bring the count of requests past the mapper to 0 by asking for more once the call was full. Failed before: no word of it.
@pytest.mark.parametrize(("passed", "forwarded", "unsent", "past", "low"), [(50, 45, 10, None, 10), (2, 5, 1, 3, 1), (2, 5, 0, 3, None), (2, 2, 0, None, None)])
def test_a_request_never_sent_never_hides_one_sent_past_the_mapper(passed, forwarded, unsent, past, low):
    extra = {"relay": {"counts": {"requests_forwarded": forwarded}, "refused": {"reply_over_max:unsent": unsent} if unsent else {}}}
    run.note_summary(extra, [], {"passed": passed}, "api_map_browser_v1")
    assert (extra["api_map"].get("past_wall"), extra["api_map"].get("past_wall_low")) == (past, low)
