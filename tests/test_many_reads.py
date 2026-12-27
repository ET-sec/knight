"""The two-account read of a list in the harness: the call's form, the signed scope's list,
the run loop, one finding for each object, knight verify, the planner's done jobs and the report. The tool and its parser
are in tests/test_signin_list.py. No test here signs in anywhere."""

from __future__ import annotations

import collections
import copy
import json
from pathlib import Path
from typing import Any

import pytest
import sealed
import test_findings_access as fa
import test_run_signin as rs
from test_findings_access import SHOWN, home, verified, verify_now  # noqa: F401 - fixtures
from test_run_signin import swap_world, world  # noqa: F401 - fixtures

from knight import accounts, accountsource, advisor, audit, cli, findings, graph, parse, profile, run
from knight.rules import web_2
from knight.verify import access

ROOT = Path(__file__).resolve().parents[1]
MARKER = "knight-lab-note-of-owner"


def pairs(*numbers: int) -> list[dict[str, str]]:
    return [{"object": f"/api/notes/{n}", "marker": f"{MARKER}-{n}"} for n in numbers]


def one_round(actor: int) -> dict[str, Any]:
    read = {"status": 200, "body_sha256": fa.BODY, "body_bytes": 42, "marker_seen": True}
    refused = {"body_sha256": "e" * 64, "body_bytes": 30, "marker_seen": False}
    return {"owner": read, "actor": read if actor == 200 else {"status": actor, **refused}, "none": {"status": 401, **refused}}


def list_line(*got: int | str, stopped: str | None = None, check: dict[str, Any] = SHOWN, error: str | None = None) -> bytes:
    """The list mode's line: for each object the status the other account got, or the word its reads ended in."""
    objects = []
    for one in got:
        if one == "not_read":
            objects.append({"rounds": None, "check": None, "ended": one})
        else:
            objects.append({"rounds": [one_round(one)] * 3, "check": SHOWN, "ended": None} if isinstance(one, int)
                           else {"rounds": [], "check": SHOWN, "ended": one})
    if check != SHOWN:
        [o for o in objects if o["ended"] != "not_read"][-1]["check"] = check
    return json.dumps({"owner_signin_status": 200, "actor_signin_status": 200, "check": SHOWN, "objects": objects, "stopped": stopped, "error": error,
                       "nonce": "c" * 64}).encode() + b"\n"


# --- the call's form --------------------------------------------------------------------------------------------------

def test_the_scope_schema_and_its_page_say_that_the_signed_list_holds_a_list_calls_objects_too():
    item = json.loads((ROOT / "config/schemas" / "scope.schema.json").read_text(encoding="utf-8"))["$defs"]["scope"]["properties"]["access_control"]
    assert "profile swap or swaplist" in item["description"]
    [row] = [x for x in (ROOT / "docs" / "scope.md").read_text(encoding="utf-8").splitlines() if x.startswith("| `access_control` |")]
    assert "`swap`, `swaplist` and `seed` profiles" in row


LIST = {k: v for k, v in dict(rs.SWAP, run_id="l1", profile="swaplist", inputs={"scheme": "http", "port": 3000, "objects": pairs(1, 2, 3)}).items()}


def items(call: dict[str, Any]) -> list[dict[str, Any]]:
    return [rs.item_of({**call, "inputs": one}) for one in accountsource.single_reads(call["inputs"])]


def test_the_list_is_one_word_of_the_command_line_and_so_of_the_argument_hash():
    prof = profile.load("web", "signin", catalog_profile="swaplist")
    word = prof.values(LIST["inputs"])["objects"]
    assert word == json.dumps(pairs(1, 2, 3), separators=(",", ":"), sort_keys=True)
    argv = prof.argv(LIST["inputs"], {"resolved_ip": "172.18.0.2", "target": "juice-shop.lab.test", **dict.fromkeys(profile.ACCOUNT_SLOTS, "x")})
    assert argv[:2] == ["signin", "--swaplist"] and argv[-2:] == ["--objects", word]
    # Another order, another object or another marker is another command line, so the approval of one covers no other.
    for other in (pairs(2, 1, 3), pairs(1, 2), pairs(1, 2, 4), [{**pairs(1)[0], "marker": "another-marker"}, *pairs(2, 3)]):
        assert prof.values({**LIST["inputs"], "objects": other})["objects"] != word


@pytest.mark.parametrize("objects", [
    None, [], {}, "x", pairs(*range(1, 27)), pairs(1, 1), [{**pairs(1)[0], "marker": "another-marker"}, *pairs(1)], [{"object": "/a"}], [["/a", MARKER]],
    [{**pairs(1)[0], "method": "PUT"}], [{"object": "//elsewhere.test/a", "marker": MARKER}], [{"object": "/a/../b", "marker": MARKER}],
    [{"object": "http://elsewhere.test", "marker": MARKER}], [{"object": "/a", "marker": "zz.zz.zz.zz"}], [{"object": 7, "marker": MARKER}], [{"object": "/a", "marker": None}]])
def test_a_list_out_of_form_is_refused_in_words_that_quote_none_of_it(objects):
    with pytest.raises(profile.ProfileError) as refused:
        profile.load("web", "signin", catalog_profile="swaplist").values({**LIST["inputs"], "objects": objects})
    assert str(refused.value).startswith("objects ") and "elsewhere" not in str(refused.value) and "zz" not in str(refused.value)
    assert len(pairs(*range(1, 26))) == profile.OBJECTS_MAX == parse.SWAPLIST_MOST


def test_a_person_types_the_list_and_the_advisor_never_does():
    assert "object_list" in advisor.PERSON_WRITTEN and "object_list" in profile.INPUT_TYPES
    data = copy.deepcopy(profile.load("web", "signin", catalog_profile="swaplist").data)
    for change, words in (({"default": pairs(1)}, "takes no default"), ({}, "every argument template")):
        broken = copy.deepcopy(data)
        broken["inputs"]["objects"].update(change)
        if not change:
            broken["argv_by_profile"]["http"] = broken["argv_by_profile"]["http"][:-2]
        with pytest.raises(profile.ProfileError, match=words):
            profile._validate_paths(broken)


def test_the_signer_is_shown_every_object_and_its_marker():
    shown = cli._read_lines({**LIST, "account": "customer"}, "  ")
    assert shown == [f"  {word} {one[word]}" for one in pairs(1, 2, 3) for word in ("object", "marker")]


@pytest.mark.parametrize("inputs", [None, {}, {"objects": "x"}, {"objects": [1]}, {"objects": [{"object": "/a"}]}, {"objects": [{"object": 1, "marker": "m"}]}])
def test_inputs_with_no_list_in_form_are_no_single_reads(inputs):
    assert accountsource.single_reads(inputs) == []


# --- the signed scope's list and the run loop -------------------------------------------------------------------------

def slots(call: dict[str, Any], listed: list[dict[str, Any]]) -> dict[str, str]:
    scope = {"accounts": [rs.CUSTOMER, rs.OWNER], "access_control": listed}
    return run.account_slots(profile.load("web", "signin", catalog_profile="swaplist"), call, 3000, scope)


def test_every_object_of_a_list_is_one_the_signed_scope_lists():
    assert slots(LIST, items(LIST))["account.check_path"]
    whole = dict(LIST, inputs={**LIST["inputs"], "objects": pairs(*range(1, 26))})
    assert slots(whole, items(whole))
    # One of 25 that the scope does not list, or lists with another marker, port or pair of accounts, refuses the whole call.
    for changed in (items(whole)[:-1], [*items(whole)[:-1], {**items(whole)[-1], "marker": "another-marker"}],
                    [*items(whole)[:-1], {**items(whole)[-1], "port": 3001}], [*items(whole)[:-1], {**items(whole)[-1], "account": "someone"}], []):
        with pytest.raises(profile.ProfileError) as refused:
            slots(whole, changed)
        assert str(refused.value) == run.ACCESS_UNLISTED


def test_a_marker_any_read_of_the_list_sends_itself_refuses_the_call():
    for bad in ({"object": f"/api/{MARKER}-2", "marker": f"{MARKER}-2"}, {"object": "/api/notes/2", "marker": "knight-replay"}):
        call = dict(LIST, inputs={**LIST["inputs"], "objects": [pairs(1)[0], bad, pairs(3)[0]]})
        with pytest.raises(profile.ProfileError) as refused:
            slots(call, items(call))
        assert str(refused.value) == run.MARKER_IN_REQUEST


def test_a_list_names_its_owner_waits_for_both_passwords_to_be_shown_and_signs_in_twice(monkeypatch):
    with pytest.raises(profile.ProfileError) as refused:
        slots({k: v for k, v in LIST.items() if k != "owner_account"}, items(LIST))
    assert str(refused.value) == run.NO_OWNER
    # No list opens a password that no account call has shown to work.
    monkeypatch.setattr(accounts, "sealed_source", lambda engagement, account, scope: account)
    monkeypatch.setattr(accounts.toolkey, "live_keys", lambda entries: {"customer": "a" * 16, "owner": "b" * 16})
    for shown in ((), ("a" * 16,)):
        monkeypatch.setattr(accounts, "shown", lambda entries, key, shown=shown: key in shown)
        assert "no account call has shown" in str(accounts.unshown(LIST, {}, []))
    assert accounts.LIST_ROW in accounts.TWO_ACCOUNTS and accounts.LIST_ROW in accounts.PROFILES


@pytest.fixture
def list_world(swap_world, tmp_path):  # noqa: F811
    w = swap_world
    w.signed, w.public = rs.signed_scope(tmp_path, rs.CUSTOMER, rs.OWNER, name="listworld", access=items(LIST))
    w.fake.answers["signin.swaplist"] = lambda r: list_line(403, 200, 403)
    return w


def test_a_list_call_feeds_two_frames_and_files_one_row_for_each_object(list_world):
    w = list_world
    result = w.run(copy.deepcopy(LIST))
    assert result.status == "done", (result.reasons, result.detail)
    (tool,) = [r for r in rs._tools(w.fake) if r.tool_box is not None]
    assert tool.key_stdin == rs.frame(w.owner_secret) + rs.frame(w.secret)
    assert [r["object"] for r in result.swaps] == [1, 2, 3] and {r["target"] for r in result.swaps} == {"juice-shop.lab.test"}
    assert sealed.body(result.record)["swaps"] == result.swaps
    entry = rs._entry(result)
    assert (entry["account"], entry["owner_account"]) == ("customer", "owner") and set(entry["sign_ins"].values()) == {accounts.SESSION}


def test_a_list_that_answers_another_number_of_objects_is_used_for_nothing(list_world):
    w = list_world
    for got in ((403, 200), (403, 200, 403, 403)):
        w.fake.answers["signin.swaplist"] = lambda r, got=got: list_line(*got)
        result = w.run(copy.deepcopy(LIST))
        assert result.status == "failed" and result.reasons == [run.OBJECTS_UNANSWERED] and result.swaps is None


def test_a_list_that_finished_nothing_fails_as_a_swap_does_and_one_cut_short_is_done(list_world):
    w = list_world
    w.fake.answers["signin.swaplist"] = lambda r: list_line("timeout", "timeout", "not_read", stopped="replies", error="timeout")
    result = w.run(copy.deepcopy(LIST))
    assert result.status == "failed" and result.swaps is None and result.reasons == [run.SIGNIN_FAILURES["timeout"][0]]
    w.fake.answers["signin.swaplist"] = lambda r: list_line(403, "not_read", "not_read", stopped="time")
    result = w.run(copy.deepcopy(LIST))
    assert result.status == "done" and [r["ended"] for r in result.swaps] == [None, "not_read", "not_read"]


# --- one finding for each object --------------------------------------------------------------------------------------

LISTED = dict(fa.SWAP_CALL, profile="swaplist", target="juice-shop.lab.test")


def list_scan(line: bytes, *numbers: int, run_id: str = "l1", **call: Any) -> dict[str, Any]:
    sealed.key(fa.ENGAGEMENT)
    ev = run.store_evidence(fa.ENGAGEMENT, line)
    whole = dict(LISTED, run_id=run_id, inputs={"scheme": "http", "port": 8080, "objects": pairs(*numbers)}, **call)
    rows = [{"target": whole["target"], **r} for r in parse.swaplist_v1(line)]
    run.write_record(run.Result("done", whole, evidence_sha256=ev, swaps=rows), {"account": whole["account"], "owner_account": whole["owner_account"]})
    return fa.last_call()


def by_path() -> dict[str, dict[str, Any]]:
    return {f["location"]["path"]: f for f in findings.collect(fa.ENGAGEMENT)}


def test_each_object_a_list_finished_files_the_finding_a_swap_of_it_would_file(home):  # noqa: F811
    entry = list_scan(list_line(403, 200, "timeout", 403, "not_read", stopped="session", check={**SHOWN, "actor": 401}), 1, 2, 3, 4, 5)
    found = by_path()
    assert sorted(found) == ["/api/notes/1", "/api/notes/2", "/api/notes/4"]
    for path, f in found.items():
        assert f["status"] == "candidate" and findings.problems(f) == [] and [s["chain_seq"] for s in f["sources"]] == [entry["seq"]]
        assert f["found_by"] == {"lane": "web", "tool": "signin", "profile": "swaplist", "parser": "swaplist_v1"}
        assert f["location"]["method"] == "GET" and MARKER not in json.dumps(f), path
    # A swap of one of them adds its source to the finding there is, and no second one.
    fa.swap_scan(run_id="s9", target="juice-shop.lab.test", inputs={"scheme": "http", "port": 8080, "method": "GET", **pairs(2)[0]})
    again = by_path()
    assert sorted(again) == sorted(found) and again["/api/notes/2"]["id"] == found["/api/notes/2"]["id"] and len(again["/api/notes/2"]["sources"]) == 2


def test_knight_verify_judges_each_object_on_its_own_reads_and_its_own_two_checks(home, verified):  # noqa: F811
    entry = list_scan(list_line(403, 200, 403, "not_read", stopped="session", check={**SHOWN, "actor": 401}), 1, 2, 3, 4)
    said = {o.finding: (o.result, o.reason) for o in verify_now(verified).outcomes}
    found = by_path()
    assert {path: said[f["id"]] for path, f in found.items()} == {
        "/api/notes/1": ("not_reproduced", access.ACTOR_REFUSED), "/api/notes/2": ("reproduced", access.ACTOR_READS),
        "/api/notes/3": ("inconclusive", access.UNCHECKED)}
    # The verdicts hold when the chain is read again, each judged a second time on its own object.
    assert {path: f["status"] for path, f in found.items()} == {"/api/notes/1": "dropped", "/api/notes/2": "verified", "/api/notes/3": "candidate"}
    assert found["/api/notes/2"]["reproduce"]["swap"] == {"source_entry": entry["seq"]} and findings.problems(found["/api/notes/2"]) == []
    # A later swap of an object the first list left open settles it.
    list_scan(list_line(200), 3, run_id="l2")
    verify_now(verified, "v2")
    assert by_path()["/api/notes/3"]["status"] == "verified"


def test_a_verdict_that_one_object_earned_does_not_hold_for_another_of_the_same_list(home):  # noqa: F811
    entry = list_scan(list_line(403, 200), 1, 2)
    f = by_path()["/api/notes/1"]
    audit.append(fa.ENGAGEMENT, "finding_replayed", fa.forged(f, entry["seq"], reason=access.ACTOR_READS))
    with pytest.raises(findings.FindingError, match="does not hold when its swap call's record is judged again"):
        findings.collect(fa.ENGAGEMENT)


@pytest.mark.parametrize("why", ["a row short", "rows out of order", "a row of no form", "no list"])
def test_a_list_record_whose_rows_are_not_the_calls_objects_files_nothing(home, why):  # noqa: F811
    rows = [{"target": LISTED["target"], **r} for r in parse.swaplist_v1(list_line(200, 200))]
    inputs = {"scheme": "http", "port": 8080, "objects": pairs(1, 2)}
    body = {"status": "done", "call": dict(LISTED, inputs=inputs), "swaps": rows}
    assert [findings.access_unread(v) for v in findings.access_views(body)] == [None, None] and findings.access_unread(body) is not None
    broken = {"a row short": {"swaps": rows[:1]}, "rows out of order": {"swaps": rows[::-1]}, "a row of no form": {"swaps": [rows[0], 7]},
              "no list": {"call": dict(LISTED, inputs={"scheme": "http", "port": 8080})}}[why]
    assert findings.access_views({**body, **broken}) == []


# --- the planner's done jobs ------------------------------------------------------------------------------------------

def test_an_object_a_list_finished_is_planned_no_more_and_one_it_did_not_is(home):  # noqa: F811
    list_scan(list_line(403, "timeout", 200, "not_read", stopped="time"), 1, 2, 3, 4)
    done = graph.build(fa.ENGAGEMENT)["done"]
    target, wanted = LISTED["target"], [{"target": LISTED["target"], "scheme": "http", "port": 8080, "path": p["object"], "marker": p["marker"],
                                         "account": "other", "owner_account": "owner"} for p in pairs(1, 2, 3, 4)]
    nodes = [{"kind": "web_app", "host": f"host:{target}", "port": 8080, "scheme": "http"}, web_2._access_node({"access_control": wanted})]
    jobs, _notes = web_2._swap_jobs(target, done, nodes)
    assert [j["inputs"]["object"] for j in jobs] == ["/api/notes/2", "/api/notes/4"]
    # The list itself is a job done too, and its objects' jobs carry the accounts, so another reader's stay to be planned.
    assert [j["profile"] for j in done].count("swaplist") == 1 and [j["account"] for j in done if j["profile"] == "swap"] == ["other"] * 2
    jobs, _notes = web_2._swap_jobs(target, done, [nodes[0], web_2._access_node({"access_control": [{**w, "account": "third"} for w in wanted]})])
    assert len(jobs) == 4


def test_an_object_whose_session_ended_while_it_was_read_is_planned_again_unless_the_other_account_got_it(home):  # noqa: F811
    # Its reads ended in no word, so it counted as done, though a refusal then shows nothing.
    lost = {**SHOWN, "actor": 401}
    list_scan(list_line(403, 403, 403, check=lost), 1, 2, 3)
    list_scan(list_line(403, 200, check=lost), 4, 5, run_id="l2")
    done = [j["inputs"]["object"] for j in graph.build(fa.ENGAGEMENT)["done"] if j["profile"] == "swap"]
    assert sorted(done) == ["/api/notes/1", "/api/notes/2", "/api/notes/4", "/api/notes/5"]


def test_which_refused_reads_stay_to_be_read_is_what_the_judge_says_of_each_record():
    # The graph imports no verdict module, so it asks the record itself. For every answer a list's record can hold, an object
    # stays to be read exactly when the judge says that its refusal shows nothing, and a record the judge refuses the graph
    # refuses too.
    def read(status, seen):
        return {"status": status, "body_sha256": "e" * 64, "body_bytes": 30, "marker_seen": seen}

    reads = [read(*one) for one in ((200, True), (200, False), (204, False), (302, False), (401, False), (403, False), (403, True), (404, False),
                                    (500, False), (200, None))]
    good = {"owner": read(200, True), "actor": read(403, False), "none": read(401, False)}
    rounds = [[{"owner": o, "actor": a, "none": n}] * 3 for o in reads for a in reads for n in reads]
    rounds += [[good, good, {**good, w: one}] for w in good for one in reads] + [[good] * 2, [], None, {}, [good, good, {"owner": reads[0]}], [good, good, 7]]
    checks = [None, [], [SHOWN], [SHOWN] * 2, [SHOWN, None], [SHOWN] * 3, *([SHOWN, {**SHOWN, **moved}] for moved in (
        {"owner": 401}, {"actor": 401}, {"actor": None}, {"none": 200}, {"none": 302}))]
    said = collections.Counter()
    for one in rounds:
        for shown in (*checks, "none held"):
            row = {"error": None, "rounds": one, **({} if shown == "none held" else {"checks": shown})}
            try:
                stays = access.judge(row, marked=True, echoed=False)[1] == access.UNCHECKED
            except access.JudgeError:
                stays = "refused"
            try:
                asked = graph._refused_unshown(row, "r.json")
            except graph.GraphError:
                asked = "refused"
            assert asked == stays, row
            said[stays] += 1
    assert min(said[True], said[False], said["refused"]) > 100, said
    for broken in ({"rounds": [good] * 3}, {"error": None}, {"error": None, "rounds": [good] * 3, "seed_status": 200}):
        with pytest.raises(access.JudgeError):
            access.judge(broken, marked=True, echoed=False)
        with pytest.raises(graph.GraphError, match="with an answer out of form"):
            graph._refused_unshown(broken, "r.json")


# --- the report -------------------------------------------------------------------------------------------------------

def test_a_report_says_what_a_list_did_not_read_and_prints_no_marker(home, verified):  # noqa: F811
    from knight import report

    list_scan(list_line(403, 200, "timeout", "not_read", "not_read", stopped="session", check={**SHOWN, "actor": 401}), 1, 2, 3, 4, 5)
    list_scan(list_line(403, 403), 6, 7, run_id="l2")
    verify_now(verified)
    notes = Path(__file__).parent / "fixtures" / "report" / "notes-lab.yaml"
    model = report.build(fa.ENGAGEMENT, verified[0], None, report.load_notes(notes))
    for m, tier in ((model, "full"), (report.sanitize(model, fa.ENGAGEMENT), "sanitized")):
        raw = report.render(m, tier)
        text = raw.decode() if isinstance(raw, bytes) else str(raw)
        path, _ = report.write(m, tier, raw)
        assert report.lint(path, fa.ENGAGEMENT, pub=verified[2], scope=verified[3], notes=notes) == [], tier
        # The renderer puts a backslash before punctuation, so a marker's dashes are looked for in the plain text.
        plain = text.replace("\\", "")
        assert "juice-shop.lab.test" in plain or tier == "sanitized"
        (cut,) = [x for x in plain.splitlines() if "List not read whole" in x]
        assert "of 5 objects, 2 not read and 1 ended in an error; it stopped when the check page no longer showed both accounts signed in" in cut
        assert "None of these says that the other account was refused" in cut and MARKER not in plain and fa.BODY not in plain, tier
        # The verdict names the call it rests on as what it is, a list.
        assert "judged on the list call's own record at audit chain entry" in plain and "swap call's own record" not in plain, tier
        assert report.LIST_LIMIT in plain and report.SWAP_LIMIT not in plain, tier
        # Object 2's own reads stand beside its verdict, not the first object's.
        (told,) = [x for x in plain.splitlines() if "Differential:" in x]
        assert "403" not in told and told.count("200") >= 3, told
