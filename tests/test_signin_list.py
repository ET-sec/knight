"""The two-account read of a list: one call signs in as two test accounts once and reads
up to 25 objects, and each object stands on a proof of its own, so a session that ends or an odd reply costs what it touched."""

from __future__ import annotations

import io
import json
import subprocess
import sys
import types
from typing import Any

import childenv
import pytest
import test_signin as ts
from test_signin import CHECK_PATH, MARKER, NONCE, SHOWN, Account, lab, tool  # noqa: F401 - fixtures

from knight import parse, parsers
from knight.verify import access

LINE_KEYS = ["owner_signin_status", "actor_signin_status", "check", "objects", "stopped", "error", "nonce"]
ROW_KEYS = ["rounds", "check", "ended"]


@pytest.fixture(autouse=True)
def _child_home(tmp_path):
    ts.HOME.append(tmp_path)
    yield
    ts.HOME.pop()


def pairs(count: int) -> list[dict[str, str]]:
    return [{"object": f"/api/notes/{n}", "marker": f"{MARKER}-{n}"} for n in range(1, count + 1)]


def word(objects: Any) -> str:
    return json.dumps(objects, separators=(",", ":"), sort_keys=True, ensure_ascii=True)


def list_argv(port: int, objects: Any, /, **change: str | None) -> list[str]:
    """The list mode's arguments: the swap mode's without its method, path and marker, then the one word of the list."""
    given = {"request_method": None, "request_path": None, "marker": None, **change}
    out = ts.swap_argv(port, **given)
    return ["--swaplist", *out[1:], "--objects", objects if isinstance(objects, str) else word(objects)]


def run_list(args: list[str], stdin: bytes) -> tuple[bytes, dict[str, Any]]:
    proc = subprocess.run([sys.executable, "-B", str(ts.SCRIPT), *args], input=stdin, capture_output=True, timeout=120, check=False,
                          env=childenv.child_env(ts.HOME[-1]))
    assert proc.returncode == 0 and proc.stderr == b"", proc.stderr[:300]
    assert proc.stdout.endswith(b"\n") and proc.stdout.count(b"\n") == 1, proc.stdout[:300]
    line = json.loads(proc.stdout)
    assert list(line) == LINE_KEYS and NONCE.fullmatch(line["nonce"])
    assert all(list(row) == ROW_KEYS for row in line["objects"] or [])
    parse.swaplist_v1(proc.stdout)
    return proc.stdout, line


def in_process(mod: Any, capsys: Any, monkeypatch: Any, args: list[str], stdin: bytes) -> dict[str, Any]:
    """One run of the list mode in this process: exit 0 and one line the parser takes."""
    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(buffer=types.SimpleNamespace(raw=io.BytesIO(stdin))))
    code = mod.main(args)
    out, err = capsys.readouterr()
    assert code == 0 and err == "" and out.count("\n") == 1, (out, err)
    parse.swaplist_v1(out.encode())
    return json.loads(out)


def object_page(owner: Account, actor: Account, n: int, reads: bool = False):
    """Object `n` of the owner's: its marker for the owner, for the actor too when `reads`, and a refusal for anyone else."""
    def page(head: bytes, body: bytes) -> bytes:
        if f"token={owner.session}".encode() in head or (reads and f"token={actor.session}".encode() in head):
            return ts.reply(200, (), json.dumps({"text": f"{MARKER}-{n}"}).encode())
        return ts.reply(403 if b"token=" in head else 401, (), b"{}")
    return page


def world(owner: Account, actor: Account, count: int, reads: tuple[int, ...] = ()) -> dict:
    replies = ts.two_accounts(owner, actor)
    return replies | {("GET", f"/api/notes/{n}"): object_page(owner, actor, n, n in reads) for n in range(1, count + 1)}


def verdicts(out: bytes) -> list[tuple[str, str]]:
    """Each object's verdict, as knight verify reads it from the call's record."""
    return [access.judge({**r, "error": r["ended"]}, marked=True, echoed=False) for r in parse.swaplist_v1(out)]


# --- the tool ---------------------------------------------------------------------------------------------------------

def test_a_list_signs_in_twice_and_proves_both_sessions_before_the_first_object_and_after_each(lab):  # noqa: F811
    owner, actor = Account(), Account()
    with lab(world(owner, actor, 3, reads=(2,)), counted=True) as server:
        out, line = run_list(list_argv(server.port, pairs(3)), owner.stdin() + actor.stdin())
        asked = [r[0].split(b" ", 2)[:2] for r in server.requests]
    assert line["error"] is None and line["stopped"] is None and line["check"] == SHOWN
    assert [row["check"] for row in line["objects"]] == [SHOWN] * 3 and {len(row["rounds"]) for row in line["objects"]} == {3}
    check = [[b"GET", CHECK_PATH.encode()]] * 3
    assert asked == [[b"POST", ts.SIGNIN_PATH.encode()]] * 2 + check + [
        step for n in (1, 2, 3) for step in ([[b"GET", f"/api/notes/{n}".encode()]] * 9 + check)]
    # The actor reads object 2 alone, and each object is judged on its own reads and its own two checks.
    assert verdicts(out) == [("not_reproduced", access.ACTOR_REFUSED), ("reproduced", access.ACTOR_READS), ("not_reproduced", access.ACTOR_REFUSED)]
    assert not any(secret.encode() in out for secret in [*owner.all(), *actor.all()]) and MARKER.encode() not in out and b"/api/notes" not in out


def test_a_session_that_ends_at_an_object_costs_that_object_and_the_rest_and_no_earlier_one(lab):  # noqa: F811
    owner, actor = Account(), Account()
    state = {"over": False}
    known = ts.signed_in_only(owner, actor)

    def ending(head: bytes, body: bytes) -> bytes:
        state["over"] = True
        return object_page(owner, actor, 3)(head, body)

    def page(head: bytes, body: bytes) -> bytes:
        return ts.reply(401, (), b"expired") if state["over"] and actor.session.encode() in head else known(head, body)

    with lab(world(owner, actor, 5) | {("GET", "/api/notes/3"): ending, ("GET", CHECK_PATH): page}, counted=True) as server:
        out, line = run_list(list_argv(server.port, pairs(5)), owner.stdin() + actor.stdin())
        read = {r[0].split(b" ", 2)[1] for r in server.requests}
    assert line["error"] is None and line["stopped"] == "session" and line["objects"][2]["check"] == {**SHOWN, "actor": 401}
    assert [row["ended"] for row in line["objects"]] == [None, None, None, "not_read", "not_read"]
    assert b"/api/notes/4" not in read and b"/api/notes/5" not in read
    assert verdicts(out) == [("not_reproduced", access.ACTOR_REFUSED)] * 2 + [("inconclusive", access.UNCHECKED)] + [("inconclusive", access.UNFINISHED)] * 2


def test_an_odd_reply_at_one_object_ends_that_object_alone_and_two_in_a_row_end_the_list(lab):  # noqa: F811
    owner, actor = Account(), Account()
    odd = b"not http\r\n\r\n"
    with lab(world(owner, actor, 3) | {("GET", "/api/notes/2"): odd}, counted=True) as server:
        out, line = run_list(list_argv(server.port, pairs(3)), owner.stdin() + actor.stdin())
    assert line["error"] is None and line["stopped"] is None and [row["ended"] for row in line["objects"]] == [None, "bad_reply", None]
    assert [v[0] for v in verdicts(out)] == ["not_reproduced", "inconclusive", "not_reproduced"]
    with lab(world(owner, actor, 5) | {("GET", f"/api/notes/{n}"): odd for n in (2, 3)}, counted=True) as server:
        _, line = run_list(list_argv(server.port, pairs(5)), owner.stdin() + actor.stdin())
    assert line["stopped"] == "replies" and [row["ended"] for row in line["objects"]] == [None, "bad_reply", "bad_reply", "not_read", "not_read"]


def test_a_list_that_finished_no_object_ends_in_the_first_ones_word(lab):  # noqa: F811
    owner, actor = Account(), Account()
    with lab(world(owner, actor, 0) | {("GET", f"/api/notes/{n}"): b"not http\r\n\r\n" for n in (1, 2, 3)}, counted=True) as server:
        _, line = run_list(list_argv(server.port, pairs(3)), owner.stdin() + actor.stdin())
    assert line["error"] == "bad_reply" and line["stopped"] == "replies" and [r["ended"] for r in line["objects"]] == ["bad_reply", "bad_reply", "not_read"]


def test_no_object_is_started_with_less_time_left_than_one_may_take(tool, lab, capsys, monkeypatch):  # noqa: F811
    # The clock is the tool's own; it jumps once object 2 was read, so object 3 is said as not read and is never asked for.
    owner, actor = Account(), Account()
    state = {"late": 0.0}
    monkeypatch.setattr(tool, "list_clock", lambda: state["late"])

    def second(head: bytes, body: bytes) -> bytes:
        state["late"] = float(tool.LIST_SECONDS - tool.OBJECT_SECONDS + 1)
        return object_page(owner, actor, 2)(head, body)

    with lab(world(owner, actor, 3) | {("GET", "/api/notes/2"): second}, counted=True) as server:
        line = in_process(tool, capsys, monkeypatch, list_argv(server.port, pairs(3)), owner.stdin() + actor.stdin())
        read = {r[0].split(b" ", 2)[1] for r in server.requests}
    assert line["stopped"] == "time" and [row["ended"] for row in line["objects"]] == [None, None, "not_read"] and b"/api/notes/3" not in read


def test_the_lists_time_holds_its_sign_ins_its_first_check_and_one_object_at_the_slowest(tool):  # noqa: F811
    one = (tool.ROUNDS + 1) * len(tool.SWAP_WHO) * tool.DEADLINE_SECONDS + (tool.ROUNDS - 1) * tool.GAP_SECONDS
    assert tool.OBJECT_SECONDS == one == 242
    assert (2 + len(tool.SWAP_WHO)) * tool.DEADLINE_SECONDS + tool.OBJECT_SECONDS < tool.LIST_SECONDS < 900


@pytest.mark.parametrize("objects", [
    [], pairs(26), [pairs(1)[0]] * 2, [{"object": "/api/notes/1"}], [{**pairs(1)[0], "method": "PUT"}], [["/api/notes/1", MARKER]],
    [{"object": "//elsewhere.knight-lab.test/x", "marker": MARKER}], [{"object": "/a b", "marker": MARKER}], [{"object": "/a", "marker": "short"}],
    [{"object": 7, "marker": MARKER}], {"object": "/a", "marker": MARKER}, "not json", "[" * 5000, '[{"object":"/a","marker":"' + MARKER + '"}]'])
def test_a_list_out_of_form_is_refused_before_any_connection(lab, objects):  # noqa: F811
    # The last one is a good pair spelled another way than the harness spells it, so one list has one argument hash.
    owner, actor = Account(), Account()
    with lab(world(owner, actor, 1)) as server:
        _, line = run_list(list_argv(server.port, objects), owner.stdin() + actor.stdin())
        assert server.connections == 0
    assert line == {**dict.fromkeys(LINE_KEYS), "error": "bad_argument", "nonce": line["nonce"]}


@pytest.mark.parametrize("change", [{"request_path": "/api/notes/1"}, {"marker": MARKER}, {"request_method": "GET"}])
def test_a_list_takes_no_single_object_beside_it(lab, change):  # noqa: F811
    owner, actor = Account(), Account()
    with lab(world(owner, actor, 1)) as server:
        _, line = run_list(list_argv(server.port, pairs(1), **change), owner.stdin() + actor.stdin())
        assert server.connections == 0
    assert line["error"] == "bad_argument"


def test_a_list_whose_second_account_is_not_signed_in_reads_no_object(lab):  # noqa: F811
    owner, actor = Account(), Account()
    with lab(world(owner, actor, 2) | {("GET", CHECK_PATH): ts.signed_in_only(owner)}, counted=True) as server:
        _, line = run_list(list_argv(server.port, pairs(2)), owner.stdin() + actor.stdin())
        assert not any(b"/api/notes" in r[0] for r in server.requests)
    assert line["error"] == "check_refused" and line["objects"] is None and line["check"] == {**SHOWN, "actor": 401}


def test_a_list_zeroes_every_buffer_and_prints_a_fault_alone(tool, lab, capsys, monkeypatch):  # noqa: F811
    owner, actor = Account(), Account()
    zeroed: list[int] = []
    real = tool.zero
    monkeypatch.setattr(tool, "zero", lambda b: (zeroed.append(len(b)), real(b))[1])
    with lab(world(owner, actor, 2), counted=True) as server:
        in_process(tool, capsys, monkeypatch, list_argv(server.port, pairs(2)), owner.stdin() + actor.stdin())
        whole = len(zeroed)

        def broken(*a: Any, **k: Any) -> Any:
            raise RuntimeError("a fault the test makes")
        monkeypatch.setattr(tool, "swap_read", broken)
        line = in_process(tool, capsys, monkeypatch, list_argv(server.port, pairs(2)), owner.stdin() + actor.stdin())
    assert whole > 2 * 12 and line == {**dict.fromkeys(LINE_KEYS), "error": "fault", "nonce": line["nonce"]}


def test_a_list_holds_one_objects_replies_at_a_time(tool, lab, capsys, monkeypatch):  # noqa: F811
    # The container has 128 MiB and one reply may hold 1 MiB, so 25 objects' replies kept to the end would not fit.
    owner, actor = Account(), Account()
    most: list[int] = []
    real = tool.swap_read
    monkeypatch.setattr(tool, "swap_read", lambda a, session, held: (most.append(len(held)), real(a, session, held))[1])
    with lab(world(owner, actor, 4), counted=True) as server:
        in_process(tool, capsys, monkeypatch, list_argv(server.port, pairs(4)), owner.stdin() + actor.stdin())
    assert len(most) == 36 and max(most[27:]) == max(most[9:18]) == max(most[:9])


# --- the parser -------------------------------------------------------------------------------------------------------

READ = {"status": 200, "body_sha256": "b" * 64, "body_bytes": 17, "marker_seen": True}
ROUND = {"owner": READ, "actor": {**READ, "status": 403, "marker_seen": False}, "none": {**READ, "status": 401, "marker_seen": False}}
DONE = {"rounds": [ROUND] * 3, "check": SHOWN, "ended": None}
UNREAD = {"rounds": None, "check": None, "ended": "not_read"}
ODD = {"rounds": [ROUND], "check": SHOWN, "ended": "timeout"}
GOOD = {"owner_signin_status": 200, "actor_signin_status": 200, "check": SHOWN, "objects": [DONE, ODD, DONE], "stopped": None, "error": None, "nonce": "c" * 64}


def as_bytes(line: Any) -> bytes:
    return json.dumps(line).encode() + b"\n"


def test_swaplist_v1_gives_one_record_an_object_in_the_two_account_reads_own_form():
    rows = parse.swaplist_v1(as_bytes(GOOD))
    assert [r["object"] for r in rows] == [1, 2, 3] and [r["ended"] for r in rows] == [None, "timeout", None]
    assert all(r["checks"] == [SHOWN, SHOWN] and r["error"] is None and r["stopped"] is None for r in rows)
    assert set(rows[0]) == {*parse.SWAP_KEYS, "object", "ended", "stopped"} and rows[0]["rounds"] == [ROUND] * 3
    parsers.check_records("swaplist_v1", rows)
    # Two odd ones at the very end stopped nothing, so the line says nothing of a stop.
    assert [r["ended"] for r in parse.swaplist_v1(as_bytes({**GOOD, "objects": [DONE, ODD, ODD]}))] == [None, "timeout", "timeout"]
    # A call that ended before any object still gives one record, which says how each password fared.
    (row,) = parse.swaplist_v1(as_bytes({**dict.fromkeys(LINE_KEYS), "owner_signin_status": 401, "error": "login_refused", "nonce": "c" * 64}))
    assert row["object"] is None and row["error"] == "login_refused" and row["owner_signin_status"] == 401


@pytest.mark.parametrize("change", [
    {"objects": []}, {"objects": [DONE] * 26}, {"objects": {}}, {"objects": None}, {"stopped": "tired"}, {"error": "tired"}, {"nonce": "C" * 64},
    {"check": {**SHOWN, "actor": 401}}, {"check": None}, {"check": {**SHOWN, "none": None}}, {"actor_signin_status": 401}, {"owner_signin_status": None},
    {"objects": [UNREAD, DONE], "stopped": "time"}, {"objects": [DONE, UNREAD]}, {"stopped": "time"}, {"stopped": "session"}, {"stopped": "replies"},
    {"objects": [DONE, {**DONE, "check": {**SHOWN, "actor": 401}}, DONE]}, {"objects": [DONE, ODD, ODD, DONE]},
    {"objects": [ODD, {**ODD, "ended": "refused"}, UNREAD], "stopped": "replies"},
    {"objects": [ODD, UNREAD], "stopped": "time", "error": "refused"}, {"error": "timeout"}, {"error": "fault"},
    {"objects": [{**DONE, "rounds": [ROUND] * 2}]}, {"objects": [{**ODD, "rounds": [ROUND] * 3}]}, {"objects": [{**DONE, "ended": "login_refused"}]},
    {"objects": [{**DONE, "ended": "not_read"}], "stopped": "time"}, {"objects": [{**DONE, "check": None}]},
    {"objects": [{**DONE, "rounds": [{**ROUND, "none": {**READ, "marker_seen": None}}] * 3}]},
    {"objects": [{**DONE, "extra": 1}]}, {"objects": [[1]]}])
def test_swaplist_v1_refuses_a_line_whose_values_do_not_agree(change):
    with pytest.raises(parse.ParseError) as refused:
        parse.swaplist_v1(as_bytes({**GOOD, **change}))
    assert str(refused.value).startswith("swap list output") and "c" * 64 not in str(refused.value)


@pytest.mark.parametrize("data", [b"", b"[]\n", b"{}\n", as_bytes(GOOD)[:-1], as_bytes(GOOD) * 2, b"\xef\xbb\xbf" + as_bytes(GOOD),
                                  as_bytes(GOOD).replace(b'"stopped"', b'"error": null, "stopped"', 1), b"\xff\n", b"null\n", b"7\n"])
def test_swaplist_v1_refuses_anything_but_its_one_line(data):
    with pytest.raises(parse.ParseError):
        parse.swaplist_v1(data)


def test_the_lists_words_and_bounds_are_the_tools(tool):  # noqa: F811
    assert (parse.SWAPLIST_KEYS, parse.SWAPLIST_ROW_KEYS) == (tool.SWAPLIST_KEYS, tool.SWAPLIST_ROW_KEYS) == (tuple(LINE_KEYS), tuple(ROW_KEYS))
    assert parse.SWAPLIST_MOST == tool.OBJECTS_MOST == 25 and parse.SWAPLIST_STOPPED == tool.LIST_STOPPED == ("time", "session", "replies")
    assert parse.SWAPLIST_ENDED == (*tool.OBJECT_WORDS, tool.NOT_READ) and set(tool.OBJECT_WORDS) < set(parse.SWAP_ERRORS)
