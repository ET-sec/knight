"""The upgrade mode's parser: parse.upgrade_v1 reads the one line signin.py --upgrade prints
and keeps it whole once every value is checked and the values agree, so no header, cookie attribute, head or session a
target sent can ride in a record.

Each test of the parser failed before the fix: knight.parse had no upgrade_v1. Commit 3b adds the finding the record
gives, after the parser's tests. Every line but the real tool's is built by hand in the shape the tool prints; none is
recorded.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import json
import re
from pathlib import Path
from typing import Any

import pytest
import sealed

from knight import audit, findings, parse, run
from test_findings_access import forged, judged_scan, swap_line, verdicts, verify_now
from test_run import home, verified  # noqa: F401  # fixtures
from test_run_signin import ADMIN, COOKIE_CUSTOMER, UPGRADE, signed_scope, upgrade_world, world  # noqa: F401  # upgrade_world and world are fixtures
from test_signin import (SCRIPT, Account, WSLab, authority, cookie_reply, fetch_metadata_socket, header_values, origin_checked_socket,  # noqa: F401
                         reply, switching, tool, upgrade_argv, upgrade_in_process)

NONCE = "c" * 64
HEAD = hashlib.sha256(b"HTTP/1.1 101 Switching Protocols\r\n\r\n").hexdigest()
REQUEST = hashlib.sha256(b"GET /ws HTTP/1.1\r\n\r\n").hexdigest()
WORDS = {"samesite": "lax", "secure": True, "partitioned": False, "path": "covers", "kept": True}
NULL_WORDS = dict.fromkeys(WORDS)


def handshake(status: int = 101, **change) -> dict:
    """One handshake as the tool prints it: a 101 whose accept checks, or `status` with accept_ok null otherwise."""
    shake = {"status": status, "upgrade_ok": status == 101, "accept_ok": True if status == 101 else None,
             "head_sha256": HEAD, "head_bytes": 120, "request_sha256": REQUEST}
    return {**shake, **change}


WHO = ("own", "foreign_plain", "foreign_fetch", "none")


def one_round(**who) -> dict:
    """One round as the tool prints it: the own handshake, the signed-in foreign one without and with
    Fetch Metadata, and the one with no session, each a 101 but the last."""
    return {key: who.get(key, handshake(403) if key == "none" else handshake()) for key in WHO}


def line(**change) -> dict:
    """An upgrade run that signed in, read the five words and finished three rounds, with `change` over it."""
    whole = {"signin_status": 200, **WORDS, "rounds": [one_round() for _ in range(3)], "error": None, "nonce": NONCE}
    return {**copy.deepcopy(whole), **change}


def data(row: dict) -> bytes:
    return json.dumps(row, separators=(",", ":")).encode() + b"\n"


def refused(row: dict) -> str:
    with pytest.raises(parse.ParseError) as caught:
        parse.upgrade_v1(data(row))
    return str(caught.value)


def test_upgrade_v1_keeps_the_tools_own_line(tool, capsys, monkeypatch):
    # The real tool in this process against a loopback lab: three whole rounds, a sign-in answered 401, a step whose
    # session is a bearer, a reply head past the tool's bound in the first handshake, a handshake answered with a status
    # past 599, and a sign-in answered with one. In the upgrade mode a sign-in or handshake status past
    # 599 ends the run as bad_reply, the sign-in's printed as null, so upgrade_v1 never refuses a line the tool printed.
    # Each line the tool printed is the parser's one record, whole and in the tool's key order.
    acct = Account()
    runs = [
        (acct.signed_in(), None, {}),
        (reply(401, (), b"{}"), None, {}),
        (acct.signed_in(), None, {"session_kind": "bearer"}),
        (acct.signed_in(), switching(extra=b"X-Pad: " + b"a" * 20000 + b"\r\n"), {}),
        (acct.signed_in(), lambda head: b"HTTP/1.1 600 Odd\r\nContent-Length: 0\r\n\r\n", {}),
        (reply(600, (), b"", "Odd"), None, {}),
    ]
    errors = []
    statuses = []
    for signin, upgrade, change in runs:
        with WSLab(signin, upgrade) as server:
            out, _ = upgrade_in_process(tool, capsys, monkeypatch, upgrade_argv(server.port, **change), acct.stdin())
        record = json.loads(out)
        assert parse.upgrade_v1(out.encode()) == [record]
        assert list(parse.upgrade_v1(out.encode())[0]) == list(tool.UPGRADE_KEYS)
        errors.append(record["error"])
        statuses.append(record["signin_status"])
    assert errors == [None, "login_refused", "not_cookie_session", "head_too_large", "bad_reply", "bad_reply"]
    assert statuses[-1] is None


@pytest.mark.parametrize(("signin", "status", "error"), [
    (b"HTTP/1.1 600 Odd\r\nContent-Length: 2000000\r\n\r\n", None, "bad_reply"),
    (b"HTTP/1.1 600 Odd\r\n Folded: x\r\nContent-Length: 0\r\n\r\n", None, "bad_reply"),
    (b"HTTP/1.1 999 Odd\r\nContent-Length: 10\r\n\r\n", None, "bad_reply"),
    (b"HTTP/1.1 599 Odd\r\nContent-Length: 2000000\r\n\r\n", 599, "reply_too_large"),
    (reply(599, (), b"", "Odd"), 599, "no_session"),
], ids=["too_large", "folded", "timeout", "599_too_large", "599_whole"])
def test_a_sign_in_past_599_the_reader_stops_on_is_printed_null_with_bad_reply(tool, capsys, monkeypatch, signin,
                                                                               status, error):
    # The reader keeps a sign-in's status once its line is read, then
    # may stop on what follows: a length past the tool's bound, a folded header line, a body that never comes (the
    # tool's times cut to one second here). Whatever the reader's word, a status past 599 is printed as null with
    # bad_reply and no handshake is sent, so upgrade_v1 keeps the line. 599 is the edge: kept as it is, with the
    # reader's own word or no_session.
    monkeypatch.setattr(tool, "DEADLINE_SECONDS", 1)
    monkeypatch.setattr(tool, "SOCKET_SECONDS", 1)
    acct = Account()
    with WSLab(signin) as server:
        out, _ = upgrade_in_process(tool, capsys, monkeypatch, upgrade_argv(server.port), acct.stdin())
    record = json.loads(out)
    assert parse.upgrade_v1(out.encode()) == [record]
    assert (record["signin_status"], record["error"], record["rounds"]) == (status, error, None)
    assert len(server.connections) == 1


def test_upgrade_v1_refuses_a_line_with_a_missing_round():
    # The control: three rounds and no error are kept.
    assert parse.upgrade_v1(data(line())) == [line()]
    whole = line()
    assert "rounds" in refused(dict(whole, rounds=whole["rounds"][:2]))
    # Three rounds with an error word, and four rounds, are refused too.
    assert "rounds" in refused(dict(whole, error="timeout"))
    assert "rounds" in refused(dict(whole, rounds=[one_round() for _ in range(4)]))
    # A round of the three handshakes, one that lacks the sessionless handshake, and the four out of order.
    old = {"own": handshake(), "foreign": handshake(), "none": handshake(403)}
    short = {key: one_round()[key] for key in WHO[:3]}
    turned = {key: one_round()[key] for key in ("own", "foreign_fetch", "foreign_plain", "none")}
    for bad in (old, short, turned):
        assert "rounds" in refused(dict(whole, rounds=[one_round(), bad, one_round()])), list(bad)


def test_upgrade_v1_refuses_cookie_words_that_do_not_agree_with_rounds():
    # The controls: a run that ended before the sign-in gave a session has no words and no rounds, and one that ended
    # in its first handshake has the words and an empty list.
    assert parse.upgrade_v1(data(line(**NULL_WORDS, rounds=None, signin_status=401, error="no_session")))
    assert parse.upgrade_v1(data(line(rounds=[], error="refused")))
    # Words with no rounds, rounds with no words, and four words set with one null.
    assert "samesite" in refused(line(rounds=None, signin_status=401, error="no_session"))
    assert "samesite" in refused(line(**NULL_WORDS))
    for key in WORDS:
        assert "samesite" in refused(line(**{key: None})), key


def test_upgrade_v1_refuses_an_accept_flag_that_does_not_agree_with_the_status():
    whole = line()
    assert parse.upgrade_v1(data(dict(whole, rounds=[one_round(own=handshake(accept_ok=False))] * 3)))
    # accept_ok null on a 101, a bool on a 403, and a word in its place.
    for shake in (handshake(accept_ok=None), handshake(403, accept_ok=False), handshake(accept_ok="true")):
        assert "accept_ok" in refused(dict(whole, rounds=[one_round(own=shake)] * 3)), shake
    # upgrade_ok is true or false on every handshake, never null.
    assert "upgrade_ok" in refused(dict(whole, rounds=[one_round(foreign_fetch=handshake(upgrade_ok=None))] * 3))


@pytest.mark.parametrize("key, value", [
    ("samesite", "None"), ("samesite", "lax; Secure"), ("path", "maybe"), ("path", "/ws"), ("error", "no_cookie_here"),
    ("secure", "yes"), ("kept", 1),
])
def test_upgrade_v1_refuses_a_word_outside_each_closed_list(key, value):
    row = line(**{key: value}) if key != "error" else line(rounds=[], error=value)
    why = refused(row)
    assert key in why and not (isinstance(value, str) and value in why), why


@pytest.mark.parametrize("change", [
    {"signin_status": 200, "error": "not_cookie_session", "rounds": None, **NULL_WORDS},
    {"error": "head_too_large", "rounds": None, **NULL_WORDS},
    {"error": "reply_too_large", "rounds": []},
    {"error": "no_session", "rounds": []},
    {"error": "redirect", "rounds": None, **NULL_WORDS},
    {"signin_status": None, "error": "no_session", "rounds": None, **NULL_WORDS},
    {"signin_status": 200, "error": "fault", "rounds": None, **NULL_WORDS},
    {"signin_status": 401, "rounds": []},
    {"error": "check_refused", "rounds": []},
])
def test_upgrade_v1_refuses_an_error_that_does_not_agree(change):
    why = refused(line(**change))
    assert "error" in why or "rounds" in why, why


def test_upgrade_v1_keeps_each_error_where_the_tool_can_print_it():
    # The controls for the refusals above, one line per word as upgrade() in signin.py can end.
    before = dict(signin_status=None, rounds=None, **NULL_WORDS)
    kept = [
        *(line(**before, error=word) for word in (*parse.SIGNIN_BEFORE, "not_cookie_session", "fault")),
        *(line(**before, error=word) for word in ("refused", "tls_failed", "timeout", "bad_reply")),
        *(line(signin_status=200, rounds=None, **NULL_WORDS, error=word) for word in (*parse.SIGNIN_SESSION_ERRORS[1:], "reply_too_large")),
        *(line(signin_status=status, rounds=None, **NULL_WORDS, error="login_refused") for status in (401, 403)),
        line(signin_status=302, rounds=None, **NULL_WORDS, error="redirect"),
        *(line(rounds=[one_round()] * n, error=word) for n in (0, 1, 2)
          for word in ("refused", "tls_failed", "timeout", "bad_reply", "head_too_large")),
    ]
    assert parse.SIGNIN_SESSION_ERRORS[0] == "login_refused"
    for row in kept:
        assert parse.upgrade_v1(data(row)) == [row], row


@pytest.mark.parametrize("size", [0, -1, 16385, True])
def test_upgrade_v1_refuses_a_head_length_out_of_range(size):
    whole = line()
    assert parse.upgrade_v1(data(dict(whole, rounds=[one_round(none=handshake(403, head_bytes=16384))] * 3)))
    assert "head_bytes" in refused(dict(whole, rounds=[one_round(none=handshake(403, head_bytes=size))] * 3))


def test_upgrade_v1_refuses_a_status_or_hash_out_of_form_and_a_key_of_its_own():
    whole = line()
    assert "status" in refused(dict(whole, rounds=[one_round(own=handshake(status=99))] * 3))
    assert "status" in refused(dict(whole, rounds=[one_round(own=handshake(status="101"))] * 3))
    assert "head_sha256" in refused(dict(whole, rounds=[one_round(own=handshake(head_sha256=HEAD.upper()))] * 3))
    assert "request_sha256" in refused(dict(whole, rounds=[one_round(own=handshake(request_sha256=None))] * 3))
    assert "nonce" in refused(dict(whole, nonce="C" * 64))
    assert "signin_status" in refused(dict(whole, signin_status=600))
    # A head kept beside a handshake, and a session beside the record.
    assert refused(dict(whole, rounds=[one_round(own=handshake(head="HTTP/1.1 101"))] * 3))
    assert refused({**whole, "session": "lab-canary-0123456789abcdef"})
    # A second line, and a key written twice.
    for raw in (data(whole) + data(whole), data(whole)[:-2] + b',"error":"timeout"}\n'):
        with pytest.raises(parse.ParseError):
            parse.upgrade_v1(raw)


# The mutation run of commits 2, 2b and 3a found the checks below standing alone: each case is a line no later check
# refuses, so with its own check weakened the parser kept it, or raised something other than ParseError.


@pytest.mark.parametrize("key", ["status", "head_sha256", "head_bytes"])
def test_upgrade_v1_refuses_a_handshake_value_that_is_null(key):
    whole = line()
    assert key in refused(dict(whole, rounds=[one_round(foreign_plain={**handshake(403), key: None})] * 3))


def test_upgrade_v1_refuses_a_line_outside_its_envelope():
    good = data(line())
    assert parse.upgrade_v1(good) == [line()]
    # Spaces inside the object are JSON, so the padded line reads whole unless its size is refused first.
    padded = good[:1] + b" " * (parse.MAX_INPUT - len(good) + 1) + good[1:]
    cases = [
        ("is larger than", padded),
        ("byte order mark", parse.UTF8_BOM + good),
        ("does not end with a line feed", good[:-1] + b" "),
        ("white space", b" " + good),
        ("white space", good[:-1] + b"\r\n"),
        # A carriage return or a line feed inside the object is JSON white space, so only the line's own check refuses it.
        ("white space", good[:-2] + b"\r}\n"),
        ("white space", good[:-2] + b"\n}\n"),
        ("holds a key twice", good[:-2] + b',"nonce":"' + NONCE.encode() + b'"}\n'),
        ("is not an object", data(list(parse.UPGRADE_KEYS))),
    ]
    for words, raw in cases:
        with pytest.raises(parse.ParseError) as caught:
            parse.upgrade_v1(raw)
        assert words in str(caught.value), (words, raw[:40])


def test_upgrade_v1_refuses_rounds_that_are_no_list_or_too_many_with_an_error():
    assert parse.upgrade_v1(data(line(rounds=[], error="refused")))
    # An empty object in the list's place, and four rounds that end in an error, which the error check lets through.
    assert "rounds is not a list" in refused(line(rounds={}, error="refused"))
    assert "rounds is not a list" in refused(line(rounds=[one_round() for _ in range(4)], error="timeout"))


def test_upgrade_v1_refuses_rounds_or_a_redirect_with_a_sign_in_status_that_cannot_give_them():
    # Rounds after a sign-in answered outside 2xx, or with no sign-in status at all, and a redirect with none.
    assert "rounds does not agree with signin_status" in refused(line(signin_status=401, rounds=[], error="refused"))
    assert "rounds does not agree with signin_status" in refused(line(signin_status=None, rounds=[], error="refused"))
    redirect = line(signin_status=None, **NULL_WORDS, rounds=None, error="redirect")
    assert "error does not agree with signin_status" in refused(redirect)


def _tool_constants(*names: str) -> dict:
    """These module constants of containers/signin/signin.py, each a tuple of literals, read from its source."""
    tree = ast.parse(SCRIPT.read_text(encoding="utf-8"))
    return {t.id: ast.literal_eval(n.value) for n in tree.body if isinstance(n, ast.Assign)
            for t in n.targets if isinstance(t, ast.Name) and t.id in names}


def test_the_tool_and_the_parser_hold_one_word_list_and_one_key_list(tool):
    consts = _tool_constants("UPGRADE_KEYS", "HANDSHAKE_KEYS", "UPGRADE_WHO")
    assert (consts["UPGRADE_KEYS"], consts["HANDSHAKE_KEYS"], consts["UPGRADE_WHO"]) == (
        parse.UPGRADE_KEYS, parse.UPGRADE_HANDSHAKE_KEYS, parse.UPGRADE_WHO)
    assert parse.UPGRADE_WHO == WHO
    assert tool.UPGRADE_ERRORS == parse.UPGRADE_ERRORS
    assert (tool.ROUNDS, tool.UPGRADE_HEAD_MAX) == (parse.UPGRADE_ROUNDS, parse.UPGRADE_HEAD_MAX)
    # The upgrade sends no check, so it ends with every word of the sign-in's but check_refused and check_open, which the seed can end with.
    assert parse.UPGRADE_ERRORS == (*(w for w in parse.SIGNIN_ERRORS if w not in ("check_refused", "check_open")), "not_cookie_session", "head_too_large")
    assert parse.UPGRADE_BEFORE == (*parse.SIGNIN_BEFORE, "not_cookie_session")
    assert tuple(w.decode() for w in tool.SAMESITE_WORDS) == parse.UPGRADE_SAMESITE[:3]
    assert parse.UPGRADE_SAMESITE == ("none", "lax", "strict", "absent", "other") and parse.UPGRADE_PATH == ("covers", "outside")


# --- The judge (verify/upgrade.py) ------------------------------------------------------------
# knight verify judges an upgrade call's own record, with the call's own signed scheme, and sends nothing. A round holds
# four handshakes: own, foreign_plain (no Fetch Metadata, Chrome's shape), foreign_fetch (marked
# cross-site, Firefox's and Safari's) and none. A handshake is up when it was answered 101 with the right accept value
# and its Upgrade and Connection headers. Each test below failed before the fix: there was no knight.verify.upgrade,
# so the import inside each test failed.

SOCKET_HOST = "juice-shop.lab.test"
# The words a browser that sends cross-site cookies sends a session cookie with to this socket, over https.
SENT = {"samesite": "none", "secure": True, "partitioned": False, "path": "covers", "kept": True}
SHAPES = ("foreign_plain", "foreign_fetch")


def judged(row: dict, scheme: str = "https") -> tuple[str, str]:
    """The judge's verdict on one upgrades row as the run loop files it: the parser's record and the call's target."""
    from knight.verify import upgrade

    assert parse.upgrade_v1(data(row)) == [row]
    return upgrade.judge({"target": SOCKET_HOST, **row}, scheme)


def four(**who: dict) -> dict:
    """One round of four handshakes: own and both foreign shapes up and none refused, with `who` over them."""
    return {"own": who.get("own", handshake()), "foreign_plain": who.get("foreign_plain", handshake()),
            "foreign_fetch": who.get("foreign_fetch", handshake()), "none": who.get("none", handshake(403))}


def rounds(*each: dict) -> list[dict]:
    return [four(**who) for who in each]


def opened(*each: dict, **words: Any) -> dict:
    """A finished upgrade line with the cookie words a browser sends cross-site (SENT, with `words` over them) and the
    rounds `each` gives, three rounds of both shapes up when none is given."""
    return line(**{**SENT, **words, "rounds": rounds(*(each or ({}, {}, {})))})


def both(status: int) -> dict:
    """Both foreign shapes answered `status` in one round."""
    return {s: handshake(status) for s in SHAPES}


def test_both_foreign_shapes_open_with_samesite_none_secure_over_https_is_reproduced_both():
    from knight.verify import upgrade

    assert judged(opened()) == ("reproduced", upgrade.ROUNDS_OPEN_BOTH)
    assert "Fetch Metadata" in upgrade.ROUNDS_OPEN_BOTH and "every round" in upgrade.ROUNDS_OPEN_BOTH
    assert all("hijack" not in getattr(upgrade, name).lower() for name in dir(upgrade) if name.isupper() and isinstance(getattr(upgrade, name), str))


def test_the_plain_shape_alone_open_is_reproduced_and_named_plain():
    from knight.verify import upgrade

    # The policy stand-in's rounds: (101, 101, 403, 401), own, plain, fetch, none.
    policy = {"foreign_fetch": handshake(403), "none": handshake(401)}
    assert judged(opened(policy, policy, policy)) == ("reproduced", upgrade.ROUNDS_OPEN_PLAIN)
    assert "Chrome" in upgrade.ROUNDS_OPEN_PLAIN and "no Fetch Metadata" in upgrade.ROUNDS_OPEN_PLAIN


def test_the_fetch_shape_open_alone_is_inconclusive_never_reproduced():
    # The no-session control carries no Fetch Metadata, so its 403 says
    # nothing of whether the marked socket needs the session; whatever the cookie, it is never reproduced.
    from knight.verify import upgrade

    marked = {"foreign_plain": handshake(403)}
    assert judged(opened(marked, marked, marked)) == ("inconclusive", upgrade.FETCH_ALONE)
    for words in ({"samesite": "lax"}, {"secure": False}, {"kept": False}, {"partitioned": True}, {"path": "outside"}):
        assert judged(opened(marked, marked, marked, **words)) == ("inconclusive", upgrade.FETCH_ALONE), words
    assert judged(opened(marked, marked, marked), "http") == ("inconclusive", upgrade.FETCH_ALONE)
    assert "Firefox" in upgrade.FETCH_ALONE and "Safari" in upgrade.FETCH_ALONE and "session" in upgrade.FETCH_ALONE


def test_the_plain_shape_open_and_the_fetch_shape_split_is_reproduced_plain():
    from knight.verify import upgrade

    up = {}
    for fetch in ({"foreign_fetch": handshake(403)}, {"foreign_fetch": handshake(429)}):
        assert judged(opened(up, fetch, up)) == ("reproduced", upgrade.ROUNDS_OPEN_PLAIN), fetch
        assert judged(opened(fetch, fetch, fetch)) == ("reproduced", upgrade.ROUNDS_OPEN_PLAIN), fetch


def test_the_fetch_shape_open_and_the_plain_shape_split_is_inconclusive_fetch_alone():
    from knight.verify import upgrade

    up = {}
    for plain in ({"foreign_plain": handshake(403)}, {"foreign_plain": handshake(429)}):
        assert judged(opened(up, plain, up)) == ("inconclusive", upgrade.FETCH_ALONE), plain
        assert judged(opened(plain, up, plain)) == ("inconclusive", upgrade.FETCH_ALONE), plain


def test_no_reproduced_reason_names_the_fetch_shape_alone():
    # The finding schema's verification.reason is a free string, so the judge's own table holds its words closed: every
    # reason it has is in exactly one result's row, and each reproduced one needs the shape with no Fetch Metadata.
    from knight.verify import upgrade

    assert tuple(upgrade.REASONS) == upgrade.RESULTS
    assert upgrade.REASONS["reproduced"] == (upgrade.ROUNDS_OPEN_PLAIN, upgrade.ROUNDS_OPEN_BOTH)
    assert upgrade.REASONS["not_reproduced"] == (upgrade.NOT_FOR_THIS_ORIGIN,)
    assert upgrade.FETCH_ALONE in upgrade.REASONS["inconclusive"] and not hasattr(upgrade, "ROUNDS_OPEN_FETCH")
    words = [getattr(upgrade, name) for name in dir(upgrade) if name.isupper() and isinstance(getattr(upgrade, name), str)]
    listed = [reason for row in upgrade.REASONS.values() for reason in row]
    assert sorted(words) == sorted(listed) and len(set(listed)) == len(listed)
    assert all("no Fetch Metadata" in reason and "no session" in reason for reason in upgrade.REASONS["reproduced"])


def test_a_lax_or_strict_cookie_is_inconclusive_never_reproduced():
    from knight.verify import upgrade

    for word in ("lax", "strict"):
        assert judged(opened(samesite=word)) == ("inconclusive", upgrade.SAME_SITE), word


def test_samesite_none_without_secure_or_over_http_is_inconclusive():
    from knight.verify import upgrade

    assert judged(opened(secure=False)) == ("inconclusive", upgrade.NONE_NOT_SECURE)
    # Over http the scheme decides first, whatever the words say: no Secure cookie is set or sent there.
    assert judged(opened(), "http") == ("inconclusive", upgrade.OVER_HTTP)
    assert judged(opened(secure=False), "http") == ("inconclusive", upgrade.OVER_HTTP)


def test_a_split_between_rounds_is_inconclusive():
    from knight.verify import upgrade

    up, refused = {}, both(403)
    assert judged(opened(up, refused, up)) == ("inconclusive", upgrade.SPLIT)
    assert judged(opened(refused, up, refused)) == ("inconclusive", upgrade.SPLIT)
    # Each shape up in a round the other was not: neither is open in every round.
    plain, fetch = {"foreign_fetch": handshake(403)}, {"foreign_plain": handshake(403)}
    assert judged(opened(plain, fetch, plain)) == ("inconclusive", upgrade.SPLIT)
    # The target's own Origin refused in one round: no round can be compared, whatever the foreign ones got.
    own_refused = {"own": handshake(403)}
    assert judged(opened(up, own_refused, up)) == ("inconclusive", upgrade.NO_CONTROL)
    assert judged(opened(*[dict(own_refused, **refused)] * 3)) == ("inconclusive", upgrade.NO_CONTROL)


@pytest.mark.parametrize("statuses", [(429, 429, 429), (500, 500, 500), (403, 403, 500), (429, 403, 403)])
def test_a_foreign_429_or_500_is_inconclusive_never_not_reproduced(statuses):
    from knight.verify import upgrade

    got = judged(opened(*(both(s) for s in statuses)))
    assert got == ("inconclusive", upgrade.FOREIGN_OTHER), statuses


def test_not_reproduced_needs_both_shapes_refused_in_every_round():
    from knight.verify import upgrade

    for shape, other in (SHAPES, SHAPES[::-1]):
        one = {shape: handshake(403), other: handshake(429)}
        assert judged(opened(one, one, one)) == ("inconclusive", upgrade.FOREIGN_OTHER), shape
        late = {shape: handshake(403), other: handshake(403)}
        assert judged(opened(late, late, dict(late, **{other: handshake(500)}))) == ("inconclusive", upgrade.FOREIGN_OTHER), shape


def test_both_shapes_403_in_every_round_is_not_reproduced_for_this_foreign_origin():
    from knight.verify import upgrade

    refused = both(403)
    assert judged(opened(refused, refused, refused)) == ("not_reproduced", upgrade.NOT_FOR_THIS_ORIGIN)
    # The words name this foreign Origin, never every Origin, and hold over http and with any cookie words.
    assert "this foreign Origin" in upgrade.NOT_FOR_THIS_ORIGIN and "every Origin" not in upgrade.NOT_FOR_THIS_ORIGIN
    assert "with Fetch Metadata and without" in upgrade.NOT_FOR_THIS_ORIGIN
    assert judged(line(rounds=rounds(refused, refused, refused)), "http") == ("not_reproduced", upgrade.NOT_FOR_THIS_ORIGIN)


def test_a_socket_open_with_no_session_is_never_a_cswsh():
    from knight.verify import upgrade

    for at in range(3):
        each: list[dict] = [{}, {}, {}]
        each[at] = {"none": handshake()}
        assert judged(opened(*each)) == ("inconclusive", upgrade.OPEN_SOCKET), at
    # Even with both foreign shapes refused in every round, an open socket says nothing of a cross-site check.
    assert judged(opened(*[{"none": handshake(), **both(403)}] * 3)) == ("inconclusive", upgrade.OPEN_SOCKET)


def test_a_wrong_accept_is_inconclusive():
    from knight.verify import upgrade

    for who in ("own", *SHAPES, "none"):
        for wrong in ({"accept_ok": False}, {"upgrade_ok": False}):
            got = judged(opened({}, {who: handshake(**wrong)}, {}))
            want = upgrade.OPEN_SOCKET if who == "none" else upgrade.WRONG_HANDSHAKE
            assert got == ("inconclusive", want), (who, wrong)


def test_a_cookie_whose_path_is_outside_the_socket_is_inconclusive():
    from knight.verify import upgrade

    assert judged(opened(path="outside")) == ("inconclusive", upgrade.PATH_OUTSIDE)


def test_a_partitioned_cookie_is_inconclusive():
    from knight.verify import upgrade

    assert judged(opened(partitioned=True)) == ("inconclusive", upgrade.PARTITIONED)


def test_a_cookie_a_browser_does_not_keep_is_inconclusive():
    from knight.verify import upgrade

    assert judged(opened(kept=False)) == ("inconclusive", upgrade.NOT_KEPT)
    assert upgrade.NOT_KEPT == "the session cookie would not be kept by a browser, or a handshake reply set it again with other attributes"


def test_no_samesite_is_inconclusive():
    from knight.verify import upgrade

    assert judged(opened(samesite="absent")) == ("inconclusive", upgrade.NO_SAME_SITE)
    assert judged(opened(samesite="other")) == ("inconclusive", upgrade.SAME_SITE_OTHER)


def test_a_round_of_three_handshakes_is_a_judge_error():
    from knight.verify import upgrade

    whole = {"target": SOCKET_HOST, **opened()}
    old = [{"own": r["own"], "foreign": r["foreign_plain"], "none": r["none"]} for r in whole["rounds"]]
    for wrong in (old, [{k: v for k, v in r.items() if k != "foreign_fetch"} for r in whole["rounds"]],
                  [dict(r, extra=r["own"]) for r in whole["rounds"]]):
        with pytest.raises(upgrade.JudgeError):
            upgrade.judge(dict(whole, rounds=wrong), "https")


def test_the_judge_refuses_a_row_out_of_form():
    from knight.verify import upgrade

    whole = {"target": SOCKET_HOST, **opened()}
    for wrong in (dict(whole, rounds=whole["rounds"][:2]), dict(whole, error="timeout"), dict(whole, samesite=None), dict(whole, kept=None)):
        with pytest.raises(upgrade.JudgeError):
            upgrade.judge(wrong, "https")
    with pytest.raises(upgrade.JudgeError):
        upgrade.judge(whole, "ftp")


# --- the real tool's line, through the parser, the run loop's record and the judge ------------------------------------


def signed_in_socket(head: bytes) -> bytes:
    """A socket server with no Origin check and no Fetch Metadata policy: 101 to any handshake with the session cookie
    and 401 to one without."""
    if not any(value.startswith(b"token=") for value in header_values(head, b"cookie")):
        return reply(401, body=b"sign in", reason="Unauthorized")
    return switching()(head)


def https_line(tool, authority, capsys, monkeypatch, socket=signed_in_socket) -> str:
    """The real tool's one line against the https stand-in, whose sign-in sets SameSite=None; Secure; Path=/ and whose
    handshakes `socket` answers."""
    from tlsstandin import TLSStandIn
    from test_signin import TARGET as TOOL_TARGET

    monkeypatch.setattr(tool, "BUNDLE", str(authority.bundle))
    context, _ = authority.leaf(TOOL_TARGET)
    acct = Account()

    def answer(message, raw: bytes) -> bytes:
        return cookie_reply(acct, "; SameSite=None; Secure; Path=/") if raw.startswith(b"POST ") else socket(raw)
    s = TLSStandIn(context, answer)
    try:
        out, got = upgrade_in_process(tool, capsys, monkeypatch, upgrade_argv(s.port, scheme="https"), acct.stdin())
    finally:
        s.close()
    assert got["error"] is None and (got["samesite"], got["secure"], got["partitioned"], got["path"], got["kept"]) == ("none", True, False, "covers", True)
    return out


def test_a_real_upgrade_line_goes_through_the_parser_and_the_judge_to_reproduced(tool, authority, capsys, monkeypatch, upgrade_world, tmp_path):
    from knight.verify import upgrade

    out = https_line(tool, authority, capsys, monkeypatch)
    w = upgrade_world
    w.fake.answers["signin.upgrade"] = lambda r: out.encode()
    got = {}
    for scheme in ("https", "http"):
        # The call's scheme is the one its account's sign-in step names, so each scheme has its scope.
        step = dict(COOKIE_CUSTOMER, signin=dict(COOKIE_CUSTOMER["signin"], scheme=scheme))
        w.signed, w.public = signed_scope(tmp_path, step, ADMIN, name=f"upgrade{scheme}")
        result = w.run(w.upgrade(run_id=f"u-{scheme}", inputs=dict(UPGRADE["inputs"], scheme=scheme)))
        assert result.status == "done", (result.reasons, result.detail)
        body = sealed.body(result.record)
        (row,) = body["upgrades"]
        assert {k: v for k, v in row.items() if k != "target"} == parse.upgrade_v1(out.encode())[0]
        got[scheme] = findings.UPGRADE_KIND.judge(body)
    assert got == {"https": ("reproduced", upgrade.ROUNDS_OPEN_BOTH), "http": ("inconclusive", upgrade.OVER_HTTP)}
    # Each finished call filed one candidate of its own, which knight verify alone moves.
    listed = findings.collect("lab-001")
    assert sorted(f["location"]["scheme"] for f in listed) == ["http", "https"] and {f["status"] for f in listed} == {"candidate"}


def test_the_fetch_metadata_policy_stand_in_is_reproduced_on_the_plain_shape(tool, authority, capsys, monkeypatch):
    # web.dev's policy with no Origin check lets in the foreign handshake with no Fetch Metadata, the shape Chrome
    # sends, and refuses the marked one: over https with SameSite=None; Secure, a Chrome page opens it.
    from knight.verify import upgrade

    out = https_line(tool, authority, capsys, monkeypatch, socket=fetch_metadata_socket)
    (row,) = parse.upgrade_v1(out.encode())
    assert [tuple(r[w]["status"] for w in WHO) for r in row["rounds"]] == [(101, 101, 403, 401)] * 3
    assert upgrade.judge({"target": SOCKET_HOST, **row}, "https") == ("reproduced", upgrade.ROUNDS_OPEN_PLAIN)


def marked_only_socket(head: bytes) -> bytes:
    """A front that refuses a handshake with no Sec-Fetch-Site and opens a marked one, on a socket that asks for no
    session: the rounds (101, 403, 101, 403)."""
    if not header_values(head, b"sec-fetch-site"):
        return reply(403, body=b"forbidden", reason="Forbidden")
    return switching()(head)


def test_the_marked_only_stand_in_is_inconclusive_fetch_alone(tool, authority, capsys, monkeypatch):
    # With SameSite=None; Secure; Path=/ over https, the marked shape open alone is never reproduced, since
    # the control carries no Fetch Metadata and so cannot show that the marked socket needs the session.
    from knight.verify import upgrade

    out = https_line(tool, authority, capsys, monkeypatch, socket=marked_only_socket)
    (row,) = parse.upgrade_v1(out.encode())
    assert [tuple(r[w]["status"] for w in WHO) for r in row["rounds"]] == [(101, 403, 101, 403)] * 3
    assert upgrade.judge({"target": SOCKET_HOST, **row}, "https") == ("inconclusive", upgrade.FETCH_ALONE)


def test_the_origin_checking_stand_in_is_not_reproduced(tool, capsys, monkeypatch):
    from knight.verify import upgrade

    acct = Account()
    with WSLab(acct.signed_in(), origin_checked_socket) as server:
        out, _ = upgrade_in_process(tool, capsys, monkeypatch, upgrade_argv(server.port), acct.stdin())
    (row,) = parse.upgrade_v1(out.encode())
    assert upgrade.judge({"target": SOCKET_HOST, **row}, "http") == ("not_reproduced", upgrade.NOT_FOR_THIS_ORIGIN)


# --- the candidate and the table (findings.RECORD_JUDGED) ------------------------------------------------

ENGAGEMENT = "lab-001"
UPGRADE_CALL = {"engagement": ENGAGEMENT, "run_id": "u1", "lane": "web", "tool": "signin", "profile": "upgrade", "target": SOCKET_HOST,
                "account": "customer", "resolved_address": "172.18.0.2", "inputs": {"scheme": "https", "port": 3000, "socket": "/ws"}}
TITLE = "A signed-in WebSocket handshake from a foreign Origin"


def upgrade_scan(row: dict | None = None, upgrades: Any = "parsed", status: str = "done", **call: Any) -> dict:
    """A finished upgrade call written as the run loop writes one: its line stored as evidence, its record with the
    upgrades the run loop files (each row naming the call's target), and its call entry."""
    raw = data(opened() if row is None else row)
    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, raw)
    whole = dict(copy.deepcopy(UPGRADE_CALL), **call)
    if upgrades == "parsed":
        upgrades = [{"target": whole["target"], **r} for r in parse.upgrade_v1(raw)]
    run.write_record(run.Result(status, whole, evidence_sha256=ev, upgrades=upgrades), {"account": whole["account"]})
    return [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call"][-1]


def test_the_table_holds_the_swap_the_upgrade_the_workflow_then_the_race_and_the_swaps_row_is_todays():
    # Knight adds the workflow variant's row after them, held by tests/test_findings_workflow.py.
    assert findings.RecordJudged._fields == ("type", "field", "source", "parser", "judge", "block", "unread", "candidate", "place")
    assert findings.RECORD_JUDGED == (findings.SWAP_KIND, findings.UPGRADE_KIND, findings.WORKFLOW_KIND, findings.RACE_KIND)
    assert tuple(findings.SWAP_KIND) == (findings.ACCESS_TYPE, "swaps", findings.ACCESS_SOURCE, findings.ACCESS_PARSER, findings._judge_swap,
                                         "swap", findings.access_unread, findings.candidate_access, findings.access_place)
    assert (findings.ACCESS_TYPE, findings.ACCESS_SOURCE, findings.ACCESS_PARSER) == ("web.access_control", ("signin", "swap"), "swap_v1")
    assert tuple(findings.UPGRADE_KIND) == ("web.websocket_origin", "upgrades", ("signin", "upgrade"), "upgrade_v1", findings._judge_upgrade,
                                            "upgrade", findings.upgrade_unread, findings.candidate_upgrade, findings.upgrade_place)
    # One reading per row, the swap's first and as it was.
    swap, sock, flow, race, checks = findings.EXTRA_READINGS["web"]
    assert (race.field, dict(race.parsers)) == ("responses", {"replay": "replay_burst_v1"})
    assert checks.field == "web_checks"  # smugglex's and the cache scanner's (tests/test_web_check_findings.py)
    assert (swap.field, dict(swap.parsers), swap.build) == ("swaps", {"signin": "swap_v1"}, findings._web_swap_candidates)
    assert (sock.field, dict(sock.parsers)) == ("upgrades", {"signin": "upgrade_v1"})
    assert (flow.field, dict(flow.parsers)) == ("workflow_variants", {"playwright": "workflow_variant_v1"})
    assert "upgrades" in run.ROUTED_FIELDS and "workflow_variants" in run.ROUTED_FIELDS
    assert findings.swap_blocks is not None and findings.swap_source_problem is not None and findings.is_access is not None


def test_a_finished_upgrade_call_files_one_websocket_origin_candidate(home):
    entry = upgrade_scan()
    (f,) = findings.collect(ENGAGEMENT)
    assert findings.problems(f) == []
    assert findings.judged_kind(f) is findings.UPGRADE_KIND and not findings.is_access(f)
    assert (f["schema"], f["lane"], f["status"], f["reproduce"], f["verification"]) == ("knight.finding/2", "web", "candidate", {}, None)
    assert f["title"] == TITLE == findings.UPGRADE_TITLE and "hijack" not in f["title"].lower()
    assert f["found_by"] == {"lane": "web", "tool": "signin", "profile": "upgrade", "parser": "upgrade_v1"}
    assert f["location"] == {"url": "https://juice-shop.lab.test:3000/ws", "scheme": "https", "host": SOCKET_HOST, "port": 3000, "path": "/ws",
                             "path_truncated": False, "method": "GET", "param": None}
    assert f["standards"] == {"type": "web.websocket_origin", "cwe": 1385, "account": "customer"}
    assert f["severity"] == {"scale": "websocket_origin", "opened_by": "foreign_origin"}
    assert (f["evidence_excerpt"], f["attack"], f["basis"]) == (None, None, "observed")
    (source,) = f["sources"]
    assert source["chain_seq"] == entry["seq"] and source["run_id"] == "u1" and source["resolved_address"] == "172.18.0.2"
    assert f["id"] == findings.upgrade_finding_id(ENGAGEMENT, SOCKET_HOST, f["location"], "customer")
    assert web_replay_refuses(f)


def web_replay_refuses(f: dict) -> bool:
    from knight.verify import web

    return web.replayable(f) is not None


def test_a_candidate_is_filed_whatever_the_rounds_say_and_none_without_a_finished_upgrade(home):
    # Refused in every round: still one candidate, which knight verify drops on the record.
    upgrade_scan(opened(*[both(403)] * 3))
    upgrade_scan(run_id="u2")
    (f,) = findings.collect(ENGAGEMENT)
    assert len(f["sources"]) == 2
    # A call with no upgrades, an error row, a failed call, another socket's form and another target's row give none.
    upgrade_scan(run_id="u3", upgrades=None, inputs=dict(UPGRADE_CALL["inputs"], socket="/other"))
    upgrade_scan(line(rounds=[], error="refused"), run_id="u4", inputs=dict(UPGRADE_CALL["inputs"], socket="/other"))
    upgrade_scan(run_id="u5", status="failed", inputs=dict(UPGRADE_CALL["inputs"], socket="/other"))
    upgrade_scan(run_id="u6", inputs=dict(UPGRADE_CALL["inputs"], socket="/../ws"))
    upgrade_scan(run_id="u7", upgrades=[{"target": "other.lab.test", **opened()}], inputs=dict(UPGRADE_CALL["inputs"], socket="/other"))
    assert [g["id"] for g in findings.collect(ENGAGEMENT)] == [f["id"]]


def test_upgrade_unread_names_why_a_record_files_no_candidate():
    call = copy.deepcopy(UPGRADE_CALL)
    body = {"status": "done", "call": call, "upgrades": [{"target": SOCKET_HOST, **opened()}]}
    assert findings.upgrade_unread(body) is None
    assert findings.upgrade_unread(dict(body, status="failed")) == "call"
    assert findings.upgrade_unread(dict(body, call=dict(call, profile="swap"))) == "call"
    assert findings.upgrade_unread(dict(body, call=dict(call, account=None))) == "account"
    assert findings.upgrade_unread(dict(body, call=dict(call, inputs=dict(call["inputs"], scheme="ftp")))) == "place"
    two = [*body["upgrades"], *body["upgrades"]]
    for wrong in (None, [], two, [dict(body["upgrades"][0], error="timeout")], [dict(body["upgrades"][0], rounds=[])]):
        assert findings.upgrade_unread(dict(body, upgrades=wrong)) == "upgrades", wrong


def test_knight_findings_lists_an_upgrade_finding_in_fixed_words(home):
    upgrade_scan()
    (f,) = findings.collect(ENGAGEMENT)
    lines = findings.LANES["web"].listing(f)
    assert lines[0].startswith(f"{f['id']}  candidate") and TITLE in lines[0]
    assert "GET https://juice-shop.lab.test:3000/ws" in lines[1] and "CWE-1385" in lines[1] and "customer" in lines[1]


# --- the verdict: knight verify judges the candidate on its upgrade call's own record ----------------------------------


def forged_upgrade(f: dict, source: int, result: str = "reproduced", reason: str | None = None, block: str = "upgrade", **more: Any) -> dict:
    """A verdict entry written by hand with a block named `block` citing `source`, as knight verify writes one."""
    from knight.verify import upgrade

    kind = {v: k for k, v in findings.VERDICTS.items()}[result]
    body = {"finding": f["id"], "replay_entry": None, "run_id": "v9", "record": None, "record_sha256": None,
            "evidence_sha256": f["sources"][0]["evidence_sha256"], block: {"source_entry": source}, "result": result,
            "reason": reason or upgrade.ROUNDS_OPEN_BOTH, "by": dict(findings.VERIFIER), **more}
    return audit.append(ENGAGEMENT, kind, body)


def test_knight_verify_judges_an_upgrade_candidate_on_its_calls_own_record_and_sends_nothing(home, verified, monkeypatch):
    from knight import dispatch
    from knight.verify import upgrade

    def no_call(*a: Any, **k: Any) -> Any:
        raise AssertionError("knight verify made a call for an upgrade finding")

    monkeypatch.setattr(dispatch, "execute_many", no_call)
    entry = upgrade_scan()
    report = verify_now(verified)
    (out,) = report.outcomes
    assert (out.result, out.reason) == ("reproduced", upgrade.ROUNDS_OPEN_BOTH) and report.swaps == [] and len(report.upgrades) == 1
    (v,) = verdicts()
    d = v["data"]
    assert v["kind"] == "finding_replayed" and d["upgrade"] == {"source_entry": entry["seq"]} and "swap" not in d
    assert (d["replay_entry"], d["record"], d["result"], d["reason"], d["run_id"]) == (None, None, "reproduced", upgrade.ROUNDS_OPEN_BOTH, "v1")
    (f,) = findings.collect(ENGAGEMENT)
    assert f["status"] == "verified" and findings.problems(f) == []
    assert f["reproduce"] == {"upgrade": {"source_entry": entry["seq"]}, "run_id": "u1", "chain_seq": entry["seq"],
                              "evidence_sha256": f["sources"][0]["evidence_sha256"]}
    assert (f["verification"]["result"], f["verification"]["chain_seq"]) == ("reproduced", v["seq"])
    # A second run finds no candidate left and writes no second verdict.
    assert verify_now(verified, "v2").outcomes == [] and len(verdicts()) == 1


def test_knight_verify_drops_an_upgrade_candidate_refused_in_every_round_and_leaves_an_inconclusive_one(home, verified):
    from knight.verify import upgrade

    upgrade_scan(opened(*[both(403)] * 3))
    upgrade_scan(opened(samesite="lax"), run_id="u2", inputs=dict(UPGRADE_CALL["inputs"], socket="/lax"))
    got = {o.reason for o in verify_now(verified).outcomes}
    assert got == {upgrade.NOT_FOR_THIS_ORIGIN, upgrade.SAME_SITE}
    status = {f["location"]["path"]: f["status"] for f in findings.collect(ENGAGEMENT)}
    assert status == {"/ws": "dropped", "/lax": "candidate"}


def test_a_forged_result_on_an_upgrade_finding_stops_the_listing(home):
    from knight.verify import upgrade

    entry = upgrade_scan()
    (f,) = findings.collect(ENGAGEMENT)
    forged_upgrade(f, entry["seq"], result="not_reproduced", reason=upgrade.NOT_FOR_THIS_ORIGIN)
    with pytest.raises(findings.FindingError, match="judged again"):
        findings.collect(ENGAGEMENT)


def test_an_upgrade_block_naming_another_call_stops_the_listing(home):
    upgrade_scan()
    (f,) = findings.collect(ENGAGEMENT)
    other = upgrade_scan(run_id="u2", inputs=dict(UPGRADE_CALL["inputs"], socket="/other"))
    forged_upgrade(f, other["seq"])
    # The upgrade row's own words, so another refusal that also names its source entry cannot meet it.
    with pytest.raises(findings.FindingError, match="names source entry .*, and it is not an upgrade call that reported the finding"):
        findings.collect(ENGAGEMENT)


def test_a_block_whose_name_is_not_its_findings_kind_is_refused(home):
    entry = upgrade_scan()
    (f,) = findings.collect(ENGAGEMENT)
    forged_upgrade(f, entry["seq"], block="swap")
    with pytest.raises(findings.FindingError, match="holds a swap block, and the finding is no access finding"):
        findings.collect(ENGAGEMENT)


def test_an_upgrade_block_on_an_access_finding_is_refused(home):
    swap = judged_scan()
    (f,) = findings.collect(ENGAGEMENT)
    forged_upgrade(f, swap["seq"])
    with pytest.raises(findings.FindingError, match="holds an upgrade block, and the finding is no WebSocket Origin finding"):
        findings.collect(ENGAGEMENT)


def test_a_verdict_holding_both_blocks_is_refused(home):
    entry = upgrade_scan()
    (f,) = findings.collect(ENGAGEMENT)
    forged_upgrade(f, entry["seq"], swap={"source_entry": entry["seq"]})
    with pytest.raises(findings.FindingError, match="holds both"):
        findings.collect(ENGAGEMENT)


def test_a_retest_of_an_upgrade_finding_is_refused_by_name(home, verified):
    from knight import decision, verifier

    upgrade_scan()
    verify_now(verified)
    (f,) = findings.collect(ENGAGEMENT)
    assert f["status"] == "verified"
    before = len(audit.entries(ENGAGEMENT))
    with pytest.raises(verifier.VerifierError) as refused:
        verifier.verify(ENGAGEMENT, "r1", verified[0], verified[2], retest=[f["id"]])
    assert str(refused.value) == verifier.RETEST_UPGRADE.format(fid=f["id"]) and "WebSocket" in str(refused.value)
    assert len(audit.entries(ENGAGEMENT)) == before
    entry = audit.append(ENGAGEMENT, "finding_retest_fixed", {
        "finding": f["id"], "result": "fixed", "by": dict(findings.VERIFIER), "replay_entry": None, "run_id": "r1",
        "reproduce_sha256": findings.reproduce_sha256(f), "scope_sha256": decision.scope_sha256(verified[0])})
    with pytest.raises(findings.FindingError) as stopped:
        findings.collect(ENGAGEMENT)
    assert str(stopped.value) == (f"audit entry {entry['seq']}, a finding_retest_fixed entry for finding {f['id']}, is a retest of a "
                                  "WebSocket Origin finding, which is judged on its upgrade call's record and never retested")


def test_reported_after_counts_an_upgrade_call_for_an_upgrade_finding_alone():
    sock_f = {"target": SOCKET_HOST, "standards": {"type": findings.UPGRADE_TYPE}}
    access_f = {"target": SOCKET_HOST, "standards": {"type": findings.ACCESS_TYPE}}
    sock = {"status": "done", "lane": "web", "tool": "signin", "profile": "upgrade", "target": SOCKET_HOST}
    swap = dict(sock, profile="swap")
    zap = dict(sock, tool="zap", profile="baseline")

    def later(f: dict, data: dict) -> Any:
        return findings.reported_after(f, 2, [{"kind": "call", "seq": 5, "data": data}])

    assert (later(sock_f, sock), later(sock_f, swap), later(sock_f, zap)) == (5, None, None)
    assert (later(access_f, sock), later(access_f, swap)) == (None, 5)


# --- the report: section 4 of a verified upgrade finding, in both tiers ------------------------------------------------


def test_a_report_prints_a_verified_upgrade_finding_in_section_4_and_both_tiers_lint(home, verified):
    from knight import report

    upgrade_scan(account="sockzzq")
    verify_now(verified)
    notes = Path(__file__).parent / "fixtures" / "report" / "notes-lab.yaml"
    model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(notes))
    text = {}
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        raw = report.render(m, tier)
        text[tier] = raw.decode() if isinstance(raw, bytes) else str(raw)
        path, _ = report.write(m, tier, raw)
        assert report.lint(path, ENGAGEMENT, pub=verified[2], scope=verified[3], notes=notes) == [], tier
        assert NONCE not in text[tier] and HEAD not in text[tier], tier
    for tier in text:
        # As a reader sees it: the Markdown escapes and code marks taken off, as test_report.unescaped does.
        said = " ".join(re.sub(r"\\(.)", r"\1", text[tier]).replace("`", "").split())
        assert "judged on the upgrade call's own record" in said and "CWE-1385" in said, tier
        assert " ".join(report.UPGRADE_LIMIT.split()) in said, tier
    assert any("sockzzq" in x for x in text["full"].splitlines())
    assert [x for x in text["sanitized"].splitlines() if "sockzzq" in x] == []


def test_a_report_names_an_upgrade_candidate_not_yet_judged_in_both_tiers(home, verified):
    from knight import report

    upgrade_scan(account="sockzzq")
    notes = Path(__file__).parent / "fixtures" / "report" / "notes-lab.yaml"
    model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(notes))
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        raw = report.render(m, tier)
        said = raw.decode() if isinstance(raw, bytes) else str(raw)
        path, _ = report.write(m, tier, raw)
        assert report.lint(path, ENGAGEMENT, pub=verified[2], scope=verified[3], notes=notes) == [], tier
        assert "not yet judged by knight verify on its upgrade call" in said, tier
        assert ("sockzzq" in said) == (tier == "full"), tier


# --- a first round of fixes ----------------------------------------------------------------------------------------------
# Each test of a fix below failed before that fix. Each test of a gap passed then, and fails on the one-line
# known mutant.


@pytest.mark.parametrize("status", [429, 500, 503, 599])
def test_a_control_answered_429_or_500_and_above_beside_the_plain_shape_open_is_inconclusive(status):
    # The control differs from the plain shape by its Cookie line alone, so a 401, 403 or 302 there can be put down to
    # the missing session and a 429 or a 500 and above cannot: a limiter that answers the fourth handshake of a round 429
    # read as a refusal before the fix, and gave reproduced.
    from knight.verify import upgrade

    ctl = {"none": handshake(status)}
    plain = dict(ctl, foreign_fetch=handshake(403))
    assert judged(opened(plain, plain, plain)) == ("inconclusive", upgrade.CONTROL_OTHER)
    assert judged(opened(ctl, ctl, ctl)) == ("inconclusive", upgrade.CONTROL_OTHER)
    # In one round alone, the other two refused as a missing session gives.
    assert judged(opened({}, ctl, {})) == ("inconclusive", upgrade.CONTROL_OTHER)
    # Before every cookie check, the scheme's first.
    assert judged(opened(ctl, ctl, ctl, kept=False), "http") == ("inconclusive", upgrade.CONTROL_OTHER)
    assert judged(opened(ctl, ctl, ctl, samesite="lax", partitioned=True, path="outside")) == ("inconclusive", upgrade.CONTROL_OTHER)
    assert upgrade.CONTROL_OTHER in upgrade.REASONS["inconclusive"]
    # Nowhere else: both shapes refused stays not_reproduced, the marked shape open alone stays `FETCH_ALONE`, and a
    # control at 401, 403 or 302 beside the plain shape open with a cookie a browser sends stays reproduced.
    assert judged(opened(*[dict(both(403), **ctl)] * 3)) == ("not_reproduced", upgrade.NOT_FOR_THIS_ORIGIN)
    marked = dict(ctl, foreign_plain=handshake(403))
    assert judged(opened(marked, marked, marked)) == ("inconclusive", upgrade.FETCH_ALONE)
    for other in (401, 403, 302):
        missing = {"none": handshake(other)}
        assert judged(opened(missing, missing, missing)) == ("reproduced", upgrade.ROUNDS_OPEN_BOTH), other


@pytest.mark.parametrize("who, change", [
    ("foreign_plain", {"status": "101"}), ("foreign_plain", {"status": True}), ("none", {"status": None}),
    ("own", {"upgrade_ok": 1}), ("foreign_fetch", {"accept_ok": "yes"}), ("none", {"accept_ok": False}),
])
def test_the_judge_refuses_a_handshake_whose_types_are_not_the_parsers(who, change):
    # parse.upgrade_v1 writes a status as an int, upgrade_ok as true or false, and accept_ok as true or false on a 101
    # and null otherwise; the judge holds a record to the same, so a control with no status never reads as refused.
    from knight.verify import upgrade

    whole = {"target": SOCKET_HOST, **opened()}
    whole["rounds"][1][who] = dict(whole["rounds"][1][who], **change)
    with pytest.raises(upgrade.JudgeError):
        upgrade.judge(whole, "https")


@pytest.mark.parametrize("word, value", [("partitioned", 1), ("partitioned", "false"), ("secure", "true"), ("kept", 1)])
def test_the_judge_refuses_cookie_flags_that_are_not_true_or_false(word, value):
    from knight.verify import upgrade

    with pytest.raises(upgrade.JudgeError):
        upgrade.judge({"target": SOCKET_HOST, **opened(), word: value}, "https")


def test_a_partitioned_word_that_is_not_false_never_reads_as_sent():
    # The cookie check fails closed on its own too: anything but false is a Partitioned cookie.
    from knight.verify import upgrade

    for value in (None, 1, "false"):
        assert upgrade._cookie(dict(SENT, partitioned=value), "https", SHAPES) == ("inconclusive", upgrade.PARTITIONED), value


def sanitized(verified: Any) -> tuple[str, list]:
    """The sanitized tier as a reader sees it, the Markdown escapes and code marks taken off as test_report.unescaped
    does, and what lint finds in the file written."""
    from knight import report

    notes = Path(__file__).parent / "fixtures" / "report" / "notes-lab.yaml"
    clean = report.sanitize(report.build(ENGAGEMENT, verified[0], None, report.load_notes(notes)), ENGAGEMENT)
    raw = report.render(clean, "sanitized")
    path, _ = report.write(clean, "sanitized", raw)
    text = raw.decode() if isinstance(raw, bytes) else str(raw)
    found = report.lint(path, ENGAGEMENT, pub=verified[2], scope=verified[3], notes=notes)
    return " ".join(re.sub(r"\\(.)", r"\1", text).replace("`", "").split()), found


def test_the_sanitized_tier_keeps_the_judges_reason_whole_when_the_socket_path_is_one_of_its_words(home, verified):
    from knight.verify import upgrade

    upgrade_scan(inputs=dict(UPGRADE_CALL["inputs"], socket="/socket"))
    verify_now(verified)
    said, found = sanitized(verified)
    assert upgrade.ROUNDS_OPEN_BOTH in said
    assert found == [] and "/socket" not in said


def test_section_6_keeps_the_judges_reason_whole_in_the_sanitized_tier_for_an_inconclusive_and_a_dropped_upgrade(home, verified):
    from knight.verify import upgrade

    own_refused = {"own": handshake(403)}
    upgrade_scan(opened(own_refused, own_refused, own_refused), inputs=dict(UPGRADE_CALL["inputs"], socket="/socket"))
    upgrade_scan(opened(*[both(403)] * 3), run_id="u2", inputs=dict(UPGRADE_CALL["inputs"], socket="/endpoint"))
    assert {o.reason for o in verify_now(verified).outcomes} == {upgrade.NO_CONTROL, upgrade.NOT_FOR_THIS_ORIGIN}
    said, found = sanitized(verified)
    assert upgrade.NO_CONTROL in said and upgrade.NOT_FOR_THIS_ORIGIN in said
    assert found == [] and "/socket" not in said and "/endpoint" not in said


def test_an_account_named_like_one_of_knights_words_is_not_learned_from_the_full_only_account_line(home, verified):
    # The full-only Account line names the account as a name, as section 10 does, so it teaches the token table nothing;
    # the account is learned through the finding's own field alone, where Knight's words and short values are left out.
    from knight import report
    from knight.verify import upgrade

    upgrade_scan(account="session")
    verify_now(verified)
    notes = Path(__file__).parent / "fixtures" / "report" / "notes-lab.yaml"
    model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(notes))
    table, _ = report._token_table(model, report._Handles(ENGAGEMENT))
    assert report._fold("session") not in table
    said, found = sanitized(verified)
    assert upgrade.ROUNDS_OPEN_BOTH in said and " ".join(report.UPGRADE_LIMIT.split()) in said and found == []


def test_the_append_is_chosen_by_row_so_a_third_row_fails_loudly_and_the_swaps_patch_still_lands(home, monkeypatch):
    from knight import verifier

    judged_scan()
    (access_f,) = findings.collect(ENGAGEMENT)
    landed: list[str] = []
    monkeypatch.setattr(verifier, "_append_swap", lambda engagement, f, *rest: landed.append(f["id"]) or "patched")
    assert verifier._judge_judged(findings.SWAP_KIND, ENGAGEMENT, "v1", [access_f]) == ["patched"] and landed == [access_f["id"]]
    upgrade_scan(run_id="u9")
    (f,) = [g for g in findings.collect(ENGAGEMENT) if findings.judged_kind(g) is findings.UPGRADE_KIND]
    stand_in = findings.UPGRADE_KIND._replace(type="web.stand_in")
    with pytest.raises(KeyError):
        verifier._judge_judged(stand_in, ENGAGEMENT, "v1", [f])
    assert verdicts() == []


def test_plan_leaves_an_upgrade_candidate_out_of_its_groups_and_its_skips(home, verified):
    from knight import verifier

    upgrade_scan()
    assert verifier.plan(ENGAGEMENT) == ([], [])
    assert verify_now(verified).skipped == []


def test_knight_verify_judges_an_upgrade_candidate_after_its_replays(home, verified, monkeypatch):
    # The path with replays to make (verifier.verify past `if not groups`), as the access candidate's test in
    # test_findings_access does: one stand-in group of one call, answered done with no record, whose own judging is
    # stubbed; the upgrade candidate is still judged after it.
    from types import SimpleNamespace

    from knight import dispatch, verifier
    from knight.verify import upgrade

    upgrade_scan()
    group = SimpleNamespace(findings=[], calls=lambda engagement, run_id: [{"run_id": run_id}])
    monkeypatch.setattr(verifier, "plan", lambda engagement, only=None, **kw: ([group], []))
    monkeypatch.setattr(verifier, "_judged", lambda groups: None)
    monkeypatch.setattr(verifier, "_signed", lambda groups, skipped, approvals: groups)
    monkeypatch.setattr(verifier, "_keyed", lambda groups, skipped, scope, engagement, run_id: groups)
    monkeypatch.setattr(dispatch, "execute_many", lambda calls, *a, **k: dispatch.Results(run.Result("done", dict(c)) for c in calls))
    monkeypatch.setattr(verifier, "_judge_group", lambda *a, **k: [])
    (out,) = verify_now(verified).outcomes
    assert (out.result, out.reason) == ("reproduced", upgrade.ROUNDS_OPEN_BOTH) and len(verdicts()) == 1


@pytest.mark.parametrize("words, scheme, want", [
    ({"kept": False}, "http", "OVER_HTTP"),
    ({"kept": False, "samesite": "lax"}, "https", "NOT_KEPT"),
    ({"samesite": "lax", "secure": False}, "https", "SAME_SITE"),
    ({"samesite": "lax", "path": "outside"}, "https", "SAME_SITE"),
    ({"samesite": "absent", "partitioned": True}, "https", "NO_SAME_SITE"),
    ({"samesite": "other", "secure": False}, "https", "SAME_SITE_OTHER"),
    ({"secure": False, "partitioned": True}, "https", "NONE_NOT_SECURE"),
    ({"partitioned": True, "path": "outside"}, "https", "PARTITIONED"),
])
def test_each_cookie_check_is_beaten_by_the_one_before_it(words, scheme, want):
    from knight.verify import upgrade

    assert judged(opened(**words), scheme) == ("inconclusive", getattr(upgrade, want))


def test_a_fourth_round_and_a_null_cookie_word_are_judge_errors_and_the_words_are_the_five():
    from knight.verify import upgrade

    whole = {"target": SOCKET_HOST, **opened()}
    with pytest.raises(upgrade.JudgeError):
        upgrade.judge(dict(whole, rounds=[*whole["rounds"], whole["rounds"][0]]), "https")
    for word in ("secure", "partitioned", "path"):
        with pytest.raises(upgrade.JudgeError):
            upgrade.judge(dict(whole, **{word: None}), "https")
    assert upgrade.WORDS == ("samesite", "secure", "partitioned", "path", "kept")


def test_upgrade_unread_names_a_row_of_four_rounds_upgrades():
    row = {"target": SOCKET_HOST, **opened()}
    body = {"status": "done", "call": copy.deepcopy(UPGRADE_CALL), "upgrades": [dict(row, rounds=[*row["rounds"], row["rounds"][0]])]}
    assert findings.upgrade_unread(body) == "upgrades"


def test_an_upgrade_finding_from_another_profile_or_with_another_url_breaks_its_rules(home):
    upgrade_scan()
    (f,) = findings.collect(ENGAGEMENT)
    assert findings.UPGRADE_NOT_UPGRADE in findings.problems(dict(f, found_by=dict(f["found_by"], profile="swap")))
    assert findings.ACCESS_URL in findings.problems(dict(f, location=dict(f["location"], url="https://juice-shop.lab.test:3000/other")))


def test_an_upgrade_record_the_judge_refuses_gives_no_verdict_and_stops_a_forged_one(home, monkeypatch):
    from knight import verifier
    from knight.verify import upgrade

    entry = upgrade_scan()
    (f,) = findings.collect(ENGAGEMENT)

    def refuses(record: Any, scheme: Any) -> Any:
        raise upgrade.JudgeError("a row the pin refuses")

    monkeypatch.setattr(findings.upgrade, "judge", refuses)
    (out,) = verifier._judge_judged(findings.UPGRADE_KIND, ENGAGEMENT, "v1", [f])
    assert out.result == "unrecorded" and "the upgrade record of finding" in out.reason and out.reason.endswith("a row the pin refuses")
    assert verdicts() == []
    forged_upgrade(f, entry["seq"])
    with pytest.raises(findings.FindingError, match="names an upgrade record the judge refuses: a row the pin refuses"):
        findings.collect(ENGAGEMENT)


@pytest.mark.parametrize("status", [429, 500])
def test_a_foreign_shape_up_in_some_rounds_beside_a_429_or_500_is_split(status):
    from knight.verify import upgrade

    assert judged(opened({}, both(status), {})) == ("inconclusive", upgrade.SPLIT)


# --- the read of 3b ------------------------------------------------------------------------------------
# The two tests of a dropped finding a later call reported again failed before this read's fix: section 6 said the drop
# "moved nothing, since its replay was older than a source the finding had", for both kinds, and no replay exists for
# either. Each other test passed then, and fails on the one-line mutant the read named.

REPLAY_WORDS = re.compile(r"replay", re.IGNORECASE)


def tiers(verified: Any) -> dict[str, tuple[str, list]]:
    """Both tiers as a reader sees them, the Markdown escapes and code marks taken off as test_report.unescaped does,
    each with what lint finds in the file written."""
    from knight import report

    notes = Path(__file__).parent / "fixtures" / "report" / "notes-lab.yaml"
    model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(notes), public_key=verified[2])
    out = {}
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        raw = report.render(m, tier)
        path, _ = report.write(m, tier, raw)
        text = raw.decode() if isinstance(raw, bytes) else str(raw)
        found = report.lint(path, ENGAGEMENT, pub=verified[2], scope=verified[3], notes=notes)
        out[tier] = (" ".join(re.sub(r"\\(.)", r"\1", text).replace("`", "").split()), found)
    return out


def section_6(said: str) -> str:
    """Section 6 of a tier as `tiers` gives it."""
    start = said.index("Attempts that did not produce a finding")
    return said[start:said.index("Not tested and why", start)]


def six_entries(verified: Any, fid: str) -> set[int]:
    """The chain entries section 6's line for finding `fid` cites in the full tier, read from the model's claim."""
    from knight import report

    notes = Path(__file__).parent / "fixtures" / "report" / "notes-lab.yaml"
    model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(notes), public_key=verified[2])
    (six,) = [s for s in model.sections if s.number == 6]
    (line,) = [ln for ln in six.lines if report.Value(fid, "id") in ln.parts and ln.claim is not None]
    return {seq for seq, _hash in line.claim.entries}


def test_a_dropped_upgrade_finding_a_later_upgrade_call_reports_again_says_so_with_no_replay(home, verified):
    upgrade_scan(opened(*[both(403)] * 3))
    (dropped,) = verify_now(verified).outcomes
    assert dropped.result == "not_reproduced"
    (v,) = verdicts()
    newer = upgrade_scan(run_id="u2")
    (f,) = findings.collect(ENGAGEMENT, public_key=verified[2])
    assert f["status"] == "candidate"
    for tier, (said, found) in tiers(verified).items():
        six = section_6(said)
        assert found == [], tier
        assert (f"the verdict at audit chain entry {v['seq']} dropped it, result not_reproduced" in six
                and f"an upgrade call at audit chain entry {newer['seq']} reported it again, so it is a candidate for the "
                    "next knight verify." in six), tier
        assert "moved nothing" not in six and not REPLAY_WORDS.search(six), tier
    assert {v["seq"], newer["seq"]} <= six_entries(verified, f["id"])


def test_a_dropped_access_finding_a_later_swap_call_reports_again_says_so_with_no_replay(home, verified):
    judged_scan(run_id="s1", line=swap_line(actor_status=403))
    (dropped,) = verify_now(verified).outcomes
    assert dropped.result == "not_reproduced"
    (v,) = verdicts()
    newer = judged_scan(run_id="s2")
    (f,) = findings.collect(ENGAGEMENT, public_key=verified[2])
    assert f["status"] == "candidate"
    for tier, (said, found) in tiers(verified).items():
        six = section_6(said)
        assert found == [], tier
        assert (f"the verdict at audit chain entry {v['seq']} dropped it, result not_reproduced" in six
                and f"a swap call at audit chain entry {newer['seq']} reported it again, so it is a candidate for the "
                    "next knight verify." in six), tier
        assert "moved nothing" not in six and not REPLAY_WORDS.search(six), tier
    assert {v["seq"], newer["seq"]} <= six_entries(verified, f["id"])


# --- the check of 3b -----------------------------------------------------------------------------------
# Both tests failed before this fix: a judged drop that moved nothing, since the call it was judged on was older than a
# source the finding had, was said to have moved nothing "since its replay was older", and no replay exists for either
# kind. Each chain ends with a later call after the stale drop, which must not read as reopening it.


def stale_drop_says(verified: Any, v: dict, block: str) -> None:
    """Both tiers print the stale drop with the call it was judged on, with no replay and no reopening, and lint passes."""
    for tier, (said, found) in tiers(verified).items():
        six = section_6(said)
        assert found == [], tier
        assert (f"the verdict at audit chain entry {v['seq']} moved nothing, since the {block} call it was judged on was older "
                "than a source the finding had." in six), tier
        assert not REPLAY_WORDS.search(six) and "reported it again" not in six, tier


def test_a_drop_judged_on_an_older_upgrade_call_says_that_call_was_older_even_after_a_later_call(home, verified):
    from knight.verify import upgrade

    first = upgrade_scan(opened(*[both(403)] * 3))
    upgrade_scan(run_id="u2")
    (f,) = findings.collect(ENGAGEMENT)
    v = forged_upgrade(f, first["seq"], result="not_reproduced", reason=upgrade.NOT_FOR_THIS_ORIGIN)
    assert findings.collect(ENGAGEMENT, public_key=verified[2])[0]["status"] == "candidate"
    stale_drop_says(verified, v, "upgrade")
    assert v["seq"] in six_entries(verified, f["id"])
    upgrade_scan(run_id="u3")
    assert findings.collect(ENGAGEMENT, public_key=verified[2])[0]["status"] == "candidate"
    stale_drop_says(verified, v, "upgrade")
    assert v["seq"] in six_entries(verified, f["id"])


def test_a_drop_judged_on_an_older_swap_call_says_that_call_was_older_even_after_a_later_call(home, verified):
    from knight.verify import access

    first = judged_scan(run_id="s1", line=swap_line(actor_status=403))
    judged_scan(run_id="s2")
    (f,) = findings.collect(ENGAGEMENT)
    v = forged(f, first["seq"], result="not_reproduced", reason=access.ACTOR_REFUSED)
    assert findings.collect(ENGAGEMENT, public_key=verified[2])[0]["status"] == "candidate"
    stale_drop_says(verified, v, "swap")
    assert v["seq"] in six_entries(verified, f["id"])
    judged_scan(run_id="s3")
    assert findings.collect(ENGAGEMENT, public_key=verified[2])[0]["status"] == "candidate"
    stale_drop_says(verified, v, "swap")
    assert v["seq"] in six_entries(verified, f["id"])


def test_a_verified_upgrade_findings_block_naming_another_entry_or_the_swaps_breaks_its_rules(home, verified):
    entry = upgrade_scan()
    verify_now(verified)
    (f,) = findings.collect(ENGAGEMENT)
    assert f["status"] == "verified" and findings.problems(f) == []
    rep = f["reproduce"]
    other = entry["seq"] - 1
    assert (f"finding.reproduce.upgrade.source_entry: {other} is not an upgrade call that reported the finding"
            in findings.problems(dict(f, reproduce=dict(rep, upgrade={"source_entry": other}))))
    swap = {("swap" if k == "upgrade" else k): v for k, v in rep.items()}
    assert any(p.startswith("finding.reproduce: a block an upgrade verdict filled holds exactly")
               for p in findings.problems(dict(f, reproduce=swap)))


def test_a_rejection_that_quotes_an_upgrade_findings_account_is_withheld_whole_in_the_sanitized_tier(home, verified):
    upgrade_scan(account="sockzzq")
    (f,) = findings.collect(ENGAGEMENT)
    findings.reject(ENGAGEMENT, f["id"], "the account sockzzq is a shared lab account", "operator-1", verified[1], verified[2],
                    verified_scope=verified[0])
    said = tiers(verified)
    assert said["full"][1] == [] and said["sanitized"][1] == []
    assert "the account sockzzq is a shared lab account" in section_6(said["full"][0])
    # A typed reason leaves the client's copy whole, so neither its words nor a handle for the account stand there.
    assert "is a shared lab account" not in said["sanitized"][0]
    assert "sockzzq" not in said["sanitized"][0]


def test_a_dropped_upgrade_finding_has_no_replay_sentence_in_section_6(home, verified):
    from knight import report

    upgrade_scan(opened(*[both(403)] * 3))
    verify_now(verified)
    for tier, (said, found) in tiers(verified).items():
        assert found == [] and "Dropped:" in section_6(said), tier
        assert " ".join(report.REPLAY_APART.split()) not in said, tier


def test_knight_verify_naming_one_of_two_upgrade_candidates_judges_that_one_alone(home, verified):
    upgrade_scan()
    upgrade_scan(run_id="u2", inputs=dict(UPGRADE_CALL["inputs"], socket="/other"))
    named, left = sorted(findings.collect(ENGAGEMENT), key=lambda g: g["location"]["path"])
    assert (named["location"]["path"], left["location"]["path"]) == ("/other", "/ws")
    (out,) = verify_now(verified, only=[named["id"]]).outcomes
    assert out.finding == named["id"] and out.result == "reproduced"
    status = {g["id"]: g["status"] for g in findings.collect(ENGAGEMENT)}
    assert status == {named["id"]: "verified", left["id"]: "candidate"}


@pytest.mark.parametrize("account", ["Customer", "acct-customer", "a" * 65])
def test_an_upgrade_call_whose_account_is_not_of_the_scopes_id_form_files_no_candidate(account):
    call = dict(copy.deepcopy(UPGRADE_CALL), account=account)
    body = {"status": "done", "call": call, "upgrades": [{"target": SOCKET_HOST, **opened()}]}
    assert findings.upgrade_unread(body) == "account"


def test_an_upgrade_call_written_with_an_account_out_of_the_id_form_lists_no_finding(home):
    upgrade_scan(account="acct-customer")
    assert findings.collect(ENGAGEMENT) == []


@pytest.mark.parametrize("status", [404, 499])
def test_a_control_answered_another_4xx_beside_the_plain_shape_open_stays_reproduced(status):
    # A status below 500 other than 429 is one a missing session can give, as 401, 403 and 302 are.
    from knight.verify import upgrade

    ctl = {"none": handshake(status)}
    assert judged(opened(ctl, ctl, ctl)) == ("reproduced", upgrade.ROUNDS_OPEN_BOTH)


# --- lines no test held (findings.py, report.py, verify/upgrade.py) -----------------------------------------
# Each test below passes on this commit and fails on a one-line fault no earlier test caught, named in
# the comment over it: no test before it ran the line with a value that tells the two apart.


def test_every_annotation_of_the_upgrade_judge_names_something_the_module_holds():
    # The module's __future__ import keeps its annotations as text, and its `Any` import is read by them alone. With the
    # first gone the annotations are evaluated objects; with the second gone nothing fails until a reader resolves them.
    import inspect
    import typing

    from knight.verify import upgrade

    assert upgrade._handshakes.__annotations__["return"] == "tuple[str, str] | None"
    assert upgrade.judge.__annotations__ == {"record": "Any", "scheme": "Any", "return": "tuple[str, str]"}
    defined = {name: value for name, value in vars(upgrade).items() if inspect.isfunction(value) and value.__module__ == upgrade.__name__}
    assert {"judge", "_rounds", "_up", "_handshakes", "_foreign", "_cookie"} <= set(defined)
    for name, fn in defined.items():
        assert typing.get_type_hints(fn), name
    assert typing.get_type_hints(upgrade.judge) == {"record": Any, "scheme": Any, "return": tuple[str, str]}


def test_the_judge_refuses_a_record_that_is_no_dict_or_holds_no_rounds_with_its_own_error():
    # verify/upgrade.py `or` to `and` in _rounds's first check, which judge reaches after its scheme check: a record
    # that is no dict reaches `in` or .get, and a dict with no rounds reaches record["rounds"], so the judge raised
    # TypeError, AttributeError or KeyError, none of which findings.JUDGE_ERRORS holds.
    from knight.verify import upgrade

    whole = {"target": SOCKET_HOST, **opened()}
    assert whole["error"] is None
    no_rounds = {k: v for k, v in whole.items() if k != "rounds"}
    for wrong in (None, 7, ["rounds"], "rounds", no_rounds):
        with pytest.raises(upgrade.JudgeError, match="the record is not a finished upgrade record"):
            upgrade.judge(wrong, "https")


def test_upgrade_place_is_none_for_a_call_with_no_inputs_or_a_target_that_is_no_text():
    # findings.upgrade_place: `or` to `and` in its first check, or its `return None` deleted, reads inputs.get on None
    # or files a target that is no text.
    assert findings.upgrade_place({"target": SOCKET_HOST}) is None
    assert findings.upgrade_place({"target": SOCKET_HOST, "inputs": None}) is None
    assert findings.upgrade_place({"target": 7, "inputs": dict(UPGRADE_CALL["inputs"])}) is None
    assert findings.upgrade_place(copy.deepcopy(UPGRADE_CALL)) is not None


def test_an_upgrade_findings_id_is_the_hash_of_its_sorted_key():
    # findings.upgrade_finding_id with sort_keys false: every id still equals itself, but a verdict names a finding by its
    # id, so the id is the hash of the key in sorted order, as test_findings_access holds the access id.
    place = {"scheme": "https", "port": 3000, "path": "/ws"}
    key = (b'{"account":"customer","engagement":"lab-001","path":"/ws","port":3000,"scheme":"https",'
           b'"target":"juice-shop.lab.test","type":"web.websocket_origin"}')
    assert findings.upgrade_finding_id(ENGAGEMENT, SOCKET_HOST, place, "customer") == "F-" + hashlib.sha256(key).hexdigest()[:24]


def test_an_upgrade_candidate_of_a_call_out_of_form_is_refused_by_name():
    # findings.candidate_upgrade with its raise deleted: the candidate is built on a place of None and fails as a TypeError.
    call = dict(copy.deepcopy(UPGRADE_CALL), inputs=dict(UPGRADE_CALL["inputs"], socket="no path"))
    with pytest.raises(findings.FindingError, match="an upgrade call out of the profile's form"):
        findings.candidate_upgrade(ENGAGEMENT, call, {"chain_seq": 1})


def test_an_upgrade_finding_with_found_by_or_location_out_of_form_names_its_fault(home):
    # findings._upgrade_problems: either line that reads a found_by or a location that is no dict as an empty one,
    # deleted, reaches .get on it; `and` to `or` in `whole` reads a location with a host alone as whole.
    upgrade_scan()
    (f,) = findings.collect(ENGAGEMENT)
    assert findings.UPGRADE_NOT_UPGRADE in findings.problems(dict(f, found_by=None))
    assert findings.ACCESS_URL not in findings.problems(dict(f, location=None))
    assert findings.ACCESS_URL not in findings.problems(dict(f, location=dict(f["location"], path=None)))


def test_knight_findings_lists_an_upgrade_finding_seen_once_or_twice_and_a_rejected_one_on_two_lines(home, verified):
    # findings._upgrade_listing: `==` to `!=` in the plural, and `and` to `or` in the test for the verdict's line, which a
    # rejected candidate, holding a verification and no reproduce entry, then reached.
    upgrade_scan()
    (f,) = findings.collect(ENGAGEMENT)
    assert findings.LANES["web"].listing(f)[1].endswith("seen in 1 record")
    upgrade_scan(run_id="u2")
    (f,) = findings.collect(ENGAGEMENT)
    assert findings.LANES["web"].listing(f)[1].endswith("seen in 2 records")
    findings.reject(ENGAGEMENT, f["id"], "a shared lab account", "operator-1", verified[1], verified[2], verified_scope=verified[0])
    (rejected,) = findings.collect(ENGAGEMENT, public_key=verified[2])
    assert rejected["status"] == "dropped" and rejected["verification"] is not None and "chain_seq" not in rejected["reproduce"]
    assert len(findings.LANES["web"].listing(rejected)) == 2


def test_knight_findings_ends_a_verified_upgrade_findings_line_with_its_reason(home, verified):
    # findings._upgrade_listing: `or` to `and` in the reason gives the empty string for any reason.
    from knight.verify import upgrade

    upgrade_scan()
    verify_now(verified)
    (f,) = findings.collect(ENGAGEMENT)
    lines = findings.LANES["web"].listing(f)
    assert len(lines) == 3 and lines[2].endswith(upgrade.ROUNDS_OPEN_BOTH)


def test_swap_blocks_is_judged_blocks_with_the_swaps_row():
    # findings.swap_blocks with its return deleted gives None.
    args = (5, "s1", "a" * 64, "reproduced", "why", "2026-12-15T00:00:00Z", 9)
    assert findings.swap_blocks(*args) == findings.judged_blocks(findings.SWAP_KIND, *args)


def test_a_verdict_holding_a_callback_block_names_no_judged_source_even_beside_an_upgrade_block():
    # report._judged_source with its callback check deleted: a verdict holding a callback block and an upgrade block
    # named the upgrade block's entry, so _reopened_by would judge it as a drop on a call's own record.
    from knight import report

    f = {"standards": {"type": findings.UPGRADE_TYPE}}
    assert report._judged_source(f, {"upgrade": {"source_entry": 5}}) == 5
    assert report._judged_source(f, {"callback": {"source_entry": 5}, "upgrade": {"source_entry": 5}}) is None


def test_section_4_of_a_verified_upgrade_finding_names_the_isolation_basis_its_call_recorded(home, verified, monkeypatch):
    # report.upgrade_section4 with its _isolation line deleted named no basis for the upgrade call, in either tier.
    real = run.write_record
    monkeypatch.setattr(run, "write_record", lambda result, extra, may_run=None: real(result, {**extra, "isolation_basis": "confined_vm_runc"}, may_run))
    entry = upgrade_scan()
    verify_now(verified)
    assert findings.collect(ENGAGEMENT)[0]["status"] == "verified"
    for tier, (said, found) in tiers(verified).items():
        assert found == [], tier
        assert f"Isolation basis recorded by the call at audit chain entry {entry['seq']}: confined_vm_runc." in said, tier


def test_section_10_names_an_upgrade_candidates_account_on_a_full_only_line(home, verified):
    # report.web_section10 with full_only false: section 10 is full only as a whole, so neither tier changed, and the
    # line's own full_only flag was the one thing that would have kept it out of the sanitized tier had the section
    # ever been printed there. test_report holds a garak candidate's section 10 line full only the same way.
    from knight import report

    upgrade_scan()
    (f,) = findings.collect(ENGAGEMENT)
    (line,) = findings.LANES["web"].section10(report._Chain(list(audit.entries(ENGAGEMENT))), f, report.RENDERER)
    words = "".join(p if isinstance(p, str) else p.text for p in line.parts)
    assert line.full_only and "account customer signed in, asked from a foreign Origin, 1 source." in words
    said = tiers(verified)
    assert said["full"][1] == [] and said["sanitized"][1] == []
    assert "account customer signed in, asked from a foreign Origin, 1 source." in said["full"][0]
    assert "signed in, asked from a foreign Origin" not in said["sanitized"][0]
