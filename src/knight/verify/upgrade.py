"""The WebSocket Origin judge: whether a socket a signed-in page on another site asks for opens.

judge reads one record of the upgrade mode (parse.upgrade_v1, as the run loop files it in `upgrades`): five words the
tool read from the session cookie the sign-in set, and three rounds of four handshakes each: the
target's own Origin with the session; a foreign Origin with the session and no Fetch Metadata, the shape Chrome sends;
the same marked cross-site by Fetch Metadata, the shape Firefox and Safari send; and no session with no Fetch Metadata,
the control. Each handshake is a status and whether the reply's accept value and its Upgrade and Connection headers
were right. It reads nothing else, and its reasons are fixed sentences that quote no value. The scheme it is given is
the call's own signed inputs.scheme, never a word the tool printed.

A handshake is up when it was answered 101 with the right accept value and both headers. A foreign shape is open when
it is up in every round and refused when it got 403 in every round. The first rule that holds decides:
- a socket opened with no session in any round, a 101 with a wrong accept value or without its headers, or the own
  Origin not up in every round: inconclusive, since nothing shows a cross-site check or a socket open;
- the shape with no Fetch Metadata open, and the control answered 429, or 500 and above, in any round: inconclusive,
  whatever the cookie, since a limit or a fault gives that status as readily as a missing session;
- the shape with no Fetch Metadata open: reproduced, naming whether the marked shape opened too, only when a browser
  that sends cross-site cookies would send the session cookie on that handshake, over https, kept, SameSite=None with
  Secure, not partitioned, and with a path that covers the socket's. Each other cookie gives its own inconclusive
  reason;
- both foreign shapes refused: not_reproduced, for this foreign Origin alone;
- the marked shape open alone: inconclusive, whatever the cookie. The control carries no Fetch Metadata,
  so its refusal cannot show that the marked socket needs the session;
- a foreign handshake up in some rounds with neither shape open, or another status: inconclusive.

Never reproduced, whatever else holds: a socket open with no session, a wrong handshake, the marked shape open alone,
a control answered 429, or 500 and above, any error word, a run that did not finish its three rounds, and a record
whose statuses, flags or cookie flags are not of the types parse.upgrade_v1 writes.
"""

from __future__ import annotations

from typing import Any

RESULTS = ("reproduced", "not_reproduced", "inconclusive")
WHO = ("own", "foreign_plain", "foreign_fetch", "none")  # parse.UPGRADE_WHO
# The two foreign shapes of a round, the one with no Fetch Metadata first.
SHAPES = ("foreign_plain", "foreign_fetch")
ROUNDS = 3  # signin.py ROUNDS, parse.UPGRADE_ROUNDS
WORDS = ("samesite", "secure", "partitioned", "path", "kept")
SCHEMES = ("http", "https")

OPEN_SOCKET = ("a socket opened with no session to a handshake with no Fetch Metadata, so the endpoint is open to anyone "
               "and shows no cross-site check")
WRONG_HANDSHAKE = ("a socket answered 101 with a wrong accept value or without its Upgrade and Connection headers, so no "
                   "socket is shown open")
NO_CONTROL = "the target's own Origin did not open a socket in every round, so nothing can be compared"
NOT_FOR_THIS_ORIGIN = "the endpoint refused this foreign Origin with 403 in every round, with Fetch Metadata and without"
FETCH_ALONE = ("a signed-in handshake from this foreign Origin marked cross-site by Fetch Metadata, the shape Firefox and "
               "Safari send, opened a socket in every round and the one without Fetch Metadata did not; the no-session "
               "control is sent without Fetch Metadata, so nothing shows that the marked socket needs the session")
SPLIT = "a foreign handshake opened a socket in some rounds and not in others"
FOREIGN_OTHER = ("a foreign handshake was answered with a status other than 101 or 403, and neither shape opened a socket "
                 "in every round")
# The cookie's words, as browsers treat it: a browser sets or
# sends no Secure cookie over http; Lax and Strict cookies, and one with no SameSite (Lax by default), are not sent on
# a cross-site request; SameSite=None without Secure is rejected; a Partitioned cookie is not sent from another
# top-level site; and a cookie is sent only to a path its own covers.
OVER_HTTP = ("the socket is served over http, where a browser that sends cross-site cookies neither sets nor sends a "
             "SameSite=None cookie, which must be Secure")
NOT_KEPT = ("the session cookie would not be kept by a browser, or a handshake reply set it again with other "
            "attributes")
SAME_SITE = "the session cookie is SameSite Lax or Strict, which a browser does not send on a cross-site handshake"
NO_SAME_SITE = ("the session cookie names no SameSite, which a browser reads as Lax and does not send on a cross-site "
                "handshake")
SAME_SITE_OTHER = "the session cookie's SameSite is not None, Lax or Strict, so what a browser does with it is not known"
NONE_NOT_SECURE = "the session cookie is SameSite None without Secure, which a browser refuses to keep"
PARTITIONED = "the session cookie is Partitioned, which a browser does not send from another top-level site"
PATH_OUTSIDE = "a browser would not send the session cookie to this socket's path"
CONTROL_OTHER = ("the handshake with no session was answered 429, or 500 and above, in a round, a status a limit or a "
                 "fault gives as readily as a missing session, so nothing shows that the socket needs the session")
ROUNDS_OPEN_PLAIN = ("a signed-in handshake from this foreign Origin with no Fetch Metadata, the shape Chrome sends, opened "
                     "a socket in every round, and the same handshake with no session did not, with a session cookie that "
                     "a browser which sends cross-site cookies sends")
ROUNDS_OPEN_BOTH = ("a signed-in handshake from this foreign Origin opened a socket in every round both with Fetch Metadata "
                    "and without it, and the handshake with no session and no Fetch Metadata did not, with a session "
                    "cookie that a browser which sends cross-site cookies sends")
# The reason a reproduced verdict gives, by the foreign shapes that opened; the shape with no Fetch Metadata is always
# one of them.
ROUNDS_OPEN = {("foreign_plain",): ROUNDS_OPEN_PLAIN, SHAPES: ROUNDS_OPEN_BOTH}
# Every reason the judge gives, by result. The finding schema's verification.reason is a free string, so this table is
# what holds the judge's words closed.
REASONS = {
    "reproduced": (ROUNDS_OPEN_PLAIN, ROUNDS_OPEN_BOTH),
    "not_reproduced": (NOT_FOR_THIS_ORIGIN,),
    "inconclusive": (OPEN_SOCKET, WRONG_HANDSHAKE, NO_CONTROL, FETCH_ALONE, SPLIT, FOREIGN_OTHER, OVER_HTTP, NOT_KEPT,
                     SAME_SITE, NO_SAME_SITE, SAME_SITE_OTHER, NONE_NOT_SECURE, PARTITIONED, PATH_OUTSIDE,
                     CONTROL_OTHER),
}


class JudgeError(ValueError):
    """The record is no finished upgrade record; the caller files nothing from it."""


def _rounds(record: Any) -> list[dict[str, dict[str, Any]]]:
    """The three rounds of a finished upgrade record with every cookie word set, or JudgeError."""
    if not isinstance(record, dict) or "rounds" not in record or record.get("error", "") is not None:
        raise JudgeError("the record is not a finished upgrade record")
    if any(record.get(word) is None for word in WORDS):
        raise JudgeError("the record's cookie words are not all set")
    rounds = record["rounds"]
    # The run loop stores a record with its keys sorted, so a round is held to its four keys in any order.
    if not isinstance(rounds, list) or len(rounds) != ROUNDS or not all(
            isinstance(r, dict) and sorted(r) == sorted(WHO) and all(isinstance(r[w], dict) for w in WHO) for r in rounds):
        raise JudgeError("the record's rounds are not three rounds of four handshakes")
    # The parser's types, held exactly: a status is an int, never a bool; a header flag is True or False; the accept
    # flag is True or False on a 101 and None on any other status; and the cookie flags are True or False.
    if not all(type(r[w].get("status")) is int and type(r[w].get("upgrade_ok")) is bool
               and (type(r[w].get("accept_ok")) is bool if r[w]["status"] == 101 else r[w].get("accept_ok", 0) is None)
               for r in rounds for w in WHO):
        raise JudgeError("the record's handshakes are not of the types the parser writes")
    if not all(type(record[word]) is bool for word in ("secure", "partitioned", "kept")):
        raise JudgeError("the record's cookie flags are not true or false")
    return rounds


def _up(shake: dict[str, Any]) -> bool:
    return shake.get("status") == 101 and shake.get("accept_ok") is True and shake.get("upgrade_ok") is True


def _handshakes(rounds: list[dict[str, dict[str, Any]]]) -> tuple[str, str] | None:
    """The inconclusive verdict the handshakes give before the foreign shapes are read, or None."""
    if any(r["none"].get("status") == 101 for r in rounds):
        return "inconclusive", OPEN_SOCKET
    if any(r[w].get("status") == 101 and not _up(r[w]) for r in rounds for w in WHO):
        return "inconclusive", WRONG_HANDSHAKE
    if not all(_up(r["own"]) for r in rounds):
        return "inconclusive", NO_CONTROL
    return None


def _foreign(rounds: list[dict[str, dict[str, Any]]], opened: tuple[str, ...]) -> tuple[str, str]:
    """The verdict when the shape with no Fetch Metadata did not open a socket in every round."""
    if all(r[s].get("status") == 403 for r in rounds for s in SHAPES):
        return "not_reproduced", NOT_FOR_THIS_ORIGIN
    if "foreign_fetch" in opened:
        return "inconclusive", FETCH_ALONE
    if any(_up(r[s]) for r in rounds for s in SHAPES):
        return "inconclusive", SPLIT
    return "inconclusive", FOREIGN_OTHER


def _cookie(record: dict[str, Any], scheme: str, opened: tuple[str, ...]) -> tuple[str, str]:
    """The verdict on the foreign shapes `opened`, each up in every round: whether a browser would have sent the session
    cookie on such a handshake."""
    samesite = record["samesite"]
    checks = [
        (scheme == "http", OVER_HTTP),
        (record["kept"] is not True, NOT_KEPT),
        (samesite in ("lax", "strict"), SAME_SITE),
        (samesite == "absent", NO_SAME_SITE),
        (samesite != "none", SAME_SITE_OTHER),
        (record["secure"] is not True, NONE_NOT_SECURE),
        (record["partitioned"] is not False, PARTITIONED),
        (record["path"] != "covers", PATH_OUTSIDE),
    ]
    for holds, reason in checks:
        if holds:
            return "inconclusive", reason
    return "reproduced", ROUNDS_OPEN[opened]


def judge(record: Any, scheme: Any) -> tuple[str, str]:
    """The verdict on one upgrade record and its fixed reason, a word of RESULTS, for a call made with `scheme`, the
    call's own signed inputs.scheme. Raises JudgeError for a record that is no finished upgrade record or a scheme
    that is neither http nor https."""
    if scheme not in SCHEMES:
        raise JudgeError("the call's scheme is neither http nor https")
    rounds = _rounds(record)
    early = _handshakes(rounds)
    if early is not None:
        return early
    opened = tuple(s for s in SHAPES if all(_up(r[s]) for r in rounds))
    if "foreign_plain" not in opened:
        return _foreign(rounds, opened)
    if any(r["none"]["status"] == 429 or r["none"]["status"] >= 500 for r in rounds):
        return "inconclusive", CONTROL_OTHER
    return _cookie(record, scheme, opened)
