"""The two-account read's judge: whether the actor, or anyone with no session, reads what only the
owner should.

judge reads one record of the swap mode (parse.swap_v1, as the run loop files it in `swaps`): for each of three rounds,
the owner's, the actor's and the sessionless read of one object, each a status, a body hash, a body length and whether
the body held the call's marker. It reads nothing else but whether that marker is in the read's own request, which the
caller says (echoed), and its reasons are fixed sentences that quote no value.

With a marker, a fixed word the owner's object holds:
- reproduced: in every round the owner reads the object with its marker, the actor reads it with its marker too, and
  the sessionless read does not;
- not_reproduced: the sessionless read holds the marker in some round (the object is public, so this is no access
  control finding), or in every round the actor is refused (401, 403 or 404) or gets a 2xx page without the marker;
- inconclusive: anything else, an owner who cannot read their own object, rounds that disagree, a redirect, or a swap
  that did not finish its rounds.

With no marker the body hashes stand in for it, the actor's read counting as the owner's only when its body is the
owner's own and not empty, so an object holding a time or a counter ends inconclusive.

Never reproduced, whatever else holds: a page the actor gets without the marker or another body, an object the
sessionless read holds, any redirect, any error word, and a marker the read's own request carries (echoed): a page that
quotes the request holds that marker, so nothing is judged on it.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

RESULTS = ("reproduced", "not_reproduced", "inconclusive")
WHO = ("owner", "actor", "none")
ROUNDS = 3  # signin.py ROUNDS, parse.SWAP_ROUNDS
REFUSED = (401, 403, 404)

ACTOR_READS = "the actor read the owner's object in every round, and a read with no session did not"
ACTOR_REFUSED = "the actor was refused the owner's object, or got a page that is not it, in every round"
PUBLIC = "a read with no session got the owner's object, so it is public and no access control finding"
NO_BASELINE = "the owner did not read their own object in every round, so nothing can be compared"
ROUNDS_DISAGREE = "the three rounds did not agree on what the actor got"
UNFINISHED = "the two-account read did not finish its three rounds"
BODIES_DIFFER = "with no marker, the actor's body was not the owner's, and a body that holds a time or a counter differs"
REDIRECTED = "a read was answered with a redirect, which is never followed and never counts as reading the object"
MARKER_ECHOED = ("the marker is in the text the read itself sent, so a page that echoes the request would hold it, and "
                 "nothing is judged on it")

# The words every read of the swap mode sends besides its method, its object's path, its Host header, the session's
# name or cookie name, and the session (signin.py request_head, session_header and swap_read). A page that echoes the
# request holds each of them, so a marker inside any of them is no sign of the owner's object.
# A copy of the tool's words: tests/test_signin.py builds each send form's real read with the tool's own
# swap_read and holds every word it sends to this list.
READ_WORDS = ("HTTP/1.1", "Host:", "User-Agent: knight-replay (authorized security test)", "Accept: */*",
              "Connection: close", "Cookie:", "Authorization: Bearer")


def echoed(marker: str, *sent: str) -> bool:
    """Whether `marker` is in the text a read of the swap mode sends, letter case aside: in `sent`, the read's method,
    its object's path with its query and its Host header, and the session's name and cookie name where the caller knows
    them, or in READ_WORDS. A page that answers the read by quoting the request then holds the marker whatever it is.
    The session's value is the target's, chosen at the sign-in, and no caller knows it before the call."""
    wanted = marker.lower()
    return any(wanted in text.lower() for text in (*sent, *READ_WORDS))


class JudgeError(ValueError):
    """The record is no swap record; the caller files nothing from it."""


def _rounds(record: Any) -> list[dict[str, dict[str, Any]]] | None:
    if not isinstance(record, dict) or "rounds" not in record or "error" not in record:
        raise JudgeError("the record is not a swap record")
    rounds = record["rounds"]
    if rounds is None:
        return None
    # A stored record keeps its keys sorted, so a round is held to its three keys in any order.
    if not isinstance(rounds, list) or not all(isinstance(r, dict) and sorted(r) == sorted(WHO) and all(isinstance(r[w], dict) for w in WHO)
                                               for r in rounds):
        raise JudgeError("the record's rounds are not three reads each")
    return rounds


def _ok(read: dict[str, Any]) -> bool:
    return isinstance(read.get("status"), int) and 200 <= read["status"] <= 299


def _holds(read: dict[str, Any], owner: dict[str, Any], marked: bool) -> bool:
    """Whether a 2xx read is the owner's object: its marker, or with no marker the owner's own non-empty body."""
    if not _ok(read):
        return False
    if marked:
        return read.get("marker_seen") is True
    return read.get("body_sha256") == owner.get("body_sha256") and (read.get("body_bytes") or 0) > 0


def _verdict(rounds: Sequence[dict[str, dict[str, Any]]], marked: bool) -> tuple[str, str]:
    if any(300 <= r[w].get("status", 0) <= 399 for r in rounds for w in WHO):
        return "inconclusive", REDIRECTED
    if not all(_ok(r["owner"]) and (r["owner"].get("marker_seen") is True if marked else (r["owner"].get("body_bytes") or 0) > 0)
               for r in rounds):
        return "inconclusive", NO_BASELINE
    if any(_holds(r["none"], r["owner"], marked) for r in rounds):
        return "not_reproduced", PUBLIC
    reads = [_holds(r["actor"], r["owner"], marked) for r in rounds]
    if all(reads):
        return "reproduced", ACTOR_READS
    refused = [r["actor"].get("status") in REFUSED or (marked and _ok(r["actor"]) and r["actor"].get("marker_seen") is False)
               for r in rounds]
    if all(refused):
        return "not_reproduced", ACTOR_REFUSED
    if any(reads) or len(set(refused)) > 1:
        return "inconclusive", ROUNDS_DISAGREE
    return "inconclusive", BODIES_DIFFER if not marked else ROUNDS_DISAGREE


def judge(record: Any, *, echoed: bool) -> tuple[str, str]:
    """The verdict on one swap record and its fixed reason, a word of RESULTS. Raises JudgeError for a record that is
    no swap record. `echoed` says the call's marker is in the text its own read sent (echoed above): such a marker
    counts for nothing, since a page that quotes the request holds it, so a record that names one is inconclusive in
    MARKER_ECHOED. The run loop refuses such a call (run.MARKER_IN_REQUEST); a record written before it did is judged
    so. Each caller says it from the call, so none can leave it out."""
    rounds = _rounds(record)
    if record["error"] is not None or rounds is None or len(rounds) != ROUNDS:
        return "inconclusive", UNFINISHED
    seen = {r[w].get("marker_seen") is None for r in rounds for w in WHO}
    if len(seen) != 1:
        raise JudgeError("the record's reads do not agree on whether the call named a marker")
    marked = seen == {False}
    if marked and echoed:
        return "inconclusive", MARKER_ECHOED
    return _verdict(rounds, marked=marked)
