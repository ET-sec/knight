"""The two-account read's judge: whether the actor, or anyone with no session, reads what only the
owner should.

judge reads one record of the swap mode (parse.swap_v1, as the run loop files it in `swaps`): for each of three rounds,
the owner's, the actor's and the sessionless read of one object, each a status, a body hash, a body length and whether
the body held the call's marker. It reads nothing else but what the caller says of the call: whether it named a marker
(marked), which sets the judge's mode, and whether that marker is in the read's own request (echoed). Its reasons are
fixed sentences that quote no value.

With a marker, a fixed word the owner's object holds:
- reproduced: in every round the owner reads the object with its marker, the actor reads it with its marker too, and
  the sessionless read does not;
- not_reproduced: the sessionless read holds the marker in some round (the object is public, so this is no access
  control finding), or in every round the actor is refused (401, 403 or 404) or gets a 2xx page without the marker;
- inconclusive: anything else, an owner who cannot read their own object, rounds that disagree, a redirect, or a swap
  that did not finish its rounds.

The actor's refusals drop a finding only when both sessions were shown signed in on the account's check path, before the
reads and after them (`checks`): an actor that never signed in is refused everything, and that is no
control that works. A session that ended during the reads, a check path that answers a request with no session too, a
check with no reply and a record from an image before the checks each show no such thing, so a refused actor there is
inconclusive (UNCHECKED). What the actor did read, and what a request with no session read, needs no such proof and is
judged as before, so no check throws away a hole the reads have shown.

With no marker the body hashes stand in for it, the actor's read counting as the owner's only when its body is the
owner's own and not empty, so an object holding a time or a counter ends inconclusive.

Never reproduced, whatever else holds: a page the actor gets without the marker or another body, an object the
sessionless read holds, any redirect, any error word, and a marker the read's own request carries (echoed): a page that
quotes the request holds that marker, so nothing is judged on it.

judge_seed reads one record of the seed mode (parse.seed_v1): the same three rounds, each
read saying whether its body held the canary the tool wrote through the owner's session before it read, and the
write's status. The canary is the tool's own, so the target cannot choose it and no echo of the actor's request can
hold it. Its table is the marker's with the canary in the marker's place, with two differences: the canary counts in a
body of any status, where the marker counts only in a 2xx page, since only the owner's request carried it; and a write
that was not 2xx, like an owner who did not read the canary back, leaves no baseline. Which judge a record gets is its
call's profile's, never the keys its line holds, and each judge refuses the other's record. planted says whether a
seed record shows its canary planted, which decides the source a verdict rests on (findings.access_source).
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

RESULTS = ("reproduced", "not_reproduced", "inconclusive")
WHO = ("owner", "actor", "none")
ROUNDS = 3  # signin.py ROUNDS, parse.SWAP_ROUNDS
CHECKS = 2  # parse.SWAP_CHECKS: before the reads and after them
REFUSED = (401, 403, 404)

ACTOR_READS = "the actor read the owner's object in every round, and a read with no session did not"
ACTOR_REFUSED = "the actor was refused the owner's object, or got a page that is not it, in every round"
PUBLIC = "a read with no session got the owner's object, so it is public and no access control finding"
NO_BASELINE = "the owner did not read their own object in every round, so nothing can be compared"
ROUNDS_DISAGREE = "the three rounds did not agree on what the actor got"
UNFINISHED = "the two-account read did not finish its three rounds"
BODIES_DIFFER = "with no marker, the actor's body was not the owner's, and a body that holds a time or a counter differs"
UNCHECKED = ("nothing shows that both accounts were signed in while the object was read, so a refused actor shows no control "
             "that works; run the read again, with a check path that only a signed-in account gets")
REDIRECTED = "a read was answered with a redirect, which is never followed and never counts as reading the object"
MARKER_ECHOED = ("the marker is in the text the read itself sent, so a page that echoes the request would hold it, and "
                 "nothing is judged on it")
# The seeded read's reasons: each names the canary, the witness the
# tool wrote through the owner's session, so a verdict says which witness it rests on. The swap's reasons above keep
# their words: a verdict already in a chain is judged again with them, and a moved word would stop the listing.
CANARY_READS = ("the actor read the canary Knight wrote through the owner's session in every round, and a read with no "
                "session did not")
CANARY_REFUSED = ("the actor was refused the object Knight wrote a canary into, or got a page without the canary, in every "
                  "round")
CANARY_PUBLIC = "a read with no session got the canary Knight wrote, so the object is public and no access control finding"
CANARY_NOT_PLANTED = ("the canary was not planted: the owner's write was not accepted, or the owner did not read it back "
                      "in every round, so nothing can be compared")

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


def _signed_in(record: dict[str, Any]) -> bool | None:
    """Whether the record's checks show both sessions signed in before the reads and after them: a 2xx for each and none for
    a request with no session, a null status among them showing nothing. None for a record of an image from before the
    checks, which holds no such key."""
    if "checks" not in record:
        return None
    checks = record["checks"]
    return (isinstance(checks, list) and len(checks) == CHECKS
            and all(isinstance(c, dict) and sorted(c) == sorted(WHO) and all(type(c[w]) is int for w in WHO)
                    and _ok({"status": c["owner"]}) and _ok({"status": c["actor"]}) and not _ok({"status": c["none"]}) for c in checks))


def _held(record: dict[str, Any], verdict: tuple[str, str], older: bool) -> tuple[str, str]:
    """The verdict, or UNCHECKED where it rests on a refused actor nobody showed signed in. `older` keeps the older rule
    for a record with no checks, for the reader alone (findings.access_verdict)."""
    shown = _signed_in(record)
    if verdict[1] not in (ACTOR_REFUSED, CANARY_REFUSED) or shown or (shown is None and older):
        return verdict
    return "inconclusive", UNCHECKED


def judge(record: Any, *, marked: bool, echoed: bool, older: bool = False) -> tuple[str, str]:
    """The verdict on one swap record and its fixed reason, a word of RESULTS. Raises JudgeError for a record that is
    no swap record. Each caller says both keywords from the call, so none can leave either out.

    `marked` says the call named a marker. The judge takes its mode from it, never from the record, and refuses a
    record whose reads say otherwise: a record of a marked
    call that held no marker's answer would be judged on body hashes alone, a weaker test the profile never asks for.

    `echoed` says the call's marker is in the text its own read sent (echoed above): such a marker counts for nothing,
    since a page that quotes the request holds it, so the record is inconclusive in MARKER_ECHOED. The run loop
    refuses such a call (run.MARKER_IN_REQUEST); a record written before it did is judged so."""
    rounds = _rounds(record)
    # The table is the call's profile's: a seed record handed to
    # the marker's judge is refused, as a swap record handed to judge_seed is.
    if "seed_status" in record:
        raise JudgeError("the record is a seeded read's, which judge_seed judges")
    if record["error"] is not None or rounds is None or len(rounds) != ROUNDS:
        return "inconclusive", UNFINISHED
    seen = {r[w].get("marker_seen") is None for r in rounds for w in WHO}
    if len(seen) != 1:
        raise JudgeError("the record's reads do not agree on whether the call named a marker")
    if seen != {not marked}:
        raise JudgeError("the record's reads do not answer the call's marker as the call named it")
    if marked and echoed:
        return "inconclusive", MARKER_ECHOED
    return _held(record, _verdict(rounds, marked=marked), older)


def planted(record: Any) -> bool:
    """Whether a seed record shows its canary planted: a finished read (no error word, all its rounds) whose write was
    2xx and whose owner read the canary back in a 2xx page in every round. judge_seed never says CANARY_NOT_PLANTED or
    UNFINISHED of such a record. False for any record out of form, never raised: the judge refuses those."""
    try:
        rounds = _rounds(record)
    except JudgeError:
        return False
    written = record.get("seed_status")
    return record["error"] is None and rounds is not None and len(rounds) == ROUNDS and type(written) is int \
        and 200 <= written <= 299 and all(_ok(r["owner"]) and r["owner"].get("canary_seen") is True for r in rounds)


def judge_seed(record: Any, *, older: bool = False) -> tuple[str, str]:
    """The verdict on one record of the seed mode (parse.seed_v1, filed in `swaps` beside the swap mode's) and its fixed
    reason, a word of RESULTS. Raises JudgeError for a record that is no seed record. Its table,
    in order:

    - inconclusive: the read did not finish (UNFINISHED); the write was not 2xx (CANARY_NOT_PLANTED); a read was a
      redirect (REDIRECTED); the owner did not read the canary back in every round (CANARY_NOT_PLANTED);
    - not_reproduced: a read with no session held the canary in some round (CANARY_PUBLIC);
    - reproduced: the actor's body held the canary in every round (CANARY_READS);
    - not_reproduced: in every round the actor was refused (401, 403 or 404) or got a 2xx page, without the canary
      (CANARY_REFUSED); inconclusive instead when its checks do not show both sessions signed in (UNCHECKED);
    - inconclusive: anything else, rounds that disagree among it (ROUNDS_DISAGREE).

    A failed plant is never a drop: no not_reproduced without the owner's baseline. The canary counts in any body,
    whatever its status: the tool made it and only the owner's request carried it, so a refusal page that holds it
    served the owner's write all the same."""
    rounds = _rounds(record)
    if "seed_status" not in record:
        raise JudgeError("the record is not a seed record")
    if record["error"] is not None or rounds is None or len(rounds) != ROUNDS:
        return "inconclusive", UNFINISHED
    if not all(type(r[w].get("canary_seen")) is bool for r in rounds for w in WHO):
        raise JudgeError("the record's reads do not say whether each body held the canary")
    return _held(record, _seed_verdict(record["seed_status"], rounds), older)


def _seed_verdict(written: Any, rounds: Sequence[dict[str, dict[str, Any]]]) -> tuple[str, str]:
    """judge_seed's table on a finished read's write status and rounds."""
    if not (type(written) is int and 200 <= written <= 299):
        return "inconclusive", CANARY_NOT_PLANTED
    if any(300 <= r[w].get("status", 0) <= 399 for r in rounds for w in WHO):
        return "inconclusive", REDIRECTED
    if not all(_ok(r["owner"]) and r["owner"]["canary_seen"] for r in rounds):
        return "inconclusive", CANARY_NOT_PLANTED
    if any(r["none"]["canary_seen"] for r in rounds):
        return "not_reproduced", CANARY_PUBLIC
    if all(r["actor"]["canary_seen"] for r in rounds):
        return "reproduced", CANARY_READS
    if all((r["actor"].get("status") in REFUSED or _ok(r["actor"])) and not r["actor"]["canary_seen"] for r in rounds):
        return "not_reproduced", CANARY_REFUSED
    return "inconclusive", ROUNDS_DISAGREE
