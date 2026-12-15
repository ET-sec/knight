"""The two-account read's judge: knight.verify.access.judge reads one swap record, the three rounds
of the owner's, the actor's and the sessionless read of one object, and gives reproduced, not_reproduced or
inconclusive with a fixed reason. Each test below failed before the fix: knight.verify.access did not exist.
"""

from __future__ import annotations

import pytest

from knight import findings
from knight.verify import access

A, B = "a" * 64, "b" * 64
EMPTY = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def read(status=200, sha=A, size=40, seen=True) -> dict:
    return {"status": status, "body_sha256": sha, "body_bytes": size, "marker_seen": seen}


def record(owner=None, actor=None, none=None, rounds=3, error=None) -> dict:
    one = {"owner": owner or read(), "actor": actor or read(), "none": none or read(401, B, 30, False)}
    return {"owner_signin_status": 200, "actor_signin_status": 200, "rounds": [one] * rounds, "error": error,
            "nonce": "c" * 64}


def varied(*actors) -> dict:
    """Three rounds whose actor reads differ, the owner's and the sessionless ones as in record()."""
    rec = record()
    rec["rounds"] = [{"owner": read(), "actor": a, "none": read(401, B, 30, False)} for a in actors]
    return rec


def judge(rec):
    """The judge on a record of a call whose marker is in none of its own read's text, as every call the run loop lets
    through (run.MARKER_IN_REQUEST): the tests below are of the rounds alone."""
    return access.judge(rec, echoed=False)


def test_the_judge_speaks_the_verdict_words_findings_reads():
    assert set(access.RESULTS) == set(findings.VERDICTS.values()) == {"reproduced", "not_reproduced", "inconclusive"}


# --- with a marker ----------------------------------------------------------------------------------------------------


def test_the_actor_reading_the_owners_marked_object_in_every_round_is_reproduced():
    assert judge(record()) == ("reproduced", access.ACTOR_READS)


@pytest.mark.parametrize("status", [401, 403, 404])
def test_the_actor_refused_in_every_round_is_not_reproduced(status):
    assert judge(record(actor=read(status, B, 20, False))) == ("not_reproduced", access.ACTOR_REFUSED)


def test_a_generic_page_the_actor_gets_without_the_marker_is_not_reproduced():
    assert judge(record(actor=read(200, B, 900, False))) == ("not_reproduced", access.ACTOR_REFUSED)


def test_an_object_the_sessionless_read_holds_is_public_and_never_reproduced():
    # The control: the actor reads it, but so does no session at all, so it is no access control finding.
    assert judge(record(none=read(200, A, 40, True))) == ("not_reproduced", access.PUBLIC)


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_a_redirect_is_never_reproduced(status):
    assert judge(record(actor=read(status, B, 0 if status else 1, False)))[0] == "inconclusive"
    assert judge(record(owner=read(status, B, 0, False)))[0] == "inconclusive"


@pytest.mark.parametrize("owner", [read(401, B, 20, False), read(200, B, 40, False), read(500, B, 40, True)])
def test_an_owner_who_cannot_read_their_own_marked_object_leaves_no_baseline(owner):
    assert judge(record(owner=owner)) == ("inconclusive", access.NO_BASELINE)


def test_rounds_that_disagree_are_inconclusive():
    assert judge(varied(read(), read(403, B, 20, False), read())) == ("inconclusive", access.ROUNDS_DISAGREE)


@pytest.mark.parametrize("rec", [record(rounds=2, error="timeout"), record(rounds=0, error="bad_reply"),
                                 {**record(), "rounds": None, "error": "no_session", "actor_signin_status": None}])
def test_a_swap_that_did_not_finish_its_rounds_is_inconclusive(rec):
    assert judge(rec) == ("inconclusive", access.UNFINISHED)


# --- with no marker: the body hashes alone ----------------------------------------------------------------------------


def unmarked(owner=None, actor=None, none=None) -> dict:
    return record(owner=owner or read(seen=None), actor=actor or read(seen=None), none=none or read(401, B, 30, None))


def test_with_no_marker_the_actor_getting_the_owners_body_is_reproduced():
    assert judge(unmarked()) == ("reproduced", access.ACTOR_READS)


def test_with_no_marker_another_body_is_inconclusive_since_a_time_or_a_counter_may_differ():
    assert judge(unmarked(actor=read(200, B, 40, None))) == ("inconclusive", access.BODIES_DIFFER)


def test_with_no_marker_a_refused_actor_is_not_reproduced_and_an_empty_body_proves_nothing():
    assert judge(unmarked(actor=read(403, B, 20, None))) == ("not_reproduced", access.ACTOR_REFUSED)
    empty = read(200, EMPTY, 0, None)
    assert judge(unmarked(owner=empty, actor=empty)) == ("inconclusive", access.NO_BASELINE)


def test_with_no_marker_the_owners_body_read_with_no_session_is_public():
    assert judge(unmarked(none=read(200, A, 40, None))) == ("not_reproduced", access.PUBLIC)


# --- what the judge reads and says -------------------------------------------------------------------------------------


def test_every_reason_is_a_fixed_sentence_and_quotes_no_value_of_the_record():
    reasons = (access.ACTOR_READS, access.ACTOR_REFUSED, access.PUBLIC, access.NO_BASELINE, access.ROUNDS_DISAGREE,
               access.UNFINISHED, access.BODIES_DIFFER, access.REDIRECTED, access.MARKER_ECHOED)
    assert len(set(reasons)) == len(reasons) and all(r.endswith(".") is False and len(r) <= findings.REASON_MAX for r in reasons)
    for rec in (record(), record(actor=read(302, B, 0, False)), unmarked(actor=read(200, B, 40, None))):
        word, reason = judge(rec)
        assert reason in reasons and A not in reason and B not in reason
    # The echoed reason is held to the same rules.
    assert access.judge(record(), echoed=True) == ("inconclusive", access.MARKER_ECHOED)


def test_the_judge_refuses_a_record_that_is_no_swap_record():
    for bad in ({}, {"rounds": "three"}, record() | {"rounds": [{"owner": read()}] * 3}, [], None):
        with pytest.raises(access.JudgeError):
            judge(bad)


def test_a_round_whose_keys_a_stored_record_sorted_is_judged_as_the_tools_order_is():
    # A run record is stored with its keys sorted, so the judge reads a round's three reads in any order. Failed before
    # the fix: the judge refused any order but the tool's.
    rec = record()
    rec["rounds"] = [{"actor": r["actor"], "none": r["none"], "owner": r["owner"]} for r in rec["rounds"]]
    assert judge(rec) == ("reproduced", access.ACTOR_READS)
    with pytest.raises(access.JudgeError):
        judge(record() | {"rounds": [{"actor": read(), "owner": read(), "other": read()}] * 3})
