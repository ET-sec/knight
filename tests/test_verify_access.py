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


# Both sessions answered 2xx on the check path, and a request with none was not.
SHOWN = {"owner": 200, "actor": 200, "none": 401}


def read(status=200, sha=A, size=40, seen=True) -> dict:
    return {"status": status, "body_sha256": sha, "body_bytes": size, "marker_seen": seen}


def record(owner=None, actor=None, none=None, rounds=3, error=None) -> dict:
    one = {"owner": owner or read(), "actor": actor or read(), "none": none or read(401, B, 30, False)}
    return {"owner_signin_status": 200, "actor_signin_status": 200, "checks": [dict(SHOWN), dict(SHOWN)], "rounds": [one] * rounds, "error": error,
            "nonce": "c" * 64}


def varied(*actors) -> dict:
    """Three rounds whose actor reads differ, the owner's and the sessionless ones as in record()."""
    rec = record()
    rec["rounds"] = [{"owner": read(), "actor": a, "none": read(401, B, 30, False)} for a in actors]
    return rec


def judge(rec):
    """The judge on a record of a call that named a marker in none of its own read's text, as every call the run loop
    lets through (run.MARKER_IN_REQUEST): the tests below are of the rounds alone."""
    return access.judge(rec, marked=True, echoed=False)


def judge_unmarked(rec):
    """The judge on a record of a call that named no marker, which the swap profile never makes today: its body hash
    mode, read only when the call says so."""
    return access.judge(rec, marked=False, echoed=False)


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
    assert judge_unmarked(unmarked()) == ("reproduced", access.ACTOR_READS)


def test_with_no_marker_another_body_is_inconclusive_since_a_time_or_a_counter_may_differ():
    assert judge_unmarked(unmarked(actor=read(200, B, 40, None))) == ("inconclusive", access.BODIES_DIFFER)


def test_with_no_marker_a_refused_actor_is_not_reproduced_and_an_empty_body_proves_nothing():
    assert judge_unmarked(unmarked(actor=read(403, B, 20, None))) == ("not_reproduced", access.ACTOR_REFUSED)
    empty = read(200, EMPTY, 0, None)
    assert judge_unmarked(unmarked(owner=empty, actor=empty)) == ("inconclusive", access.NO_BASELINE)


def test_with_no_marker_the_owners_body_read_with_no_session_is_public():
    assert judge_unmarked(unmarked(none=read(200, A, 40, None))) == ("not_reproduced", access.PUBLIC)


# --- what the judge reads and says -------------------------------------------------------------------------------------


def test_every_reason_is_a_fixed_sentence_and_quotes_no_value_of_the_record():
    reasons = (access.ACTOR_READS, access.ACTOR_REFUSED, access.PUBLIC, access.NO_BASELINE, access.ROUNDS_DISAGREE,
               access.UNFINISHED, access.BODIES_DIFFER, access.REDIRECTED, access.MARKER_ECHOED)
    assert len(set(reasons)) == len(reasons) and all(r.endswith(".") is False and len(r) <= findings.REASON_MAX for r in reasons)
    judged = [judge(record()), judge(record(actor=read(302, B, 0, False))), judge_unmarked(unmarked(actor=read(200, B, 40, None))),
              access.judge(record(), marked=True, echoed=True)]
    for _word, reason in judged:
        assert reason in reasons and A not in reason and B not in reason
    # The echoed reason is held to the same rules.
    assert judged[-1] == ("inconclusive", access.MARKER_ECHOED)


# The judge once took its mode from the record, so a
# record of a call that named a marker, whose reads held no marker's answer, was judged on body hashes alone. The mode
# is the call's now, and a record that answers another is refused, as one whose reads disagree is.
def test_the_judge_takes_its_mode_from_the_call_and_refuses_a_record_that_answers_another():
    for rec, marked in ((unmarked(), True), (record(), False), (unmarked(actor=read(403, B, 20, None)), True)):
        with pytest.raises(access.JudgeError, match="as the call named it"):
            access.judge(rec, marked=marked, echoed=False)
    # The control: each record judged in the mode its call named.
    assert access.judge(unmarked(), marked=False, echoed=False) == ("reproduced", access.ACTOR_READS)
    assert access.judge(record(), marked=True, echoed=False) == ("reproduced", access.ACTOR_READS)
    # A record that did not finish is inconclusive before its mode is read, as before.
    assert access.judge(record(rounds=0, error="bad_reply"), marked=False, echoed=False) == ("inconclusive", access.UNFINISHED)


def test_the_judge_refuses_a_record_that_is_no_swap_record():
    for bad in ({}, {"rounds": "three"}, record() | {"rounds": [{"owner": read()}] * 3}, [], None):
        with pytest.raises(access.JudgeError):
            judge(bad)


# --- The seeded read's table --------- Each row is a test. Each failed before the fix: knight.verify.access had no
# judge_seed.


def seen(status=200, canary=True, sha=A, size=40) -> dict:
    return {"status": status, "body_sha256": sha, "body_bytes": size, "canary_seen": canary}


def seeded(owner=None, actor=None, none=None, written=204, rounds=3, error=None) -> dict:
    one = {"owner": owner or seen(), "actor": actor or seen(), "none": none or seen(401, False, B, 30)}
    return {"owner_signin_status": 200, "actor_signin_status": 200, "checks": [dict(SHOWN), dict(SHOWN)], "seed_status": written, "canary_sha256": "c" * 64,
            "rounds": [one] * rounds, "error": error, "nonce": "c" * 64}


def seeded_varied(*actors) -> dict:
    rec = seeded()
    rec["rounds"] = [{"owner": seen(), "actor": a, "none": seen(401, False, B, 30)} for a in actors]
    return rec


def test_the_actor_reading_the_canary_the_owner_wrote_in_every_round_is_reproduced():
    assert access.judge_seed(seeded()) == ("reproduced", access.CANARY_READS)
    # The canary in a refusal page counts too: only the owner's request carried it, so the target served the write.
    assert access.judge_seed(seeded(actor=seen(403, True, B, 60))) == ("reproduced", access.CANARY_READS)


@pytest.mark.parametrize("actor", [seen(401, False, B, 20), seen(403, False, B, 20), seen(404, False, B, 20), seen(200, False, B, 900)])
def test_the_actor_refused_or_served_a_page_without_the_canary_in_every_round_is_not_reproduced(actor):
    assert access.judge_seed(seeded(actor=actor)) == ("not_reproduced", access.CANARY_REFUSED)


@pytest.mark.parametrize("none", [seen(200, True, A, 40), seen(401, True, B, 50)])
def test_the_canary_read_with_no_session_is_public_and_never_reproduced(none):
    assert access.judge_seed(seeded(none=none)) == ("not_reproduced", access.CANARY_PUBLIC)


@pytest.mark.parametrize("written", [403, 302, 500, 100])
def test_a_write_that_was_not_accepted_leaves_no_baseline_whatever_the_actor_got(written):
    # A failed plant is never a drop: the actor refused in every round is still inconclusive.
    assert access.judge_seed(seeded(written=written)) == ("inconclusive", access.CANARY_NOT_PLANTED)
    assert access.judge_seed(seeded(written=written, actor=seen(403, False, B, 20))) == ("inconclusive", access.CANARY_NOT_PLANTED)


@pytest.mark.parametrize("owner", [seen(200, False), seen(401, False, B, 20), seen(500, True)])
def test_an_owner_who_does_not_read_the_canary_back_leaves_no_baseline(owner):
    assert access.judge_seed(seeded(owner=owner)) == ("inconclusive", access.CANARY_NOT_PLANTED)
    assert access.judge_seed(seeded(owner=owner, actor=seen(403, False, B, 20))) == ("inconclusive", access.CANARY_NOT_PLANTED)


@pytest.mark.parametrize("who", ["owner", "actor", "none"])
def test_a_redirect_in_any_read_is_inconclusive(who):
    assert access.judge_seed(seeded(**{who: seen(302, False, B, 0 if who else 1)})) == ("inconclusive", access.REDIRECTED)


def test_rounds_that_disagree_or_an_actor_neither_refused_nor_served_are_inconclusive():
    assert access.judge_seed(seeded_varied(seen(), seen(403, False, B, 20), seen())) == ("inconclusive", access.ROUNDS_DISAGREE)
    assert access.judge_seed(seeded(actor=seen(500, False, B, 20))) == ("inconclusive", access.ROUNDS_DISAGREE)


# Commit 4's mutation: the judge holds a record with no error to all its rounds itself, though the parse refuses one
# without them, so the last two rows are inconclusive too.
@pytest.mark.parametrize("rec", [seeded(rounds=2, error="timeout"), seeded(rounds=0, error="bad_reply"),
                                 {**seeded(), "rounds": None, "seed_status": None, "error": "timeout"},
                                 seeded(rounds=2), {**seeded(), "rounds": None}])
def test_a_seed_that_did_not_finish_its_rounds_is_inconclusive(rec):
    assert access.judge_seed(rec) == ("inconclusive", access.UNFINISHED)


def test_the_seed_judge_refuses_a_record_that_is_no_seed_record_and_the_marker_judge_refuses_a_seed_record():
    for bad in ({}, None, [], record(), seeded() | {"rounds": [{"owner": seen()}] * 3},
                seeded() | {"rounds": [{"owner": seen(canary=None), "actor": seen(), "none": seen(401, False)}] * 3}):
        with pytest.raises(access.JudgeError):
            access.judge_seed(bad)
    with pytest.raises(access.JudgeError, match="judge_seed judges"):
        access.judge(seeded(), marked=True, echoed=False)


# Each rule reads every round, not one, and the write is read before
# any redirect.


def seeded_rounds(*rounds) -> dict:
    """A seed record of the rounds given, each a dict naming the reads that differ from the planted default."""
    rec = seeded()
    rec["rounds"] = [{"owner": seen(), "actor": seen(), "none": seen(401, False, B, 30), **r} for r in rounds]
    return rec


def test_a_canary_a_sessionless_read_got_in_one_round_alone_is_public():
    rec = seeded_rounds({}, {"none": seen(200, True, A, 40)}, {})
    assert access.judge_seed(rec) == ("not_reproduced", access.CANARY_PUBLIC)


def test_an_owner_who_missed_the_canary_in_one_round_alone_leaves_no_baseline():
    rec = seeded_rounds({}, {"owner": seen(200, False, B, 40)}, {})
    assert access.judge_seed(rec) == ("inconclusive", access.CANARY_NOT_PLANTED) and not access.planted(rec)


def test_a_redirect_in_the_last_round_alone_is_inconclusive():
    assert access.judge_seed(seeded_rounds({}, {}, {"actor": seen(302, False, B, 0)})) == ("inconclusive", access.REDIRECTED)


def test_a_write_that_was_not_accepted_is_read_before_a_redirect():
    assert access.judge_seed(seeded(written=403, actor=seen(302, False, B, 0))) == ("inconclusive", access.CANARY_NOT_PLANTED)


def test_planted_holds_a_finished_read_whose_2xx_write_the_owner_read_back_in_every_round():
    assert access.planted(seeded()) and access.planted(seeded(written=200, actor=seen(403, False, B, 20)))
    for rec in (seeded(written=403), seeded(written=302), seeded(written=None), seeded(written=True),
                seeded(owner=seen(500, True)), seeded(owner=seen(200, False)), seeded(rounds=2, error="timeout"),
                {**seeded(), "error": "timeout"}, {**seeded(), "rounds": None}, {}, None, [], "seed"):
        assert not access.planted(rec), rec


def test_the_seeded_reads_reasons_are_fixed_sentences_apart_from_the_markers():
    reasons = (access.CANARY_READS, access.CANARY_REFUSED, access.CANARY_PUBLIC, access.CANARY_NOT_PLANTED)
    marker = (access.ACTOR_READS, access.ACTOR_REFUSED, access.PUBLIC, access.NO_BASELINE, access.MARKER_ECHOED)
    assert len(set(reasons)) == len(reasons) and not set(reasons) & set(marker)
    assert all(not r.endswith(".") and len(r) <= findings.REASON_MAX and "canary" in r for r in reasons)


def test_a_round_whose_keys_a_stored_record_sorted_is_judged_as_the_tools_order_is():
    # A run record is stored with its keys sorted, so the judge reads a round's three reads in any order. Failed before
    # the fix: the judge refused any order but the tool's.
    rec = record()
    rec["rounds"] = [{"actor": r["actor"], "none": r["none"], "owner": r["owner"]} for r in rec["rounds"]]
    assert judge(rec) == ("reproduced", access.ACTOR_READS)
    with pytest.raises(access.JudgeError):
        judge(record() | {"rounds": [{"actor": read(), "owner": read(), "other": read()}] * 3})


# --- an actor nobody showed signed in is never a control that works ------------------------
# Failed before: the judge read three refusals as not_reproduced whether or not the actor had ever signed in.


def before_the_checks(rec: dict) -> dict:
    """The record as an image from before the checks wrote it."""
    return {key: value for key, value in rec.items() if key != "checks"}


@pytest.mark.parametrize("make, judged, refusal, reason, reads, public", [
    (record, judge, read(403, B, 20, False), access.ACTOR_REFUSED, access.ACTOR_READS, record(none=read())),
    (seeded, access.judge_seed, seen(403, False, B, 20), access.CANARY_REFUSED, access.CANARY_READS, seeded(none=seen())),
], ids=["swap", "seed"])
def test_a_record_with_no_check_of_its_sessions_never_drops_on_a_refused_actor(make, judged, refusal, reason, reads, public):
    old = before_the_checks(make(actor=refusal))
    assert judged(old) == ("inconclusive", access.UNCHECKED)
    # What the actor read, and what anyone reads, needs no such proof: the verdict stands on the object itself.
    assert judged(before_the_checks(make())) == ("reproduced", reads)
    assert judged(before_the_checks(public))[0] == "not_reproduced"
    # The rule before, which a verdict already in a chain was written by.
    kept = access.judge(old, marked=True, echoed=False, older=True) if make is record else access.judge_seed(old, older=True)
    assert kept == ("not_reproduced", reason)
    # With both checks the refusal is a control that works, as before.
    assert judged(make(actor=refusal)) == ("not_reproduced", reason)


# A check that fails holds back a refusal, the one verdict that needs it, and nothing else. A page anyone
# gets, a session that ended and a request with no reply each show too little; a hole the actor was shown to read stands.
@pytest.mark.parametrize("checks", [None, [], [SHOWN], [SHOWN, {**SHOWN, "actor": 401}], [SHOWN, {**SHOWN, "owner": 401}],
                                    [{**SHOWN, "owner": 302}, SHOWN], [SHOWN, {**SHOWN, "none": 200}], [{**SHOWN, "none": 200}] * 2,
                                    [SHOWN, dict.fromkeys(SHOWN)], [SHOWN, {**SHOWN, "none": None}], [SHOWN, {**SHOWN, "actor": True}],
                                    [SHOWN] * 3, ["x", "y"], "x"])
@pytest.mark.parametrize("older", [False, True])
def test_checks_that_do_not_show_both_sessions_hold_back_a_refusal_alone(checks, older):
    def swap(**reads):
        return access.judge({**record(**reads), "checks": checks}, marked=True, echoed=False, older=older)

    def seed(**reads):
        return access.judge_seed({**seeded(**reads), "checks": checks}, older=older)
    assert swap(actor=read(403, B, 20, False)) == swap(actor=read(200, B, 20, False)) == ("inconclusive", access.UNCHECKED)
    assert seed(actor=seen(403, False, B, 20)) == seed(actor=seen(200, False, B, 20)) == ("inconclusive", access.UNCHECKED)
    assert (swap(), seed()) == (("reproduced", access.ACTOR_READS), ("reproduced", access.CANARY_READS))
    assert (swap(none=read()), seed(none=seen())) == (("not_reproduced", access.PUBLIC), ("not_reproduced", access.CANARY_PUBLIC))
    assert (swap(owner=read(500)), seed(written=403)) == (("inconclusive", access.NO_BASELINE), ("inconclusive", access.CANARY_NOT_PLANTED))
