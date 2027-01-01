import errno
import hashlib
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, NoReturn

import pytest

from knight import anchor, audit, credential, dispatch, osint, run, scope

SCOPE = {
    "engagement": "lab-001",
    "halted": False,
    "window": {"start": "2026-01-01T00:00:00Z", "end": "2099-01-01T00:00:00Z"},
}


@pytest.fixture
def home(tmp_path, monkeypatch, idle_daemons):
    # A halt here is about the halt file and the credential: every daemon it sweeps runs nothing.
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    return tmp_path / "home"


def cred(scope: dict[str, Any] = SCOPE) -> Any:
    return credential.RunCredential("lab-001", {"r1"}, lambda: scope)


def kinds():
    return [e["kind"] for e in audit.read("lab-001")]


def test_a_new_credential_lives_fifteen_minutes(home):
    c = cred()
    c.check()
    assert c.expires - c.renewed_at == timedelta(minutes=15)
    assert kinds() == ["credential_issue"]


def test_renewal_issues_a_new_token_and_records_both(home):
    c = cred()
    first = c.token
    assert c.renew()
    assert c.token != first
    entry = audit.read("lab-001")[-1]
    assert entry["kind"] == "credential_renew" and entry["data"]["replaces"] == first[:8]


def test_an_expired_credential_starts_nothing(home, monkeypatch):
    c = cred()
    later = credential._now() + timedelta(minutes=16)
    monkeypatch.setattr(credential, "_now", lambda: later)
    with pytest.raises(credential.CredentialError, match="expired"):
        c.check()


def test_a_credential_that_only_ran_out_is_renewed_once_before_a_call_starts(home, monkeypatch):
    c = cred()
    c.may_start()
    assert kinds() == ["credential_issue"]  # nothing is renewed while it holds
    later = credential._now() + timedelta(minutes=16)
    monkeypatch.setattr(credential, "_now", lambda: later)
    c.may_start()
    c.may_start()
    assert kinds() == ["credential_issue", "credential_renew"]


def test_workers_that_find_the_credential_out_together_renew_it_once(home, monkeypatch):
    # Each renewed it in turn, and every renewal reads the scope, the chain and the owner's proof again.
    c = cred()
    later = credential._now() + timedelta(minutes=16)
    monkeypatch.setattr(credential, "_now", lambda: later)
    real, asked, wrong = c.renew, [], []

    def slow():
        asked.append(threading.get_ident())
        time.sleep(0.5)
        return real()

    def worker():
        try:
            c.may_start()
        except Exception as exc:  # noqa: BLE001 - a worker that raises fails the test below
            wrong.append(exc)

    monkeypatch.setattr(c, "renew", slow)
    workers = [threading.Thread(target=worker) for _ in range(4)]
    for w in workers:
        w.start()
    for w in workers:
        w.join(30)
    assert wrong == [] and len(asked) == 1 and kinds() == ["credential_issue", "credential_renew"]


def test_a_credential_whose_renewal_gives_nothing_starts_no_call(home, monkeypatch):
    # An ended run's renewal stops waiting and revokes nothing, so the credential stays out, and the call is refused for that.
    c = cred()
    later = credential._now() + timedelta(minutes=16)
    monkeypatch.setattr(credential, "_now", lambda: later)
    monkeypatch.setattr(c, "renew", lambda: False)
    with pytest.raises(credential.CredentialExpired, match="run credential expired"):
        c.may_start()
    c.revoke("the owner's record was deleted")
    monkeypatch.setattr(c, "renew", lambda: pytest.fail("a revoked credential was renewed"))
    with pytest.raises(credential.CredentialError, match="revoked: the owner's record was deleted"):
        c.may_start()


def test_a_halt_revokes_at_once(home):
    c = cred()
    audit.halt("lab-001", "drill", "tester")
    with pytest.raises(credential.CredentialError, match="halted"):
        c.check()
    assert "credential_revoke" in kinds()
    assert not c.renew()


def test_renewal_fails_when_the_scope_no_longer_verifies(home):
    def broken():
        raise ValueError("signature on lab.yaml does not match its contents")

    c = credential.RunCredential("lab-001", {"r1"}, broken)
    assert not c.renew()
    with pytest.raises(credential.CredentialError, match="no longer verifies"):
        c.check()


def test_renewal_fails_outside_the_window(home):
    closed = dict(SCOPE, window={"start": "2020-01-01T00:00:00Z", "end": "2020-01-02T00:00:00Z"})
    c = cred(closed)
    assert not c.renew()
    assert "outside the engagement window" in c.revoked_reason


@pytest.mark.parametrize("window", [{}, {"start": "soon", "end": "later"}])
def test_renewal_fails_on_an_unreadable_window(home, window):
    assert not cred(dict(SCOPE, window=window)).renew()


def test_renewal_fails_when_the_signed_scope_says_halted(home):
    assert not cred(dict(SCOPE, halted=True)).renew()


def test_renewal_fails_after_a_refused_call(home):
    c = cred()
    audit.append("lab-001", "call", {"run_id": "r1", "status": "refused"})
    assert not c.renew()
    assert "1 refused calls" in c.revoked_reason


@pytest.mark.parametrize("flag", ["decoy", "lane_stopped", "claim_refused"])
def test_a_decoy_stop_and_the_refusals_that_follow_it_do_not_count(home, flag):
    # A decoy stops only its lane (dispatch.py); revoking the whole run for it would stop every other lane too.
    c = cred()
    audit.append("lab-001", "call", {"run_id": "r1", "status": "refused", flag: True})
    assert c.renew()


def test_a_refusal_in_another_run_does_not_count(home):
    c = cred()
    audit.append("lab-001", "call", {"run_id": "other", "status": "refused"})
    assert c.renew()


# --- The renewal counts refusals from the verified chain, by sequence number ---------------
# Each test below failed before its fix, except the pin marked as such.


def test_a_refusal_edited_out_of_the_chain_revokes_at_renewal(home):
    # The renewal read the chain unverified (audit.read), so a refusal edited to "done" in the file let the run renew.
    # Two later entries keep the edit out of the tail an append checks.
    c = cred()
    audit.append("lab-001", "call", {"run_id": "r1", "status": "refused"})
    audit.append("lab-001", "lane_stopped", {"lane": "web"})
    audit.append("lab-001", "lane_stopped", {"lane": "osint"})
    path = audit.chain_path("lab-001")
    path.write_text(path.read_text().replace('"status": "refused"', '"status": "done"'))
    assert not c.renew()
    assert "the audit chain does not verify" in c.revoked_reason and "entry 1 was changed after it was written" in c.revoked_reason
    assert "credential_renew" not in kinds()


def test_a_refusal_counts_at_renewal_whatever_the_clock_says(home, monkeypatch):
    # The renewal counted refusals by wall-clock time since the last issue, so a clock ahead of the chain's own
    # timestamps skipped a refusal written after the issue. It counts by sequence number now.
    ahead = datetime.now(UTC) + timedelta(minutes=5)
    monkeypatch.setattr(credential, "_now", lambda: ahead)
    c = cred()
    audit.append("lab-001", "call", {"run_id": "r1", "status": "refused"})
    assert not c.renew()
    assert c.revoked_reason == "1 refused calls since the last renewal"


def test_a_refusal_before_the_last_issue_is_not_counted_again(home):
    # Guard for the count by sequence number: a refusal the renewal before this one already answered is behind it.
    audit.append("lab-001", "call", {"run_id": "r1", "status": "refused"})
    c = cred()
    assert c.renew()
    assert kinds() == ["call", "credential_issue", "credential_renew"]


def test_the_uncounted_refusal_marks_are_one_list(home):
    # Pin: the marks a renewal leaves uncounted live in one constant, with exactly these eight names.
    assert credential.UNCOUNTED == ("claim_refused", "decoy", "lane_stopped", "run_stopped", "source_stopped", "lookup_refused", "family_untested", "off_lab_refused")
    c = cred()
    for mark in credential.UNCOUNTED:
        audit.append("lab-001", "call", {"run_id": "r1", "status": "refused", mark: True})
    assert c.renew()


def test_a_refusal_counts_by_its_class_and_an_old_entry_by_its_marks(home):
    # A stopped Docker daemon, an opa that cannot answer and a tool's own failure are no target's doing, so
    # a refusal of those classes never counts. An entry written before failure classes has none and is read by its
    # marks, as before; an unknown class is counted, so nothing reads as uncounted by mistake.
    def entry(seq, **data):
        return {"seq": seq, "kind": "call", "data": {"run_id": "r1", "status": "refused", **data}}

    counted = [entry(1), entry(2, failure_class="target_caused"), entry(3, failure_class="policy"), entry(4, failure_class="not-a-class")]
    uncounted = [entry(10 + n, failure_class=c) for n, c in enumerate(("infra_transient", "infra_fatal", "infra_disruption", "tool", "operator", "unknown_outcome", "decoy"))]
    uncounted += [entry(20, claim_refused=True), entry(21, failure_class="policy", run_stopped=True), entry(22, failure_class="target_caused", decoy=True)]
    assert credential.refused_since(counted + uncounted, {"r1"}, 0) == len(counted)
    from knight import failure

    assert [failure.counted(e["data"]) for e in counted] == [True] * len(counted)
    assert [failure.counted(e["data"]) for e in uncounted] == [False] * len(uncounted)
    # Only a refusal counts, whatever its class.
    assert not failure.counted({"run_id": "r1", "status": "failed", "failure_class": "target_caused"})


def test_every_uncounted_mark_has_a_class(home):
    from knight import failure

    assert failure.NAMES == ("target_caused", "decoy", "policy", "infra_transient", "infra_fatal", "infra_disruption", "tool", "operator", "unknown_outcome")
    # One is reserved: no code writes it yet. knight reconcile writes unknown_outcome.
    assert failure.WRITTEN == tuple(n for n in failure.NAMES if n != "infra_disruption")
    assert tuple(failure.MARKS) == credential.UNCOUNTED
    assert all(cls in failure.WRITTEN for cls in failure.MARKS.values())
    assert failure.MARKS == {
        "claim_refused": "policy", "decoy": "decoy", "lane_stopped": "decoy", "run_stopped": "policy",
        "source_stopped": "tool", "lookup_refused": "infra_fatal", "family_untested": "policy", "off_lab_refused": "policy",
    }
    # An old entry's class is read from its marks.
    assert failure.of({"status": "refused", "lookup_refused": True}) == "infra_fatal"
    assert failure.of({"status": "refused"}) is None
    assert failure.of({"status": "refused", "failure_class": "tool", "decoy": True}) == "tool"


def test_a_revocation_the_chain_cannot_take_still_holds(home):
    # A revocation raised when the chain refused its entry, so a renewal that failed on a broken chain left the
    # credential live. It holds in memory now, written or not.
    c = cred()
    path = audit.chain_path("lab-001")
    path.write_text(path.read_text()[:-5])
    c.revoke("drill")
    assert c.revoked_reason == "drill"
    with pytest.raises(credential.CredentialError, match="drill"):
        c.check()


def test_a_run_on_an_engagement_with_a_closed_marker_alone_gets_no_credential_and_writes_nothing(home):
    # A5: audit.not_closed refuses on the closed marker as well as on the chain's engagement_closed entry. With the
    # marker alone, and no such entry in the chain, the credential's issue entry is refused in the marker's words and
    # the chain is left byte for byte as it was. Failed first with the check taken out of RunCredential's issue.
    audit.append("lab-001", "note", {"n": 1})
    held = audit.read_text("lab-001")
    marker = audit.closed_path("lab-001")
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text("")
    with pytest.raises(audit.AuditError) as refused:
        credential.RunCredential("lab-001", {"r1"}, lambda: SCOPE, SCOPE)
    assert str(refused.value) == (f"engagement lab-001 is closed ({marker}): it takes no call, no claim and no new key, "
                                  "whatever its audit chain holds; reopening it needs a new engagement id")
    assert audit.read_text("lab-001") == held and kinds() == ["note"]


def test_the_window_ending_stops_the_credential_at_once(home, monkeypatch):
    c = credential.RunCredential("lab-001", {"r1"}, lambda: SCOPE, SCOPE)
    c.check()
    monkeypatch.setattr(credential, "_now", lambda: datetime(2099, 6, 1, tzinfo=UTC))
    with pytest.raises(credential.CredentialError, match="outside the engagement window"):
        c.check()
    assert c.stopped() == "run credential revoked: outside the engagement window"
    assert "credential_revoke" in kinds()


def test_stopped_is_none_while_the_credential_holds(home):
    assert cred().stopped() is None


@pytest.mark.parametrize("flag", ["run_stopped"])
def test_a_call_stopped_with_its_run_does_not_count(home, flag):
    c = cred()
    audit.append("lab-001", "call", {"run_id": "r1", "status": "refused", flag: True})
    assert c.renew()


def test_a_renewal_keeps_the_scope_it_verified(home):
    newer = dict(SCOPE, engagement="lab-001")
    c = credential.RunCredential("lab-001", {"r1"}, lambda: newer, SCOPE)
    assert c.renew() and c.scope is newer


def test_a_call_gets_the_scope_as_its_file_says_now_and_writes_no_renewal_for_it(home):
    # Failed before: only a renewal read the file again, and no call was handed it.
    on_disk = [SCOPE]
    c = credential.RunCredential("lab-001", {"r1"}, lambda: on_disk[0], SCOPE)
    assert c.in_force() is SCOPE
    on_disk[0] = dict(SCOPE, excluded=["juice-shop.lab.test"])
    assert c.in_force() is on_disk[0] and c.scope is on_disk[0]
    assert kinds() == ["credential_issue"]


@pytest.mark.parametrize(("change", "why"), [
    ({"engagement": "lab-002"}, "the scope file is now for another engagement than this run's"),
    ({"halted": True}, "engagement halted"),
    ({"window": {"start": "2026-01-01T00:00:00Z", "end": "2026-01-02T00:00:00Z"}}, "outside the engagement window"),
], ids=["another engagement", "halted", "closed"])
def test_a_scope_no_call_may_run_under_revokes_at_the_next_call_and_at_the_next_renewal(home, change, why):
    for ask in (lambda c: c.in_force(), lambda c: c.renew() or c.check()):
        c = credential.RunCredential("lab-001", {"r1"}, lambda: SCOPE | change, SCOPE)
        with pytest.raises(credential.CredentialError, match=f"revoked: {why}"):
            ask(c)
        assert c.revoked_reason == why and c.scope is SCOPE


def test_a_read_that_fails_on_knights_own_side_is_tried_again_for_a_call_and_revokes_after_the_last_try(home, monkeypatch):
    c = credential.RunCredential("lab-001", {"r1"}, flaky(1), SCOPE)
    waits = waits_of(c, monkeypatch)
    assert c.in_force()["engagement"] == "lab-001" and waits == [credential.RENEW_RETRY_SECONDS[0]]
    c = credential.RunCredential("lab-001", {"r2"}, flaky(99), SCOPE)
    waits = waits_of(c, monkeypatch)
    with pytest.raises(credential.CredentialError, match="could not be read for a call after 4 tries"):
        c.in_force()
    assert waits == list(credential.RENEW_RETRY_SECONDS)


def test_an_older_read_never_takes_the_place_of_a_newer_one(home):
    # One reader reads while another waits, so what the second reads and keeps is the newer.
    import threading

    older, newer, reading, go = dict(SCOPE, excluded=["older"]), dict(SCOPE, excluded=["newer"]), threading.Event(), threading.Event()
    on_disk = [older]

    def recheck():
        got = on_disk[0]
        if got is older:
            reading.set()
            assert go.wait(30)
        return got

    c = credential.RunCredential("lab-001", {"r1"}, recheck, SCOPE)
    first = threading.Thread(target=c.in_force)
    first.start()
    assert reading.wait(30)
    on_disk[0] = newer
    second = threading.Thread(target=c.in_force)
    second.start()
    go.set()
    first.join(30)
    second.join(30)
    assert not first.is_alive() and not second.is_alive() and c.scope is newer


def test_a_call_whose_read_stopped_the_run_is_refused_at_once_and_reads_no_second_time(home):
    # What failed is an entry of the stop, which the run's end tries again, so a call neither
    # waits for the retries nor writes a failed renewal. It would have waited 21 seconds and written three.
    asked = []

    def recheck():
        asked.append(1)
        c.revoke("the owner's proof stopped holding")
        raise OSError("no space left")

    c = credential.RunCredential("lab-001", {"r1"}, recheck, SCOPE)
    with pytest.raises(credential.CredentialError, match="revoked: the owner's proof stopped holding"):
        c.in_force()
    assert asked == [1] and kinds() == ["credential_issue", "credential_revoke"]


def test_a_call_waiting_to_read_the_scope_is_refused_while_another_read_still_kills(home):
    # A stop revokes in memory, then kills, which can take minutes: a call that waits for its turn learns of it at once.
    import threading

    killing, over = threading.Event(), threading.Event()

    def recheck():
        c.revoke("the owner's proof stopped holding", after=lambda: (killing.set(), over.wait(30)))
        return SCOPE

    def reads():
        with pytest.raises(credential.CredentialError, match="revoked: the owner's proof stopped holding"):
            c.in_force()
        done.append(over.is_set())

    c, done = credential.RunCredential("lab-001", {"r1"}, recheck, SCOPE), []
    first, second = threading.Thread(target=reads), threading.Thread(target=reads)
    first.start()
    try:
        assert killing.wait(30)
        second.start()
        second.join(10)
        assert done == [False]
    finally:
        over.set()
        first.join(30)
    assert done == [False, True]


ON_DISK = dict(SCOPE, excluded=["on.disk.test"])


@pytest.mark.parametrize(("raised", "asked", "reason"), [
    (scope.AnotherScope("another scope", ON_DISK), ON_DISK, "another scope"),
    (scope.AnotherScope("another scope"), SCOPE, "another scope"),
    (scope.ScopeError("does not match its contents"), SCOPE, "scope no longer verifies: does not match its contents"),
    (anchor.AnchorError("the anchor changed"), SCOPE, "scope no longer verifies: the check raised "),
    (audit.AuditError("the chain does not verify"), None, "scope no longer verifies: the chain does not verify"),
], ids=["another, whole", "another, its passkey half unheld", "unsigned", "the anchor", "no scope's fault"])
def test_a_scope_that_ends_a_run_revokes_first_then_asks_the_owners_side_and_writes_last(home, raised, asked, reason):
    # No call starts while the owner's side is asked, which can take minutes, and no kill waits for the
    # chain. It is asked about a scope that verified, never about a text nobody signed.
    seen = []

    def recheck():
        raise raised

    c = credential.RunCredential("lab-001", {"r1"}, recheck, SCOPE)
    c.owners_side = lambda held, engagement: seen.append((held, engagement, c.revoked_reason, kinds()))
    with pytest.raises(credential.CredentialError):
        c.in_force()
    assert c.revoked_reason.startswith(reason) and kinds() == ["credential_issue", "credential_revoke"]
    assert seen == ([] if asked is None else [(asked, "lab-001", c.revoked_reason, ["credential_issue"])])


@pytest.mark.parametrize("ask", [lambda c: c.in_force(), lambda c: c.renew() or c.check()], ids=["a call", "a renewal"])
def test_a_scope_that_cannot_be_read_asks_the_owners_side_once_after_the_last_try(home, monkeypatch, ask):
    # The operator's key file gone, say. Failed before: four tries, and nobody was asked.
    c = credential.RunCredential("lab-001", {"r1"}, flaky(99), SCOPE)
    waits, seen = waits_of(c, monkeypatch), []
    c.owners_side = lambda held, engagement: seen.append((held, len(waits)))
    with pytest.raises(credential.CredentialError, match="after 4 tries"):
        ask(c)
    assert seen == [(SCOPE, len(credential.RENEW_RETRY_SECONDS))]


def test_a_read_whose_own_stop_revoked_the_run_asks_the_owners_side_no_second_time(home):
    def recheck():
        c.revoke("the owner's proof stopped holding")
        raise ValueError("the stop's own words")

    c, seen = credential.RunCredential("lab-001", {"r1"}, recheck, SCOPE), []
    c.owners_side = lambda held, engagement: seen.append(held)
    with pytest.raises(credential.CredentialError, match="stopped holding"):
        c.in_force()
    assert seen == []


def test_revoking_twice_records_once(home):
    c = cred()
    c.revoke("one")
    c.revoke("two")
    assert kinds().count("credential_revoke") == 1
    assert c.revoked_reason == "one"


def test_the_renewer_renews_on_its_timer_and_stops_on_failure(home):
    # A fixed 0.3 second sleep starved under load and saw fewer than two renewals. The test now waits for the second
    # renewal against a 5 second deadline, and waits for the stopped renewer's thread to end before it counts.
    import time

    c = cred()
    with credential.Renewer(c, every=timedelta(seconds=0.05)):
        deadline = time.monotonic() + 5
        while kinds().count("credential_renew") < 2 and time.monotonic() < deadline:
            time.sleep(0.01)
        assert kinds().count("credential_renew") >= 2
    reached = kinds().count("credential_renew")
    audit.append("lab-001", "call", {"run_id": "r1", "status": "refused"})
    with credential.Renewer(c, every=timedelta(seconds=0.05)) as r:
        # Six ticks of the timer, then the thread must end on its own: the failed renewal stops it.
        time.sleep(0.3)
        r._thread.join(timeout=5)
        assert not r._thread.is_alive()
    assert kinds().count("credential_renew") == reached
    with pytest.raises(credential.CredentialError):
        c.check()


def test_a_batch_stops_starting_calls_once_its_credential_dies(home, monkeypatch):
    started = []

    def fake(c, *a, **k):
        started.append(c["run_id"])
        if len(started) == 2:
            audit.halt("lab-001", "drill", "tester")
        return run.Result("done", dict(c))

    monkeypatch.setattr(run, "execute", fake)
    calls = [{"engagement": "lab-001", "run_id": f"r{i}", "lane": "scout", "tool": "nmap", "target": "a.lab.test"} for i in range(5)]
    results = dispatch.execute_many(calls, SCOPE, None, workers=1)
    assert [r.status for r in results] == ["done", "done", "refused", "refused", "refused"]
    assert "revoked" in results[2].reasons[0]
    assert kinds()[0] == "credential_issue"


# --- Refused lookups count at renewal --------------------------------------
# Each test below failed before its fix, except the guards marked as such.


def test_a_refused_osint_lookup_counts_at_renewal(home):
    # Lookups run under the run credential now (dispatch.py). The renewal counted only `call` entries, so a lookup
    # the gate refused for a poisoned destination never revoked the run it was part of.
    c = cred()
    audit.append("lab-001", "osint_query", {"run_id": "r1", "status": "refused"})
    assert not c.renew()
    assert "1 refused calls" in c.revoked_reason


def test_a_withheld_lookup_counts_toward_the_injection_pause(home):
    # A lookup whose subject the signed scope does not list is refused before the gate and recorded as withheld. It
    # counted at renewal and not toward the pause, so a steered batch could aim its lookups at subjects the scope
    # never listed without pausing the run (GA-242, decision 0016).
    calls = [{"engagement": "lab-001", "run_id": "r1", "lane": "osint", "tool": "crtsh", "subject_kind": "domain", "subject": f"n{n}.example.com"} for n in range(4)]
    results = dispatch.execute_many(calls, SCOPE, None, workers=1)
    assert results.paused is not None and results.paused.startswith(dispatch.PAUSED)
    assert [r.reasons for r in results[:3]] == [[osint.WITHHELD_REASON]] * 3
    assert results[3].reasons[0].startswith(dispatch.PAUSED)
    assert "injection_suspected" in kinds() and "example.com" not in audit.chain_path("lab-001").read_text()


@pytest.mark.parametrize("flag", ["source_stopped", "lane_stopped", "run_stopped", "decoy"])
def test_an_osint_refusal_that_only_follows_a_stop_does_not_count(home, flag):
    # Guard: a refusal that only follows the source's own 403 or 429, a stopped lane, a stopped run or a decoy stop is
    # no target's doing at this call, so counting it would revoke the whole run for a stop already answered.
    c = cred()
    audit.append("lab-001", "osint_query", {"run_id": "r1", "status": "refused", flag: True})
    assert c.renew()


@pytest.mark.parametrize("status", ["done", "failed", "skipped", "halted"])
def test_an_osint_query_that_was_not_refused_does_not_count(home, status):
    # Guard: a lookup asks several questions and records each, and only a refusal counts, as for calls.
    c = cred()
    audit.append("lab-001", "osint_query", {"run_id": "r1", "status": status})
    assert c.renew()


# --- A family Knight cannot connect over for this call ----------------------------------
# Each test below failed before its fix.


def test_an_untested_family_refusal_is_not_counted(home):
    # A family 6 call with no IPv6 path, or to a profile that names no family 6 arguments, and a family 4 call on a name
    # with only IPv6 addresses, are refused as untested in that family: Knight's own limit, which no target caused
    # (decision 0023 item 5, owner decision 2; decision 0042).
    c = cred()
    audit.append("lab-001", "call", {"run_id": "r1", "status": "refused", "family_untested": True})
    assert c.renew(), c.revoked_reason


# A renewal that fails on Knight's own infrastructure: a chain write or a scope read that raised OSError, or a chain
# lock that stayed held (audit.LockTimeout). It is recorded and retried after 1, 5 and 15 seconds, then revoked.


def flaky(failures):
    """A recheck that raises OSError for its first `failures` calls, then returns SCOPE."""
    calls = []

    def recheck():
        calls.append(1)
        if len(calls) <= failures:
            raise OSError("disk read failed")
        return SCOPE

    return recheck


def waits_of(c: credential.RunCredential, monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """Record every pause between retries instead of sleeping through it."""
    waits: list[float] = []

    def wait(seconds: float) -> bool:
        waits.append(seconds)
        return False

    monkeypatch.setattr(c, "wait", wait)
    return waits


def renew_failures() -> list[dict[str, Any]]:
    return [e["data"] for e in audit.read("lab-001") if e["kind"] == "credential_renew_failed"]


def test_a_renewal_that_fails_once_recovers(home, monkeypatch):
    c = credential.RunCredential("lab-001", {"r1"}, flaky(1), SCOPE)
    waits = waits_of(c, monkeypatch)
    assert c.renew()
    assert waits == [1]
    assert c.revoked_reason is None
    [failed] = renew_failures()
    assert failed["run_id"] == "r1" and failed["attempt"] == 1 and failed["failure_class"] == "infra_transient"
    assert failed["reason"] == f"the scope could not be checked again: {_raised('OSError', 'disk read failed')}"
    assert kinds()[-2:] == ["credential_renew_failed", "credential_renew"]
    c.check()


def test_the_renewer_keeps_renewing_after_a_failed_renewal(home, monkeypatch):
    # The renewer's thread ended after one renewal that raised, and the credential died silently at its expiry.
    # A fixed 0.3 second sleep starved under load and saw fewer than two renewals (flakes.md, this test's row). The
    # test now waits for the second renewal against a deadline, in its twin's shape (c756d36a), of 30 seconds, which
    # costs nothing on a pass. The chain is read while the renewer appends to it, with no lock, so a read that meets
    # an entry still being written (audit.read raises on a line that is not JSON) is only read again.
    c = credential.RunCredential("lab-001", {"r1"}, flaky(1), SCOPE)
    waits_of(c, monkeypatch)
    import time

    def renewals() -> int:
        try:
            return kinds().count("credential_renew")
        except audit.AuditError:
            return 0

    with credential.Renewer(c, every=timedelta(seconds=0.05)) as r:
        deadline = time.monotonic() + 30
        seen = renewals()
        while seen < 2 and time.monotonic() < deadline:
            time.sleep(0.01)
            seen = renewals()
        assert seen >= 2
        assert r._thread.is_alive()
    assert kinds().count("credential_renew") >= 2
    assert c.revoked_reason is None


LOCKED = "the audit chain of 'lab-001' was still locked by another writer after 60 seconds"


def chain_lock_held(monkeypatch):
    """Every renewal entry finds the chain lock held; every other entry is written."""
    real = audit.append

    def append(engagement, kind, data, check=None, **kw):
        if kind == "credential_renew":
            raise audit.LockTimeout(LOCKED)
        return real(engagement, kind, data, check, **kw)

    monkeypatch.setattr(audit, "append", append)


@pytest.mark.parametrize("cause", ["scope_read", "chain_lock"])
def test_a_renewal_that_fails_three_times_revokes_with_its_reason(home, monkeypatch, cause):
    c = credential.RunCredential("lab-001", {"r1"}, flaky(99) if cause == "scope_read" else (lambda: SCOPE), SCOPE)
    waits = waits_of(c, monkeypatch)
    if cause == "chain_lock":
        chain_lock_held(monkeypatch)
    assert not c.renew()
    assert waits == [1, 5, 15]
    failed = renew_failures()
    assert [f["attempt"] for f in failed] == [1, 2, 3, 4]
    assert {f["failure_class"] for f in failed} == {"infra_transient"}
    # An error Knight did not write is named by its type and the hash of its text; a held lock is Knight's own words.
    shown = _raised("OSError", "disk read failed") if cause == "scope_read" else LOCKED
    assert shown in failed[-1]["reason"] and shown in c.revoked_reason
    assert kinds()[-1] == "credential_revoke"
    with pytest.raises(credential.CredentialError, match="revoked"):
        c.check()


def test_a_renewal_failure_the_chain_cannot_record_is_still_retried_and_revoked(home, monkeypatch):
    c = credential.RunCredential("lab-001", {"r1"}, flaky(99), SCOPE)
    waits = waits_of(c, monkeypatch)

    def full(*a, **kw):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(audit, "append", full)
    assert not c.renew()
    assert waits == [1, 5, 15]
    assert _raised("OSError", "disk read failed") in c.revoked_reason


def test_a_renewal_waiting_to_retry_stops_when_the_run_ends(home):
    # The pause is the credential's own wait, which end() wakes: an ended run neither retries nor revokes.
    c = credential.RunCredential("lab-001", {"r1"}, flaky(99), SCOPE)
    c.end()
    assert not c.renew()
    assert c.revoked_reason is None
    assert [f["attempt"] for f in renew_failures()] == [1]


def test_a_counted_refusal_is_never_retried(home, monkeypatch):
    c = cred()
    waits = waits_of(c, monkeypatch)
    audit.append("lab-001", "call", {"run_id": "r1", "status": "refused"})
    assert not c.renew()
    assert waits == []
    assert renew_failures() == []
    assert "1 refused calls" in c.revoked_reason


def broken_chain():
    path = audit.chain_path("lab-001")
    path.write_text(path.read_text().replace('"credential_issue"', '"credential_issuE"'))


def bad_signature():
    raise ValueError("signature on lab.yaml does not match its contents")


@pytest.mark.parametrize("case", ["halt", "window", "signature", "chain"])
def test_a_failed_check_revokes_at_once_without_retrying(home, monkeypatch, case):
    closed = dict(SCOPE, window={"start": "2020-01-01T00:00:00Z", "end": "2020-01-02T00:00:00Z"})
    recheck = {"window": lambda: closed, "signature": bad_signature}.get(case, lambda: SCOPE)
    c = credential.RunCredential("lab-001", {"r1"}, recheck, SCOPE)
    waits = waits_of(c, monkeypatch)
    if case == "halt":
        audit.halt_path("lab-001").parent.mkdir(parents=True, exist_ok=True)
        audit.halt_path("lab-001").write_text("{}")
    if case == "chain":
        broken_chain()
    assert not c.renew()
    assert waits == []
    assert c.revoked_reason
    if case != "chain":
        assert renew_failures() == []


def test_a_recheck_that_refuses_another_scope_revokes_at_once_and_is_never_retried(home, monkeypatch):
    # knight run --calls and knight verify with --expect-scope: the recheck raises scope.ScopeError when the scope on disk
    # verifies and is another than the run began under. That is a failed check, never one of TRANSIENT: no retry, no
    # wait, and the scope that was refused is never adopted.
    from knight import scope as scopes

    said = "the scope on disk is another than --expect-scope names: its hash is b, not a"

    def another():
        raise scopes.ScopeError(said)

    assert not issubclass(scopes.ScopeError, credential.TRANSIENT)
    c = credential.RunCredential("lab-001", {"r1"}, another, SCOPE)
    waits = waits_of(c, monkeypatch)
    assert not c.renew()
    assert waits == [] and renew_failures() == []
    assert c.revoked_reason == f"scope no longer verifies: {said}"
    assert c.scope is SCOPE
    assert kinds() == ["credential_issue", "credential_revoke"]
    with pytest.raises(credential.CredentialError, match="no longer verifies"):
        c.check()


def test_a_renewal_that_raises_out_of_the_renewer_revokes(home, monkeypatch):
    # Anything renew lets escape ended the renewer's thread in silence; now it revokes, so the run stops starting calls.
    c = cred()

    def boom():
        raise RuntimeError("unexpected")

    monkeypatch.setattr(c, "renew", boom)

    with credential.Renewer(c, every=timedelta(seconds=0.02)) as r:
        # A join with a deadline, not a fixed 0.2 s: under load the renewer's thread may not have reached its first
        # tick and revoked in 0.2 s (flakes.md), as the timer row c756d36a fixed.
        r._thread.join(30)
        assert not r._thread.is_alive()
    assert c.revoked_reason == f"the renewal failed: it raised {_raised('RuntimeError', 'unexpected')}"


class _Ticks:
    """A stop event for credential.Renewer on a fake monotonic clock: each wait moves the clock and is recorded."""

    def __init__(self, clock: list[float], rounds: int) -> None:
        self.clock, self.rounds, self.waits = clock, rounds, []

    def wait(self, seconds: float) -> bool:
        self.waits.append(seconds)
        self.clock[0] += seconds
        return len(self.waits) > self.rounds

    def set(self) -> None:
        pass


def test_renewals_keep_a_fixed_rate_when_a_renewal_is_slow():
    # The loop waited a whole interval after each renewal ended, so a renewal that took 30
    # seconds pushed every later one 30 seconds back, and a proof's first due check could come after its bound.
    clock = [1000.0]

    class Slow:
        def renew(self):
            clock[0] += 30
            return True

    renewer = credential.Renewer(Slow(), monotonic=lambda: clock[0])  # type: ignore[arg-type]
    ticks = _Ticks(clock, 3)
    renewer._stop = ticks  # type: ignore[assignment]
    renewer._loop()
    assert ticks.waits == [60, 30, 30, 30]


# An exception's own text: an escape, a newline and more than 256 characters. Each revocation below quoted it whole.
PLANTED_EXC = "PLANTED-EXC \x1b[2J\nthe exception wrote this line " + "x" * 300


def _raised(name: str, text: str = PLANTED_EXC) -> str:
    """What a reason names of an exception holding `text`: its type, then its text's length and SHA-256."""
    return f"{name}, its text {len(text)} characters with SHA-256 {hashlib.sha256(text.encode()).hexdigest()}"


def _no_planted_text(*shown: str) -> None:
    chain = audit.chain_path("lab-001").read_text(encoding="utf-8")
    for where, text in (("the audit chain", chain), *(("a reason", s) for s in shown)):
        found = [word for word in ("PLANTED-EXC", "the exception wrote", "\x1b", "\\u001b", "x" * 257) if word in text]
        assert found == [], (where, found, text[:600])


@pytest.mark.parametrize("case", ["scope_read", "chain_write", "scope_check"])
def test_a_failed_renewal_is_named_by_its_errors_type_never_its_text(home: Path, monkeypatch: pytest.MonkeyPatch, case: str) -> None:
    assert len(PLANTED_EXC) > 256 and "\x1b" in PLANTED_EXC and "\n" in PLANTED_EXC

    def recheck() -> dict[str, Any]:
        if case == "scope_read":
            raise OSError(PLANTED_EXC)
        if case == "scope_check":
            raise ValueError(PLANTED_EXC)
        return SCOPE

    c = credential.RunCredential("lab-001", {"r1"}, recheck, SCOPE)
    waits_of(c, monkeypatch)
    if case == "chain_write":
        real = audit.append

        def append(engagement: str, kind: str, data: dict[str, Any], check: Any = None, **kw: Any) -> dict[str, Any]:
            if kind == "credential_renew":
                raise OSError(PLANTED_EXC)
            return real(engagement, kind, data, check, **kw)

        monkeypatch.setattr(audit, "append", append)
    assert not c.renew()
    with pytest.raises(credential.CredentialError) as refused:
        c.check()
    _no_planted_text(c.revoked_reason or "", str(refused.value), *(f["reason"] for f in renew_failures()))
    if case == "scope_check":
        assert c.revoked_reason == f"scope no longer verifies: the check raised {_raised('ValueError')}"
        return
    what = "the scope could not be checked again" if case == "scope_read" else "the renewal could not be written to the audit chain"
    assert {f["reason"] for f in renew_failures()} == {f"{what}: {_raised('OSError')}"}
    assert c.revoked_reason == f"the run credential could not be renewed after 4 tries: {what}: {_raised('OSError')}"


def test_a_renewal_that_raises_out_of_the_renewer_is_named_by_its_type_never_its_text(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    c = cred()

    def boom() -> NoReturn:
        raise RuntimeError(PLANTED_EXC)

    monkeypatch.setattr(c, "renew", boom)
    clock = [1000.0]
    renewer = credential.Renewer(c, monotonic=lambda: clock[0])
    renewer._stop = _Ticks(clock, 3)  # type: ignore[assignment]
    renewer._loop()
    _no_planted_text(c.revoked_reason or "")
    assert c.revoked_reason == f"the renewal failed: it raised {_raised('RuntimeError')}"


# A full disk, a held lock and a broken chain each read as a hash.
def test_a_renewal_that_meets_a_full_disk_or_knights_own_chain_error_says_so(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def full() -> NoReturn:
        raise OSError(errno.ENOSPC, PLANTED_EXC)

    c = credential.RunCredential("lab-001", {"r1"}, full, SCOPE)
    waits_of(c, monkeypatch)
    assert not c.renew()
    assert {f["reason"].split(", its text ")[0] for f in renew_failures()} == {f"the scope could not be checked again: OSError, ENOSPC {errno.ENOSPC}"}
    _no_planted_text(c.revoked_reason or "")

    def locked() -> NoReturn:
        raise audit.LockTimeout(LOCKED)

    c = credential.RunCredential("lab-001", {"r2"}, locked, SCOPE)
    waits_of(c, monkeypatch)
    assert not c.renew()
    assert c.revoked_reason == f"the run credential could not be renewed after 4 tries: the scope could not be checked again: {LOCKED}"

    def broken() -> NoReturn:
        raise audit.AuditError("the audit chain of 'lab-001' does not verify at entry 3")

    c = credential.RunCredential("lab-001", {"r3"}, broken, SCOPE)
    assert not c.renew()
    assert c.revoked_reason == "scope no longer verifies: the audit chain of 'lab-001' does not verify at entry 3"
