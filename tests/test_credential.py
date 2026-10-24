from datetime import UTC, datetime, timedelta

import pytest

from knight import audit, credential, dispatch, run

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


def cred(scope=SCOPE):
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


def test_revoking_twice_records_once(home):
    c = cred()
    c.revoke("one")
    c.revoke("two")
    assert kinds().count("credential_revoke") == 1
    assert c.revoked_reason == "one"


def test_the_renewer_renews_on_its_timer_and_stops_on_failure(home):
    c = cred()
    with credential.Renewer(c, every=timedelta(seconds=0.05)):
        import time

        time.sleep(0.3)
    assert kinds().count("credential_renew") >= 2
    audit.append("lab-001", "call", {"run_id": "r1", "status": "refused"})
    with credential.Renewer(c, every=timedelta(seconds=0.05)) as r:
        import time

        time.sleep(0.2)
        assert not r._thread.is_alive()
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


# --- A family Knight does not connect over yet ------------------------------------------
# Each test below failed before its fix.


def test_an_untested_family_refusal_is_not_counted(home):
    # knight-egress carries IPv4 only until slice 3.7, so a name with only IPv6 addresses, or an IPv6 address given as
    # the target, is refused as untested in that family: Knight's own limit, which no target caused (decision 0023
    # item 5, owner decision 2).
    c = cred()
    audit.append("lab-001", "call", {"run_id": "r1", "status": "refused", "family_untested": True})
    assert c.renew(), c.revoked_reason
