"""The owner's proof of authorization (src/knight/authorize.py, decision 0014).

DNS answers come from a fake hierarchy with real DNSSEC signatures
(fakedns.py); web pages and registry lookups from fixed answers. Nothing
here touches the network, and nothing here reads the real clock: every
clock a test reaches (the prover's, the run credential's, the gate's and
the security.txt check's) follows the World's, so no test expires.
"""

from __future__ import annotations

import functools
import ipaddress
import json
import re
import shutil
import subprocess
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

import dns.name
import dns.rdatatype
import dns.rrset
import pytest
import yaml

import fakedns as f
# tests/test_decision.py reads World, R1 and R2 from here too.
from fakedns import R1, R2, World
from knight import addresses, audit, authorize, cli, credential, doh, gate, run, scope

LABEL = "engagementlabel0123"
needs_opa = pytest.mark.skipif(shutil.which("opa") is None, reason="opa not installed")
needs_ssh_keygen = pytest.mark.skipif(shutil.which("ssh-keygen") is None, reason="ssh-keygen not installed")


def letter(targets=("app.example.test",), **auth) -> dict:
    return {
        "engagement": "eng-1",
        "operator": "op",
        "halted": False,
        "window": {"start": "2026-10-13T00:00:00Z", "end": "2026-10-20T00:00:00Z"},
        "authorization": {"mode": "letter", "letter_sha256": "a" * 64, "token": LABEL, **auth},
        "targets": list(targets),
        "excluded": [],
        "flagged_decoys": [],
    }


def value(sc: dict, expires: str = "2026-10-20T00:00:00Z") -> str:
    return authorize.record_value(sc, expires)


EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


class GateClock:
    """The gate's `opa eval`, asked at the test's time.

    The gate takes the time from OPA's own clock (time.now_ns in
    policy/gate.rego), never from its caller, so these tests mock it the way
    policy/*_test.rego does: the query runs `with time.now_ns as` the test's
    clock. Everything else about the call is the real gate's.
    """

    def __init__(self, now: Callable[[], datetime]) -> None:
        self.now = now

    def __getattr__(self, name: str):
        return getattr(subprocess, name)

    def run(self, cmd, **kwargs):
        # A gate that asks some other way would leave its clock real; stop here instead.
        assert cmd[1] == "eval" and cmd[-1] == "data.knight.gate", cmd
        ns = (self.now() - EPOCH) // timedelta(microseconds=1) * 1000
        return subprocess.run([*cmd[:-1], f"data.knight.gate with time.now_ns as {ns}"], **kwargs)


def on_the_clock(monkeypatch, now: Callable[[], datetime]) -> None:
    """The gate and the run credential read `now`, as the prover a World makes already does."""
    monkeypatch.setattr(gate, "subprocess", GateClock(now))
    monkeypatch.setattr(credential, "_now", now)



def rec(domain: str) -> str:
    return authorize.record_name(LABEL, domain)


def proofs_for(world: World, sc: dict, target: str = "app.example.test", path: Path | None = None) -> dict:
    return world.prover(path).attach(sc, target)["authorization"]["domain_proofs"]


# --- summary, token and record ----------------------------------------------------


def test_the_summary_covers_what_the_owner_agrees_to_and_nothing_else():
    sc = letter()
    base = authorize.summary_sha256(sc)
    assert authorize.summary_sha256({**sc, "autonomy": {"level": "autonomous"}, "limits": {"requests_per_second_per_target": 5}}) == base
    # Decoys and the addresses recorded for excluded names are part of what the owner agrees to.
    for change in ({"targets": ["other.example.test"]}, {"excluded": ["x.example.test"]}, {"window": {"start": "a", "end": "b"}}, {"engagement": "eng-2"}, {"flagged_decoys": ["d.example.test"]}, {"resolved": {"x.example.test": ["10.0.0.9"]}}):
        assert authorize.summary_sha256({**sc, **change}) != base
    for key, new in (("token", "zzzzzzzzzzzzzzzz"), ("mode", "internal"), ("letter_sha256", "b" * 64)):
        assert authorize.summary_sha256({**sc, "authorization": {**sc["authorization"], key: new}}) != base
    # The harness's own results never change it.
    assert authorize.summary_sha256({**sc, "authorization": {**sc["authorization"], "domain_proofs": {"x": 1}, "signature_verified": True}}) == base


def test_a_new_token_is_a_random_dns_label():
    a, b = authorize.new_token(), authorize.new_token()
    assert a != b and len(a) == 26 and authorize.TOKEN.fullmatch(a)


def test_a_token_leaves_room_for_its_underscore_in_one_label():
    # `_<token>` must fit the 63 octet label limit.
    from knight.schema import check_scope

    assert authorize.TOKEN.fullmatch("a" * 62) and not authorize.TOKEN.fullmatch("a" * 63)
    sc = letter()
    sc["authorization"]["token"] = "a" * 63
    assert any("token" in problem for problem in check_scope({"scope": sc}))
    dns.name.from_text(authorize.record_name("a" * 62, "example.test"))


def test_the_record_reads_as_specified():
    sc = letter()
    assert authorize.record_name(LABEL, "example.test") == f"_{LABEL}._knight-authorization.example.test"
    assert authorize.key_name(LABEL, "example.test") == f"_{LABEL}._knight-key.example.test"
    assert value(sc) == f"v=knight1; scope={authorize.summary_sha256(sc)}; expires=2026-10-20T00:00:00Z"


def test_matching_a_record():
    sc = letter()
    expect = authorize.summary_sha256(sc)
    assert authorize.match_record([value(sc)], expect, f.NOW) == ("2026-10-20T00:00:00Z", None)
    assert authorize.match_record(["hello"], expect, f.NOW)[1] == "it holds no v=knight1 record"
    assert "different scope" in authorize.match_record([value(letter(targets=("x.example.test",)))], expect, f.NOW)[1]
    assert authorize.match_record([value(sc, "2026-10-01T00:00:00Z")], expect, f.NOW)[1] == "it expired at 2026-10-01T00:00:00Z"
    assert authorize.match_record([value(sc, "2026-13-40T00:00:00Z")], expect, f.NOW)[1] == "its expiry is not a real date"
    # Of two current records for this scope, the later expiry counts.
    assert authorize.match_record([value(sc, "2026-10-16T00:00:00Z"), value(sc)], expect, f.NOW)[0] == "2026-10-20T00:00:00Z"


# --- Public Suffix List --------------------------------------------------------------


def test_suffix_rules_wildcards_and_exceptions():
    psl = authorize.Suffixes("// comment\ncom\nco.uk\nuk\n*.ck\n!www.ck\ngithub.io\na..b\n")
    assert psl.registrable("example.com") == "example.com"
    assert psl.registrable("a.b.example.co.uk") == "example.co.uk"
    assert psl.registrable("co.uk") is None
    assert psl.registrable("foo.ck") is None
    assert psl.registrable("bar.foo.ck") == "bar.foo.ck"
    assert psl.registrable("www.ck") == "www.ck"
    assert psl.registrable("user.github.io") == "user.github.io"
    # A name under no rule falls back to the default rule: its last label is the suffix.
    assert psl.registrable("example.test") == "example.test"


def test_candidates_stop_at_the_registrable_domain():
    assert authorize.candidates("a.b.example.co.uk") == ["a.b.example.co.uk", "b.example.co.uk", "example.co.uk"]
    assert authorize.candidates("User.GitHub.io.") == ["user.github.io"]
    with pytest.raises(authorize.AuthorizationError, match="is a public suffix"):
        authorize.candidates("co.uk")


# --- configuration -----------------------------------------------------------------


def test_the_bundled_config_names_three_resolvers():
    assert len(authorize.resolvers()) == 3


@pytest.mark.parametrize(
    ("body", "message"),
    [
        ('[authorization]\nresolvers = ["https://a/dns-query"]\n', "at least 2 resolvers on different hosts"),
        ('[authorization]\nresolvers = ["https://a/q", "https://a/q"]\n', "at least 2 resolvers on different hosts"),
        # Two paths on one host are one resolver.
        ('[authorization]\nresolvers = ["https://a/q", "https://A/other"]\n', "at least 2 resolvers on different hosts"),
        ('[authorization]\nresolvers = ["https://a/q", "http://b/q"]\n', "must be a list of https://"),
        ("[planner]\n", "must be a list of https://"),
        ("not toml [", "cannot read"),
    ],
)
def test_bad_resolver_config_is_refused(tmp_path, body, message):
    path = tmp_path / "knight.toml"
    path.write_text(body)
    with pytest.raises(authorize.AuthorizationError, match=message):
        authorize.resolvers(path)


# --- the DNS record ------------------------------------------------------------------


def test_a_validated_record_at_the_target_verifies_and_is_recorded():
    sc = letter()
    world = World({rec("app.example.test"): [value(sc)]})
    proof = proofs_for(world, sc)["app.example.test"]
    assert proof["verified"] and proof["method"] == "dns" and proof["dnssec"] == "validated"
    assert proof["name"] == rec("app.example.test") and proof["resolvers"] == [R1, R2]
    assert proof["expires"] == "2026-10-20T00:00:00Z" and proof["cosignature"] == {"status": "absent"}
    entry = [e for e in audit.read("eng-1") if e["kind"] == "authorization_check"][-1]
    assert entry["data"]["entry"] == "app.example.test" and entry["data"]["verified"]
    assert {(x["via"], x["type"]) for x in entry["data"]["lookups"]} >= {(R1, "TXT"), (R2, "TXT"), (R1, "DNSKEY")}


def test_a_record_at_the_registrable_domain_covers_a_listed_subdomain():
    sc = letter()
    world = World({rec("example.test"): [value(sc)]})
    proof = proofs_for(world, sc)["app.example.test"]
    assert proof["verified"] and proof["name"] == rec("example.test")


def test_a_record_above_the_registrable_domain_covers_nothing():
    sc = letter()
    world = World({rec("test"): [value(sc)]})
    proof = proofs_for(world, sc)["app.example.test"]
    assert not proof["verified"]
    assert proof["reason"] == f"no owner's record at {rec('app.example.test')}, {rec('example.test')}; the owner publishes the record knight authorize record prints"


def test_an_unsigned_zone_is_verified_and_says_so():
    sc = letter(targets=("unsigned.test",))
    world = World({rec("unsigned.test"): [value(sc)]})
    proof = proofs_for(world, sc, "unsigned.test")["unsigned.test"]
    assert proof["verified"] and proof["dnssec"] == "unsigned"


def test_a_record_for_another_scope_refuses_and_does_not_fall_back_to_the_parent():
    sc = letter()
    world = World({rec("app.example.test"): [value(letter(targets=("x.example.test",)))], rec("example.test"): [value(sc)]})
    proof = proofs_for(world, sc)["app.example.test"]
    assert not proof["verified"] and "is for a different scope" in proof["reason"]


def test_an_expired_record_refuses():
    sc = letter()
    world = World({rec("app.example.test"): [value(sc, "2026-10-15T00:00:00Z")]})
    proof = proofs_for(world, sc)["app.example.test"]
    assert not proof["verified"] and "it expired at 2026-10-15T00:00:00Z" in proof["reason"]


def test_resolvers_that_disagree_refuse_and_each_answer_is_named():
    sc = letter()
    # The second resolver holds a validly signed zone without the record, as a stale cache would.
    world = World({rec("app.example.test"): [value(sc)]}, second={})
    proof = proofs_for(world, sc)["app.example.test"]
    assert not proof["verified"]
    assert proof["reason"].startswith(f"resolvers disagree about {rec('app.example.test')}: {R1} says validated")
    assert f"{R2} says no record" in proof["reason"]


def test_a_forged_record_under_an_opt_out_parent_does_not_pass_as_unsigned():
    # End to end: the owner published nothing; the attacker answers every resolver.
    sc = letter()
    holder = {}

    def forge(query, resp):
        q = query.question[0]
        name = f.N(rec("app.example.test"))
        tld = holder["w"].h.zones[f.N("test.")]
        if q.name == name and q.rdtype == dns.rdatatype.TXT:
            resp.set_rcode(dns.rcode.NOERROR)
            resp.authority = []
            resp.answer = [dns.rrset.from_text(name, 300, "IN", "TXT", f'"{value(sc)}"')]
        elif q.name.is_subdomain(f.N("example.test.")) and q.name != f.N("example.test.") and q.rdtype == dns.rdatatype.DS:
            resp.set_rcode(dns.rcode.NOERROR)
            resp.answer = []
            resp.authority = list(tld.denials[f.N("example.test.")]) + tld.covering_nsec3(q.name)
        return resp

    real = f.standard
    f.standard = lambda **kw: real(tld_nsec3=True, tld_opt_out=True)
    try:
        world = World({}, tampers=(forge, forge))
    finally:
        f.standard = real
    holder["w"] = world
    proof = proofs_for(world, sc)["app.example.test"]
    assert not proof["verified"] and "is signed by test., but the zone holding it is example.test." in proof["reason"]


def test_a_forged_missing_record_cannot_hide_a_refusing_one_behind_a_parent_record():
    # End to end: the target's own record names another scope; a forged "no such name" must not let the parent record speak.
    sc = letter()
    target = f.N(rec("app.example.test"))

    def hide(query, resp):
        q = query.question[0]
        if q.name == target and q.rdtype == dns.rdatatype.TXT:
            resp.answer, resp.authority = [], []
            resp.set_rcode(dns.rcode.NXDOMAIN)
        return resp

    records = {rec("app.example.test"): [value(letter(targets=("x.example.test",)))], rec("example.test"): [value(sc)]}
    proof = proofs_for(World(records, tampers=(hide, hide)), sc)["app.example.test"]
    assert not proof["verified"] and "sent no denial" in proof["reason"]


def test_a_resolver_that_fails_refuses_and_is_named():
    sc = letter()

    def bogus(query, resp):
        if query.question[0].rdtype == dns.rdatatype.TXT:
            resp.answer = [r for r in resp.answer if r.rdtype != dns.rdatatype.RRSIG]
        return resp

    world = World({rec("app.example.test"): [value(sc)]}, tampers=(None, bogus))
    proof = proofs_for(world, sc)["app.example.test"]
    assert not proof["verified"]
    assert f"{R2} gave error:" in proof["reason"] and "carries no signature" in proof["reason"]


def test_a_scope_without_a_token_refuses():
    sc = letter()
    del sc["authorization"]["token"]
    proof = proofs_for(World(), sc)["app.example.test"]
    assert not proof["verified"] and "has no authorization token" in proof["reason"]


def test_an_unexpected_failure_is_a_failed_proof_with_its_reason():
    sc = letter()
    world = World()

    def broken(url, body, headers):
        raise RuntimeError("boom")

    prover = authorize.Prover(fetch=broken, now=lambda: f.NOW, resolver_urls=[R1, R2], anchors=world.h.anchors())
    proof = prover.attach(sc, "app.example.test")["authorization"]["domain_proofs"]["app.example.test"]
    assert proof == {"verified": False, "method": "dns", "reason": "RuntimeError: boom", "checked_at": "2026-10-15T12:00:00Z"}


def test_the_default_prover_reads_the_bundled_config_and_anchors(monkeypatch):
    # No network: the first lookup goes to a fetch that refuses, and the reason names the real resolvers.
    monkeypatch.setattr(doh, "https", lambda url, body=None, headers=None: (_ for _ in ()).throw(doh.DnsError(f"offline: {url}")))
    prover = authorize.Prover(fetch=doh.https)
    proof = prover.attach(letter(), "app.example.test")["authorization"]["domain_proofs"]["app.example.test"]
    assert not proof["verified"] and "https://cloudflare-dns.com/dns-query gave error: offline" in proof["reason"]


# --- what the harness writes -----------------------------------------------------------


def test_a_proof_written_in_the_scope_file_is_discarded():
    sc = letter()
    sc["authorization"]["domain_proofs"] = {"app.example.test": {"verified": True}}
    assert not proofs_for(World(), sc)["app.example.test"]["verified"]


def test_a_signed_scope_never_carries_the_files_proofs(tmp_path):
    sc = letter()
    sc["authorization"]["domain_proofs"] = {"app.example.test": {"verified": True}}
    path = tmp_path / "scope.yaml"
    path.write_text(yaml.safe_dump({"scope": sc}))
    key, pub = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(key, pub)
    scope.sign(path, key)
    assert "domain_proofs" not in scope.verify(path, pub)["authorization"]
    # The signature does not cover them, so adding them later breaks nothing and proves nothing.
    sc["authorization"]["domain_proofs"] = {"app.example.test": {"verified": True, "method": "forged"}}
    path.write_text(yaml.safe_dump({"scope": sc}))
    assert "domain_proofs" not in scope.verify(path, pub)["authorization"]


def test_self_owned_and_tokenless_internal_scopes_get_no_proofs():
    world = World()
    owned = {**letter(), "authorization": {"mode": "self_owned", "owner_statement": "mine", "domain_proofs": {"x": {"verified": True}}}}
    assert "domain_proofs" not in world.prover().attach(owned, "app.example.test")["authorization"]
    internal = {**letter(), "authorization": {"mode": "internal", "approver": "a", "ticket": "t"}}
    assert "domain_proofs" not in world.prover().attach(internal, "app.example.test")["authorization"]
    assert world.queries() == 0
    assert world.prover().attach({"targets": []}, "x") == {"targets": []}


def test_internal_mode_with_a_token_checks_and_records_but_never_requires():
    sc = {**letter(), "authorization": {"mode": "internal", "approver": "a", "ticket": "t", "token": LABEL}}
    world = World({rec("app.example.test"): [value(sc)]})
    assert proofs_for(world, sc)["app.example.test"]["verified"]
    assert not authorize.Prover.required(sc) and authorize.Prover.wanted(sc)


def test_only_the_entries_a_target_falls_under_are_checked():
    sc = letter(targets=("app.example.test", "203.0.113.0/28"))
    world = World({rec("app.example.test"): [value(sc)]})
    assert proofs_for(world, sc, "elsewhere.example.test") == {}
    assert list(proofs_for(world, sc, "APP.example.test.")) == ["app.example.test"]
    assert authorize.Prover.entries_for(sc, "203.0.113.5") == ["203.0.113.0/28"]
    assert authorize.Prover.entries_for(sc, "app.exaımple.test") == []
    assert authorize.Prover.entries_for(sc, None) == []


# --- the run's memory, the hourly check and revocation ---------------------------------


@pytest.mark.parametrize(("configured", "minutes"), [(None, 5), (30, 30), (1, 1)])
def test_an_answer_is_reused_for_the_recheck_window_then_checked_again(configured, minutes):
    # The default comes from config/knight.toml (5 minutes, the common 300 second TXT time to live).
    sc = letter()
    world = World({rec("app.example.test"): [value(sc)]})
    prover = world.prover(recheck=configured)
    assert prover.recheck_after == timedelta(minutes=minutes)
    prover.attach(sc, "app.example.test")
    asked = world.queries()
    world.clock[0] += timedelta(minutes=minutes) - timedelta(seconds=1)
    prover.attach(sc, "app.example.test")
    assert world.queries() == asked
    world.clock[0] += timedelta(seconds=2)
    prover.attach(sc, "app.example.test")
    assert world.queries() > asked


def test_the_recheck_window_comes_from_knight_toml(tmp_path, monkeypatch):
    assert authorize.recheck_minutes() == authorize.DEFAULT_RECHECK_MINUTES == 5
    path = tmp_path / "knight.toml"
    path.write_text("[authorization]\nrecheck_minutes = 12\n")
    assert authorize.recheck_minutes(path) == 12
    path.write_text("[planner]\n")
    assert authorize.recheck_minutes(path) == 5
    monkeypatch.setattr(authorize, "recheck_minutes", lambda path=None: 17)
    assert authorize.Prover().recheck_after == timedelta(minutes=17)


@pytest.mark.parametrize("bad", ["0", "61", "-5", '"5"', "5.0", "true"])
def test_a_recheck_window_out_of_bounds_is_refused(tmp_path, bad):
    path = tmp_path / "knight.toml"
    path.write_text(f"[authorization]\nrecheck_minutes = {bad}\n")
    with pytest.raises(authorize.AuthorizationError, match="recheck_minutes must be a whole number from 1 to 60"):
        authorize.recheck_minutes(path)


def test_a_broken_recheck_setting_stops_the_run_before_any_call(monkeypatch):
    def broken(path=None):
        raise authorize.AuthorizationError("recheck_minutes must be a whole number from 1 to 60, not 0")

    monkeypatch.setattr(authorize, "recheck_minutes", broken)
    with pytest.raises(authorize.AuthorizationError, match="recheck_minutes"):
        authorize.Prover()


@pytest.mark.parametrize("configured", [None, 15])
def test_a_deleted_record_stops_a_batch_within_recheck_plus_one_renewal(monkeypatch, configured):
    # The owner's worst case: deleted just after a check, it is noticed once the answer is due, at the next renewal.
    killed = []
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: killed.append(engagement) or [])
    sc = letter()
    world = World({rec("app.example.test"): [value(sc)]})
    # Renewal checks the window too, so the credential renews on the World's clock, inside the window.
    on_the_clock(monkeypatch, lambda: world.clock[0])
    prover = world.prover(recheck=configured)
    prover.attach(sc, "app.example.test")
    cred = credential.RunCredential("eng-1", {"r1"}, lambda: prover.recheck(sc))
    prover.on_revoke = cred.revoke
    world.records = {}
    world.publish()
    deleted = world.clock[0]
    renewals = 0
    while cred.revoked_reason is None:
        renewals += 1
        world.clock[0] = deleted + renewals * credential.RENEW_EVERY
        cred.renew()
    bound = prover.recheck_after + credential.RENEW_EVERY
    assert world.clock[0] - deleted <= bound
    assert world.clock[0] - deleted >= prover.recheck_after
    assert "no longer holds: no owner's record" in cred.revoked_reason and killed == ["eng-1"]


def test_a_failed_answer_is_kept_for_the_run_and_a_new_run_checks_afresh():
    sc = letter()
    world = World()
    prover = world.prover()
    assert not prover.attach(sc, "app.example.test")["authorization"]["domain_proofs"]["app.example.test"]["verified"]
    asked = world.queries()
    world.records = {rec("app.example.test"): [value(sc)]}
    world.publish()
    # The same run asks nobody again: a batch of calls to an unproven target costs one check.
    assert not prover.attach(sc, "app.example.test")["authorization"]["domain_proofs"]["app.example.test"]["verified"]
    assert world.queries() == asked
    assert world.prover().attach(sc, "app.example.test")["authorization"]["domain_proofs"]["app.example.test"]["verified"]


def test_a_record_deleted_during_a_long_run_stops_it_once_the_answer_is_due(monkeypatch):
    killed = []
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: killed.append(engagement) or ["c1"])
    sc = letter()
    world = World({rec("app.example.test"): [value(sc)]})
    prover = world.prover()
    prover.attach(sc, "app.example.test")
    # Not due yet: nothing is asked.
    asked = world.queries()
    assert prover.recheck(sc) is sc and world.queries() == asked
    world.records = {}
    world.publish()
    world.clock[0] += prover.recheck_after
    with pytest.raises(authorize.AuthorizationError, match="the owner's proof for app.example.test no longer holds: no owner's record"):
        prover.recheck(sc)
    assert killed == ["eng-1"]
    revoked = [e for e in audit.read("eng-1") if e["kind"] == "authorization_revoked"]
    assert revoked[0]["data"]["containers_killed"] == ["c1"]


def test_a_revoked_proof_records_the_daemons_its_kill_did_not_reach(monkeypatch):
    # Failed before its fix: the kill after a proof stopped holding recorded only the ids it killed,
    # so a daemon that did not answer read as one with nothing running.
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: audit.Killed(["c1"], ["the Docker daemon knight-re at unix:///x/docker.sock did not answer: gone"]))
    sc = letter()
    world = World({rec("app.example.test"): [value(sc)]})
    prover = world.prover()
    prover.attach(sc, "app.example.test")
    world.records = {}
    world.publish()
    world.clock[0] += prover.recheck_after
    with pytest.raises(authorize.AuthorizationError):
        prover.recheck(sc)
    (revoked,) = [e["data"] for e in audit.read("eng-1") if e["kind"] == "authorization_revoked"]
    assert revoked["containers_killed"] == ["c1"] and revoked["kill_error"] == "the Docker daemon knight-re at unix:///x/docker.sock did not answer: gone"


def test_a_call_that_notices_the_deleted_record_first_still_stops_the_run(monkeypatch):
    # Whichever notices first, a call or the credential's check, kills the containers and records the revocation.
    killed = []
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: killed.append(engagement) or ["c1"])
    sc = letter()
    world = World({rec("app.example.test"): [value(sc)]})
    prover = world.prover()
    prover.attach(sc, "app.example.test")
    world.records = {}
    world.publish()
    world.clock[0] += prover.recheck_after + timedelta(seconds=1)
    assert not prover.attach(sc, "app.example.test")["authorization"]["domain_proofs"]["app.example.test"]["verified"]
    assert killed == ["eng-1"]
    assert [e["data"]["entry"] for e in audit.read("eng-1") if e["kind"] == "authorization_revoked"] == ["app.example.test"]


def test_workers_that_notice_at_once_revoke_once(monkeypatch):
    # Failed before: three workers sharing one prover each used to revoke and kill.
    import threading
    import time

    killed = []
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: killed.append(engagement) or ["c1"])
    sc = letter()
    world = World({rec("app.example.test"): [value(sc)]})
    prover = world.prover()
    revoked = []
    prover.on_revoke = revoked.append
    prover.attach(sc, "app.example.test")
    world.records = {}
    world.publish()
    world.clock[0] += prover.recheck_after + timedelta(seconds=1)
    real_check = prover.check

    def slow_check(scope, entry):
        time.sleep(0.05)
        return real_check(scope, entry)

    monkeypatch.setattr(prover, "check", slow_check)
    threads = [threading.Thread(target=prover.attach, args=(sc, "app.example.test")) for _ in range(3)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert killed == ["eng-1"] and len(revoked) == 1
    assert len([e for e in audit.read("eng-1") if e["kind"] == "authorization_revoked"]) == 1
    # The run credential hears it first, with the reason.
    assert revoked[0].startswith("the owner's proof for app.example.test no longer holds: no owner's record")


def test_a_remembered_proof_ends_at_the_records_own_expiry(monkeypatch):
    # A record that expires at 12:05 is not reused at 12:50, even with a long recheck window.
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: [])
    sc = letter()
    world = World({rec("app.example.test"): [value(sc, "2026-10-15T12:05:00Z")]})
    prover = world.prover(recheck=60)
    assert prover.attach(sc, "app.example.test")["authorization"]["domain_proofs"]["app.example.test"]["verified"]
    world.clock[0] += timedelta(minutes=50)
    proof = prover.attach(sc, "app.example.test")["authorization"]["domain_proofs"]["app.example.test"]
    assert not proof["verified"] and "it expired at 2026-10-15T12:05:00Z" in proof["reason"]
    # The credential's check sees an expired answer as due too, inside the window.
    world2 = World({rec("app.example.test"): [value(sc, "2026-10-15T12:05:00Z")]})
    second = world2.prover(recheck=60)
    second.attach(sc, "app.example.test")
    world2.clock[0] += timedelta(minutes=10)
    with pytest.raises(authorize.AuthorizationError, match="it expired"):
        second.recheck(sc)


def test_a_due_check_that_still_holds_keeps_the_run_going():
    sc = letter()
    world = World({rec("app.example.test"): [value(sc)]})
    prover = world.prover()
    prover.attach(sc, "app.example.test")
    world.clock[0] += prover.recheck_after
    asked = world.queries()
    assert prover.recheck(sc) is sc and world.queries() > asked


# --- the file on one host ----------------------------------------------------------------


WK = "https://app.example.test/.well-known/knight-authorization.txt"


@pytest.mark.parametrize(
    ("page", "verified", "reason"),
    [
        ("ok", True, None),
        ((404, {}, b""), False, f"{WK} answered HTTP 404"),
        ((200, {}, b"x" * 5000), False, "is larger than 4096 bytes"),
        ((200, {}, b"hello"), False, "it holds no v=knight1 record"),
        (doh.DnsError("cannot reach it"), False, "cannot reach it"),
    ],
)
def test_the_well_known_file(page, verified, reason):
    # Every fetch, including a failed one, lands in the audit chain.
    sc = letter(well_known=["App.Example.Test"])
    if page == "ok":
        page = (200, {}, (value(sc) + "\n").encode())
    world = World(pages={WK: page})
    proof = proofs_for(world, sc)["app.example.test"]
    assert proof["verified"] is verified and proof["method"] == "well_known"
    if verified:
        assert proof["dnssec"] == "not_applicable" and proof["resolvers"] == []
    else:
        assert reason in proof["reason"]
    assert world.queries() == 0
    entry = [e for e in audit.read("eng-1") if e["kind"] == "authorization_check"][-1]
    assert entry["data"]["lookups"][0]["name"] == WK


# --- attested addresses -----------------------------------------------------------------


RDAP = "https://rdap.apnic.net/ip/203.0.113.0"


def rdap_doc(name="EXAMPLE-NET", fn="Example Hosting Inc.", start="203.0.113.0", end="203.0.113.255", cidrs=None):
    block = {"startAddress": start, "endAddress": end} if start else {}
    if cidrs is not None:
        block["cidr0_cidrs"] = cidrs
    return json.dumps({"handle": "NET-203-0-113-0-1", "name": name, **block, "entities": [
        {"roles": ["registrant"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", fn]]]},
        {"roles": ["abuse"], "vcardArray": ["vcard", [["fn", {}, "text", "Abuse Desk"]]]},
        "junk",
    ]}).encode()


def attested(owner="Example Hosting"):
    return letter(targets=("203.0.113.0/28",), attested=[{"range": "203.0.113.0/28", "owner": owner, "statement": "the letter names this owner", "cloud_account": "acct-1"}])


def test_an_attested_range_is_checked_against_the_registry():
    sc = attested()
    world = World(pages={RDAP: (200, {}, rdap_doc())})
    proof = proofs_for(world, sc, "203.0.113.5")["203.0.113.0/28"]
    # A person attested it and the registry agreed: never marked verified (QC L2).
    assert proof["attested"] is True and proof["verified"] is False and proof["method"] == "attested"
    assert proof["cloud_account"] == "acct-1" and proof["registry_blocks"] == ["203.0.113.0/24"]
    assert proof["rdap"]["entities"] == ["Example Hosting Inc."] and proof["attested_owner"] == "Example Hosting"


@pytest.mark.parametrize(
    ("sc", "pages", "reason"),
    [
        (letter(targets=("203.0.113.0/28",)), {}, "letter mode needs an attestation for it"),
        (attested("Someone Else"), {RDAP: (200, {}, rdap_doc())}, "names 'Someone Else', but RDAP lists EXAMPLE-NET"),
        (attested(), {RDAP: (404, {}, b"")}, f"RDAP lookup {RDAP} answered HTTP 404"),
        (attested(), {RDAP: (200, {}, b"<html>")}, "did not return JSON"),
        (attested(), {RDAP: doh.DnsError("registry down")}, "registry down"),
        (attested(), {RDAP: (302, {"location": "https://evil.test/ip/203.0.113.0"}, b"")}, "answered HTTP 302"),
        # The registry's block must hold the whole attested range.
        (attested(), {RDAP: (200, {}, rdap_doc(start="203.0.113.0", end="203.0.113.7"))}, "reaches outside the registry block RDAP gives for it (203.0.113.0/29)"),
        (attested(), {RDAP: (200, {}, rdap_doc(start=None))}, "reaches outside the registry block RDAP gives for it (no address range)"),
        # A fragment of a name is not the owner.
        (attested("e"), {RDAP: (200, {}, rdap_doc())}, "at least 3 characters"),
        (attested(" "), {RDAP: (200, {}, rdap_doc())}, "at least 3 characters"),
        (attested("Hostin"), {RDAP: (200, {}, rdap_doc())}, "names 'Hostin'"),
    ],
)
def test_attestation_refusals(sc, pages, reason):
    proof = proofs_for(World(pages=pages), sc, "203.0.113.5")["203.0.113.0/28"]
    assert not authorize.holds(proof) and reason in proof["reason"]


def test_a_cidr0_block_from_the_registry_covers_the_range():
    doc = rdap_doc(start=None, cidrs=[{"v4prefix": "203.0.113.0", "length": 26}, {"junk": 1}, "junk"])
    proof = proofs_for(World(pages={RDAP: (200, {}, doc)}), attested(), "203.0.113.5")["203.0.113.0/28"]
    assert proof["attested"] and proof["registry_blocks"] == ["203.0.113.0/26"]


def test_the_owner_is_matched_as_whole_words_ignoring_case_and_spacing():
    names = ["EXAMPLE-NET", "Example Hosting Inc."]
    assert authorize.owner_matches("example   HOSTING", names)
    assert authorize.owner_matches("Example Hosting Inc.", names)
    assert authorize.owner_matches("Example", names)
    assert not authorize.owner_matches("Hosting In", names)
    assert not authorize.owner_matches("---", names)
    assert not authorize.owner_matches("ex", names)


def test_generic_words_and_handles_never_match_an_owner():
    # Failed before: "NET" matched every ARIN handle and "Inc" most registrants.
    names = ["EXAMPLE-NET", "Example Hosting Inc."]
    for owner in ("NET", "Inc", "LLC", "Hosting Inc", "Cloud Services Group", "NET-203-0-113-0-1"):
        assert not authorize.owner_matches(owner, names), owner


def test_a_handle_or_an_admin_contact_is_not_the_owner():
    doc = json.dumps({"handle": "NET-203-0-113-0-1", "name": "EXAMPLE-NET", "startAddress": "203.0.113.0", "endAddress": "203.0.113.255", "entities": [
        {"roles": ["administrative"], "vcardArray": ["vcard", [["fn", {}, "text", "Some Admin Person"]]]},
        {"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Example Hosting Inc."]]]},
    ]}).encode()
    for owner, ok in (("Some Admin Person", False), ("203-0-113", False), ("Example Hosting", True)):
        proof = proofs_for(World(pages={RDAP: (200, {}, doc)}), attested(owner), "203.0.113.5")["203.0.113.0/28"]
        assert authorize.holds(proof) is ok, owner


def test_a_range_wider_than_the_letter_mode_cap_is_refused():
    for wide in ("10.0.0.0/15", "2001:db8::/47"):
        sc = letter(targets=(wide,), attested=[{"range": wide, "owner": "Example Hosting", "statement": "s"}])
        proof = proofs_for(World(), sc, wide.split("/")[0])[wide]
        assert not authorize.holds(proof) and "the widest range letter mode accepts" in proof["reason"]


def test_a_private_range_is_attested_without_a_registry():
    sc = letter(targets=("10.20.0.0/24",), attested=[{"range": "10.20.0.0/24", "owner": "Client", "statement": "s"}])
    world = World()
    proof = proofs_for(world, sc, "10.20.0.5")["10.20.0.0/24"]
    assert proof["attested"] and proof["registry"] == "none: a private, loopback, link-local or carrier shared range"
    assert world.web.fetched == []


@pytest.mark.parametrize("rng", ["10.1.0.0/16", "172.16.0.0/16", "192.168.1.0/24", "100.64.0.0/16", "127.0.0.0/16", "::1/128", "fe80::/64", "fd00::/48"])
def test_the_attest_only_list(rng):
    sc = letter(targets=(rng,), attested=[{"range": rng, "owner": "Client", "statement": "s"}])
    world = World()
    assert proofs_for(world, sc, rng.split("/")[0])[rng]["attested"]
    assert world.web.fetched == []


@pytest.mark.parametrize("rng", ["198.18.0.0/16", "240.0.0.0/16", "0.0.0.0/16", "192.0.0.0/24"])  # gitleaks:allow reserved, never routed
def test_reserved_ranges_outside_the_list_need_the_registry(rng):
    # Failed before: is_global let these pass on the operator's word; now the registry must vouch, and it has nothing.
    sc = letter(targets=(rng,), attested=[{"range": rng, "owner": "Client", "statement": "s"}])
    proof = proofs_for(World(), sc, rng.split("/")[0])[rng]
    assert not authorize.holds(proof)


@pytest.mark.parametrize(("rng", "address"), [("2002:db8::/48", "2002:db8::1"), ("2001:0:db8::/64", "2001:0:db8::1"), ("64:ff9b::/96", "64:ff9b::a14:5"), ("64:ff9b:1::/48", "64:ff9b:1::1"), ("::ffff:0:0/96", "::ffff:10.0.0.1")])
def test_translated_ranges_and_addresses_are_refused_in_letter_mode(rng, address):
    # 6to4, Teredo, NAT64 and IPv4-mapped space say nothing about the host behind them.
    sc = letter(targets=(rng,), attested=[{"range": rng, "owner": "Client", "statement": "s"}])
    proof = proofs_for(World(), sc, address)[rng]
    assert not authorize.holds(proof) and "carries or translates other addresses" in proof["reason"]
    got = World().prover().attach_address(sc, address)["authorization"]["address_proofs"]
    assert next(iter(got.values()))["attested"] is False and "carries or translates another address" in next(iter(got.values()))["reason"]


def test_a_range_on_the_operators_word_never_covers_a_public_address(monkeypatch):
    # Defence in depth: even if a range without a registry record held, a public address inside it is refused.
    sc = letter(attested=[{"range": "203.0.113.0/28", "owner": "Client", "statement": "s"}])
    prover = World().prover()
    monkeypatch.setattr(prover, "proof", lambda scope, entry: {"attested": True, "registry": "none"})
    got = prover.attach_address(sc, "203.0.113.5")["authorization"]["address_proofs"]["203.0.113.5"]
    assert got == {"attested": False, "range_failed": True, "reason": "203.0.113.0/28: covers this address only with a registry record"}


def test_a_registry_redirect_to_another_registry_is_followed():
    ripe = "https://rdap.db.ripe.net/ip/203.0.113.0"
    pages = {RDAP: (303, {"location": ripe}, b""), ripe: (200, {}, rdap_doc())}
    proof = proofs_for(World(pages=pages), attested(), "203.0.113.5")["203.0.113.0/28"]
    assert proof["attested"] and proof["name"] == ripe


def test_an_address_no_registry_lists_is_refused():
    sc = letter(targets=("0.0.0.1",), attested=[{"range": "0.0.0.1", "owner": "xyz", "statement": "s"}])
    proof = proofs_for(World(), sc, "0.0.0.1")["0.0.0.1"]
    assert not authorize.holds(proof) and "lists no registry for 0.0.0.1" in proof["reason"]


# --- the address behind a name -------------------------------------------------


def test_an_address_outside_every_attested_range_is_refused_with_advice():
    sc = letter(attested=[{"range": "10.20.0.0/24", "owner": "Client", "statement": "s"}])
    out = World().prover().attach_address(sc, "10.30.0.1")["authorization"]["address_proofs"]
    assert out == {"10.30.0.1": {"attested": False, "reason": "the address 10.30.0.1 is in no attested range; attest the range that hosts it under authorization.attested (for a cloud host, the provider as owner and the client's account)"}}


def test_an_address_in_an_attested_range_is_accepted_and_a_failing_range_is_named(monkeypatch):
    sc = letter(attested=[{"range": "10.20.0.0/24", "owner": "Client", "statement": "s"}, {"range": "not a range", "owner": "x", "statement": "s"}])
    prover = World().prover()
    assert prover.attach_address(sc, "10.20.0.9")["authorization"]["address_proofs"]["10.20.0.9"] == {"attested": True, "range": "10.20.0.0/24"}
    bad = attested("Someone Else")
    got = World(pages={RDAP: (200, {}, rdap_doc())}).prover().attach_address(bad, "203.0.113.3")["authorization"]["address_proofs"]["203.0.113.3"]
    assert not got["attested"] and got["reason"].startswith("203.0.113.0/28: the attestation for 203.0.113.0/28 names 'Someone Else'")
    # The range's own proof failed, so every address in it fails alike: the gate reports it as the run's problem.
    assert got["range_failed"] is True


def test_a_registry_outage_marks_the_range_failed_and_no_range_does_not():
    down = World(pages={RDAP: (503, {}, b"")}).prover().attach_address(attested(), "203.0.113.3")["authorization"]["address_proofs"]["203.0.113.3"]
    assert down["attested"] is False and down["range_failed"] is True
    none = World().prover().attach_address(attested(), "198.51.100.7")["authorization"]["address_proofs"]["198.51.100.7"]
    assert none["attested"] is False and "range_failed" not in none


def test_address_proofs_only_in_letter_mode_and_never_from_the_file():
    world = World()
    internal = {**letter(), "authorization": {"mode": "internal", "approver": "a", "ticket": "t", "address_proofs": {"10.0.0.1": {"attested": True}}}}
    assert "address_proofs" not in world.prover().attach_address(internal, "10.0.0.1")["authorization"]
    assert world.prover().attach_address({"targets": []}, "10.0.0.1") == {"targets": []}
    assert world.prover().attach_address(letter(), "not-an-ip")["authorization"]["address_proofs"] == {"not-an-ip": {"attested": False, "reason": "'not-an-ip' is not an IP address"}}
    forged = letter()
    forged["authorization"]["address_proofs"] = {"8.8.8.8": {"attested": True}}  # gitleaks:allow
    assert "8.8.8.8" not in world.prover().attach_address(forged, "10.1.1.1")["authorization"]["address_proofs"]  # gitleaks:allow


def test_an_ipv6_address_uses_the_ipv6_bootstrap():
    assert authorize._rdap_base("2001:db8::1").startswith("https://")


# --- client co-signature -----------------------------------------------------------------


@pytest.fixture
def client_key(tmp_path):
    key = tmp_path / "client"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    return key, (tmp_path / "client.pub").read_text().strip()


def cosign(key: Path, message: bytes, scope_path: Path) -> None:
    msg = scope_path.parent / "summary.json"
    msg.write_bytes(message)
    subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(key), "-n", "knight-scope", str(msg)], check=True, capture_output=True)
    shutil.move(str(msg) + ".sig", str(scope_path) + ".cosig")


@needs_ssh_keygen
def test_a_client_co_signature_is_verified_and_recorded(tmp_path, client_key):
    sc = letter()
    path = tmp_path / "scope.yaml"
    key, pub = client_key
    cosign(key, authorize.summary_bytes(sc), path)
    world = World({rec("app.example.test"): [value(sc)], authorize.key_name(LABEL, "app.example.test"): [pub]})
    proof = proofs_for(world, sc, path=path)["app.example.test"]
    assert proof["verified"] and proof["cosignature"] == {"status": "verified", "key_name": authorize.key_name(LABEL, "app.example.test"), "dnssec": "validated"}


@needs_ssh_keygen
def test_a_bad_co_signature_is_recorded_and_never_blocks(tmp_path, client_key):
    sc = letter()
    path = tmp_path / "scope.yaml"
    key, pub = client_key
    cosign(key, b"something else", path)
    world = World({rec("app.example.test"): [value(sc)], authorize.key_name(LABEL, "app.example.test"): [pub]})
    proof = proofs_for(world, sc, path=path)["app.example.test"]
    assert proof["verified"] and proof["cosignature"]["status"] == "failed"
    assert "ssh-keygen refused the signature" in proof["cosignature"]["reason"]


@needs_ssh_keygen
def test_co_signature_failures(tmp_path, client_key, monkeypatch):
    sc = letter()
    path = tmp_path / "scope.yaml"
    key, pub = client_key
    cosign(key, authorize.summary_bytes(sc), path)
    no_key = World({rec("app.example.test"): [value(sc)]})
    assert proofs_for(no_key, sc, path=path)["app.example.test"]["cosignature"] == {"status": "failed", "reason": f"no client key at {authorize.key_name(LABEL, 'app.example.test')}"}
    junk = World({rec("app.example.test"): [value(sc)], authorize.key_name(LABEL, "app.example.test"): ["not a key"]})
    assert "holds no acceptable OpenSSH public key: key type not is not accepted" in proofs_for(junk, sc, path=path)["app.example.test"]["cosignature"]["reason"]

    split = World({rec("app.example.test"): [value(sc)], authorize.key_name(LABEL, "app.example.test"): [pub]}, second={rec("app.example.test"): [value(sc)]})
    assert "resolvers disagree" in proofs_for(split, sc, path=path)["app.example.test"]["cosignature"]["reason"]
    good = World({rec("app.example.test"): [value(sc)], authorize.key_name(LABEL, "app.example.test"): [pub]})
    real_which = shutil.which
    monkeypatch.setattr(authorize.shutil, "which", lambda name: None if name == "ssh-keygen" else real_which(name))
    assert proofs_for(good, sc, path=path)["app.example.test"]["cosignature"]["reason"] == "ssh-keygen is not on PATH"


def rsa_client_key(tmp_path: Path, bits: int) -> tuple[Path, str]:
    key = tmp_path / f"rsa{bits}"
    subprocess.run(["ssh-keygen", "-q", "-t", "rsa", "-b", str(bits), "-N", "", "-f", str(key)], check=True)
    return key, (tmp_path / f"rsa{bits}.pub").read_text().strip()


@needs_ssh_keygen
@pytest.mark.parametrize(("bits", "status"), [(1024, "failed"), (2048, "verified")])
def test_an_rsa_co_signature_needs_2048_bits(tmp_path, bits, status):
    # OpenSSH accepts RSA down to 1024 bits; Knight holds client keys to the passkey verifier's floor.
    sc = letter()
    path = tmp_path / "scope.yaml"
    key, pub = rsa_client_key(tmp_path, bits)
    cosign(key, authorize.summary_bytes(sc), path)
    world = World({rec("app.example.test"): [value(sc)], authorize.key_name(LABEL, "app.example.test"): [pub]})
    proof = proofs_for(world, sc, path=path)["app.example.test"]
    assert proof["verified"] and proof["cosignature"]["status"] == status
    if bits < 2048:
        assert proof["cosignature"]["refused_keys"] == ["the ssh-rsa key has 1024 bits; at least 2048 are required"]
        assert "at least 2048 are required" in proof["cosignature"]["reason"]
    else:
        assert "refused_keys" not in proof["cosignature"]


def test_which_client_keys_are_accepted():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

    def openssh(key) -> str:
        return key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()

    good_ed = openssh(ed25519.Ed25519PrivateKey.generate())
    good_ec = openssh(ec.generate_private_key(ec.SECP256R1()))
    small_e = openssh(rsa.generate_private_key(3, 2048))
    p384 = openssh(ec.generate_private_key(ec.SECP384R1()))
    usable, refused = authorize.cosign_keys([good_ed + " someone@host", good_ec, small_e, p384, "ssh-ed25519 AAAAnotakey", "ssh-ed25519 " + good_ec.split()[1], "ssh-dss AAAA", "garbage"])
    assert usable == [good_ed, good_ec]
    assert refused[0] == "the ssh-rsa key's exponent is 3; only 65537 is accepted"
    assert refused[1].startswith("key type ecdsa-sha2-nistp384 is not accepted")
    assert refused[2].startswith("the ssh-ed25519 key does not parse")
    assert refused[3].startswith("the ssh-ed25519 key does not parse")
    assert refused[4].startswith("key type ssh-dss is not accepted")
    assert refused[5] == "'garbage' is not an OpenSSH public key"


def test_a_co_signature_that_crashes_never_fails_the_dns_proof(tmp_path, monkeypatch):
    # Optional evidence cannot turn a verified proof into a failure.
    sc = letter()
    path = tmp_path / "scope.yaml"
    (tmp_path / "scope.yaml.cosig").write_text("sig")
    monkeypatch.setattr(authorize, "ssh_verify", lambda *a: (_ for _ in ()).throw(RuntimeError("ssh-keygen hung")))
    world = World({rec("app.example.test"): [value(sc)], authorize.key_name(LABEL, "app.example.test"): ["ssh-ed25519 AAAA"]})
    proof = proofs_for(world, sc, path=path)["app.example.test"]
    assert proof["verified"] and proof["cosignature"] == {"status": "failed", "reason": "RuntimeError: ssh-keygen hung"}


def test_no_co_signature_file_is_absent(tmp_path):
    sc = letter()
    world = World({rec("app.example.test"): [value(sc)]})
    assert proofs_for(world, sc, path=tmp_path / "scope.yaml")["app.example.test"]["cosignature"] == {"status": "absent"}


# --- security.txt -----------------------------------------------------------------------


SEC = "https://app.example.test/.well-known/security.txt"
PLAIN = {"content-type": "text/plain; charset=utf-8"}


def test_security_txt_contacts_and_currency():
    body = b"Contact: mailto:security@example.test\nContact: https://example.test/report\nExpires: 2027-01-01T00:00:00Z\n"
    got = authorize.security_txt(f.Web([], {SEC: (200, PLAIN, body)}), "app.example.test", f.NOW)
    assert got == {"url": SEC, "found": True, "contacts": ["mailto:security@example.test", "https://example.test/report"], "expires": "2027-01-01T00:00:00Z", "current": True}
    stale = authorize.security_txt(f.Web([], {SEC: (200, PLAIN, b"Contact: a\nExpires: 2020-01-01T00:00:00Z\n")}), "app.example.test", f.NOW)
    assert stale["current"] is False
    nonsense = authorize.security_txt(f.Web([], {SEC: (200, PLAIN, b"Contact: a\nExpires: soon\n")}), "app.example.test", f.NOW)
    assert nonsense["current"] is False
    # A date with no time zone used to crash; RFC 9116 makes it invalid, so it is never current.
    naive = authorize.security_txt(f.Web([], {SEC: (200, PLAIN, b"Contact: a\nExpires: 2027-01-01T00:00:00\n")}), "app.example.test", f.NOW)
    assert naive["found"] and naive["current"] is False


def test_security_txt_served_as_anything_but_plain_text_is_not_found():
    # An HTML error page at the address is not a security.txt file.
    for headers in ({"content-type": "text/html"}, {}):
        got = authorize.security_txt(f.Web([], {SEC: (200, headers, b"Contact: mailto:a@example.test\n")}), "app.example.test", f.NOW)
        assert got["found"] is False and "RFC 9116 requires text/plain" in got["reason"]


def test_a_missing_security_txt_is_a_result():
    assert authorize.security_txt(f.Web([]), "app.example.test", f.NOW) == {"url": SEC, "found": False, "reason": "HTTP 404"}
    down = authorize.security_txt(f.Web([], {SEC: doh.DnsError("down")}), "app.example.test", f.NOW)
    assert down == {"url": SEC, "found": False, "reason": "down"}


def test_the_confirmation_names_the_engagement_and_reference():
    sc = letter()
    text = authorize.confirmation(sc)
    assert "app.example.test" in text and "eng-1" in text and authorize.summary_sha256(sc)[:16] in text


# --- the command ------------------------------------------------------------------------


def write_scope(tmp_path: Path, sc: dict) -> tuple[Path, Path]:
    path = tmp_path / "scope.yaml"
    path.write_text(yaml.safe_dump({"scope": sc}))
    key, pub = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(key, pub)
    scope.sign(path, key)
    return path, pub


def test_cli_token(capsys):
    assert cli.main(["authorize", "token"]) == 0
    assert authorize.TOKEN.fullmatch(capsys.readouterr().out.strip())


def test_cli_record_prints_every_kind_of_target(tmp_path, capsys):
    sc = letter(targets=("app.example.test", "www.example.test", "203.0.113.0/28"), well_known=["www.example.test"])
    path, _ = write_scope(tmp_path, sc)
    out_file = tmp_path / "summary.json"
    assert cli.main(["authorize", "record", str(path), "--summary-out", str(out_file)]) == 0
    out = capsys.readouterr().out
    assert f"name:  {rec('app.example.test')}" in out and f"value: {value(sc)}" in out
    assert "https://www.example.test/.well-known/knight-authorization.txt" in out
    assert "203.0.113.0/28: an address has no DNS record" in out
    assert out_file.read_bytes() == authorize.summary_bytes(sc)
    assert "-n knight-scope" in out


def test_cli_record_with_an_expiry(tmp_path, capsys):
    path, _ = write_scope(tmp_path, letter())
    assert cli.main(["authorize", "record", str(path), "--expires", "2026-10-18T00:00:00Z"]) == 0
    assert "expires=2026-10-18T00:00:00Z" in capsys.readouterr().out
    assert cli.main(["authorize", "record", str(path), "--expires", "tomorrow"]) == 2


def test_cli_record_needs_a_token_and_a_window_end(tmp_path, capsys):
    sc = letter()
    del sc["authorization"]["token"]
    path = tmp_path / "scope.yaml"
    path.write_text(yaml.safe_dump({"scope": sc}))
    assert cli.main(["authorize", "record", str(path)]) == 2
    assert "has no authorization.token" in capsys.readouterr().err
    sc = letter()
    sc["window"]["end"] = "whenever"
    path.write_text(yaml.safe_dump({"scope": sc}))
    assert cli.main(["authorize", "record", str(path)]) == 2
    assert "give --expires" in capsys.readouterr().err


@pytest.fixture
def world_cli(monkeypatch):
    def install(world: World):
        real = authorize.Prover
        monkeypatch.setattr(authorize, "Prover", functools.partial(real, fetch=world.web, now=lambda: world.clock[0], resolver_urls=[R1, R2], anchors=world.h.anchors()))
        monkeypatch.setattr(authorize.Prover, "required", real.required, raising=False)
        monkeypatch.setattr(doh, "https", world.web)
        on_the_clock(monkeypatch, lambda: world.clock[0])
        # `knight authorize check` hands the security.txt check the real time; here it gets the World's.
        security_txt = authorize.security_txt
        monkeypatch.setattr(authorize, "security_txt", lambda fetch, host, now: security_txt(fetch, host, world.clock[0]))
        return world

    return install


def test_cli_check_reports_what_knight_verified_and_what_a_person_attested(tmp_path, capsys, world_cli):
    sc = letter(targets=("app.example.test", "203.0.113.0/28"), attested=[{"range": "203.0.113.0/28", "owner": "Example Hosting", "statement": "s"}])
    path, pub = write_scope(tmp_path, sc)
    world_cli(World({rec("app.example.test"): [value(sc)]}, pages={RDAP: (200, {}, rdap_doc()), SEC: (200, PLAIN, b"Contact: mailto:s@example.test\nExpires: 2027-01-01T00:00:00Z\n")}))
    assert cli.main(["authorize", "check", str(path), "--pub", str(pub)]) == 0
    out = capsys.readouterr().out
    assert "app.example.test: verified by Knight (dns, DNSSEC validated)" in out
    assert "203.0.113.0/28: attested by a person, and the registry agrees; RDAP lists EXAMPLE-NET (Example Hosting Inc.)" in out
    assert "security.txt (current) contacts: mailto:s@example.test" in out
    assert "Knight sends nothing" in out
    assert [e for e in audit.read("eng-1") if e["kind"] == "contact_check"][0]["data"]["found"]


@needs_ssh_keygen
def test_cli_check_fails_when_a_letter_target_has_no_proof(tmp_path, capsys, world_cli, client_key):
    sc = letter(targets=("app.example.test", "www.example.test"))
    path, pub = write_scope(tmp_path, sc)
    key, client_pub = client_key
    cosign(key, b"wrong", path)
    world_cli(World({rec("app.example.test"): [value(sc)], authorize.key_name(LABEL, "app.example.test"): [client_pub]}))
    assert cli.main(["authorize", "check", str(path), "--pub", str(pub)]) == 2
    out = capsys.readouterr().out
    assert "www.example.test: NOT accepted (dns): no owner's record" in out
    assert "client co-signature: failed: ssh-keygen refused" in out
    assert "no security.txt (HTTP 404); recorded, not refused" in out


def test_cli_check_in_a_mode_that_needs_no_proof(tmp_path, capsys, world_cli):
    sc = {**letter(), "authorization": {"mode": "internal", "approver": "a", "ticket": "t"}}
    path, pub = write_scope(tmp_path, sc)
    world_cli(World())
    assert cli.main(["authorize", "check", str(path), "--pub", str(pub)]) == 0
    assert "needs no proof from the owner" in capsys.readouterr().out


def test_cli_check_in_internal_mode_reports_but_never_fails(tmp_path, capsys, world_cli):
    sc = {**letter(), "authorization": {"mode": "internal", "approver": "a", "ticket": "t", "token": LABEL}}
    path, pub = write_scope(tmp_path, sc)
    world_cli(World())
    assert cli.main(["authorize", "check", str(path), "--pub", str(pub)]) == 0
    assert "NOT accepted" in capsys.readouterr().out


# --- end to end through the run loop and the real gate ------------------------------------


LAB = f.Zone("lab.test.")


def lab_letter() -> dict:
    # The lab network is private, so its attestation needs no registry; letter mode still needs it for the address.
    return letter(targets=("juice-shop.lab.test",), attested=[{"range": "172.18.0.0/16", "owner": "Knight lab", "statement": "the bundled lab network"}])


@pytest.fixture
def lab(tmp_path, monkeypatch):
    from test_run import FakeDocker, only_docker  # the run loop's Docker fake

    monkeypatch.setattr(audit, "SECOND_SWEEP_SECONDS", 0)
    fake = FakeDocker()
    monkeypatch.setattr(shutil, "which", only_docker)
    monkeypatch.setattr(run.subprocess, "run", fake)
    monkeypatch.setattr(run.guard, "start", lambda address, network, name, run_id, engagement, lane="", port=None, image=None, network_ready=False, **_: name)
    monkeypatch.setattr(run.guard, "stop", lambda name, **_: None)
    monkeypatch.setattr(run.guard, "ensure_image", lambda **_: "knight-guard:test")
    # nmap is built from a folder in the repository; here no image is built at all, where before the fake Docker
    # answered the image inspect and the build as if each were a scan.
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")
    monkeypatch.setattr(run.container, "_capture", lambda cmd, name, timeout, **_: run.subprocess.run(cmd, capture_output=True, timeout=timeout, check=False))
    monkeypatch.setattr(run.container.Docker, "lab_subnets", lambda self: [run.ipaddress.ip_network("172.18.0.0/16")])
    # The real gate and a batch's credential check the window, so they run at the time every World starts at.
    on_the_clock(monkeypatch, lambda: f.NOW)
    sc = lab_letter()
    path, pub = write_scope(tmp_path, sc)
    return scope.verify(path, pub), pub, sc


CALL = {"engagement": "eng-1", "run_id": "r1", "lane": "scout", "tool": "nmap", "target": "juice-shop.lab.test", "inputs": {"port_profile": "top100"}}


@needs_opa
def test_a_letter_mode_call_without_the_owners_record_is_refused_by_the_gate(lab):
    verified, pub, sc = lab
    world = World(extra_zones=(LAB,))
    result = run.execute(dict(CALL), verified, pub, prover=world.prover())
    assert result.status == "refused"
    assert result.reasons == [f'letter mode needs proof from the owner of "juice-shop.lab.test": no owner\'s record at {rec("juice-shop.lab.test")}, {rec("lab.test")}; the owner publishes the record knight authorize record prints']


@needs_opa
def test_a_letter_mode_call_with_the_owners_record_runs(lab):
    verified, pub, sc = lab
    world = World({rec("lab.test"): [value(sc)]}, extra_zones=(LAB,))
    result = run.execute(dict(CALL), verified, pub, prover=world.prover())
    assert result.status == "done", result.reasons


@needs_opa
def test_a_proven_name_pointing_at_an_unattested_address_is_refused(lab):
    # Owning the name is not owning what it points to.
    verified, pub, sc = lab
    bare = {**verified, "authorization": {k: v for k, v in verified["authorization"].items() if k != "attested"}}
    world = World({rec("lab.test"): [value(sc)]}, extra_zones=(LAB,))
    result = run.execute(dict(CALL), bare, pub, prover=world.prover())
    assert result.status == "refused"
    assert result.reasons == ['letter mode needs the address "172.18.0.2" to sit in an attested range: the address 172.18.0.2 is in no attested range; attest the range that hosts it under authorization.attested (for a cloud host, the provider as owner and the client\'s account)']


@needs_opa
def test_a_forged_proof_in_the_verified_scope_does_not_reach_the_gate(lab):
    verified, pub, sc = lab
    forged = {**verified, "authorization": {**verified["authorization"], "domain_proofs": {"juice-shop.lab.test": {"verified": True}}}}
    result = run.execute(dict(CALL), forged, pub, prover=World(extra_zones=(LAB,)).prover())
    assert result.status == "refused" and "letter mode needs proof from the owner" in result.reasons[0]


@needs_opa
def test_a_run_of_many_calls_checks_the_owner_once(lab):
    from knight import dispatch

    verified, pub, sc = lab
    world = World({rec("lab.test"): [value(sc)]}, extra_zones=(LAB,))
    prover = world.prover()
    results = dispatch.execute_many([dict(CALL), dict(CALL, run_id="r1")], verified, pub, workers=1, prover=prover)
    assert [r.status for r in results] == ["done", "done"]
    checks = sorted(e["data"]["entry"] for e in audit.read("eng-1") if e["kind"] == "authorization_check")
    # The name once and the attested range behind its address once, for two calls.
    assert checks == ["172.18.0.0/16", "juice-shop.lab.test"]


@needs_opa
def test_a_batch_points_the_prover_at_its_run_credential(lab):
    # A call that sees a proof stop holding revokes the credential every worker checks.
    from knight import dispatch

    verified, pub, sc = lab
    world = World({rec("lab.test"): [value(sc)]}, extra_zones=(LAB,))
    prover = world.prover()
    dispatch.execute_many([dict(CALL)], verified, pub, workers=1, prover=prover)
    assert isinstance(prover.on_revoke.__self__, credential.RunCredential)


@needs_opa
def test_gate_check_attaches_the_owners_proof(tmp_path, capsys, world_cli):
    sc = lab_letter()
    path, pub = write_scope(tmp_path, sc)
    call = tmp_path / "call.json"
    call.write_text(json.dumps(CALL))
    world_cli(World(extra_zones=(LAB,)))
    assert cli.main(["gate", "check", "--scope", str(path), "--pub", str(pub), "--call", str(call)]) == 2
    assert "letter mode needs proof from the owner" in capsys.readouterr().out


@needs_opa
def test_planning_in_letter_mode_checks_the_owners_proof_first(lab):
    from knight import plan

    verified, pub, sc = lab
    doc = {"engagement": "eng-1", "candidates": [{"rank": 1, "lane": "scout", "tool": "nmap", "target": "juice-shop.lab.test", "inputs": {"port_profile": "top100"}, "key": "scout/nmap/top100"}]}
    with pytest.raises(plan.PlanError, match="letter mode needs proof from the owner of \"juice-shop.lab.test\""):
        plan.preflight(doc, verified, World(extra_zones=(LAB,)).prover())
    assert plan.preflight(doc, verified, World({rec("lab.test"): [value(sc)]}, extra_zones=(LAB,)).prover())["candidates_allowed"] == 1


# --- living beside passkeys (decision 0013) -------------------------------------------------


def test_the_passkey_summary_shows_how_the_owner_proves_authorization():
    sc = letter(well_known=["www.example.test"], attested=[{"range": "10.20.0.0/24", "owner": "Client", "statement": "s", "cloud_account": "acct-1"}])
    text = scope.summary(sc)
    assert f"authorization letter, owner's record token {LABEL}, file proof for www.example.test, attested 10.20.0.0/24 (Client, account acct-1)" in text
    assert "authorization none" in scope.summary({"window": {}})


def test_harness_written_proofs_never_move_the_passkey_pins_scope_hash():
    import hashlib

    sc = letter()
    base = hashlib.sha256(scope.canonical_bytes(sc)).hexdigest()
    with_proofs = {**sc, "authorization": {**sc["authorization"], "domain_proofs": {"app.example.test": {"verified": True}}, "address_proofs": {"10.0.0.1": {"attested": True}}, "signature_verified": True}}
    assert hashlib.sha256(scope.canonical_bytes(with_proofs)).hexdigest() == base


# --- One list of address facts, a fetch bound at request time, a resolver with a host ----------
# Each test below failed before its fix.

NAME = "app.example.test"


def gate_list(name: str) -> list[str]:
    """One list from policy/gate.rego, as the gate writes it."""
    text = (gate.repo_root() / "policy" / "gate.rego").read_text(encoding="utf-8")
    return re.findall(r'"([^"]+)"', re.search(rf"^{name} := \[(.*?)\]", text, re.S | re.M).group(1))


def test_a_resolver_address_with_no_host_is_refused(tmp_path):
    # It passed as one host named "" and failed only when asked, as a refused call instead of a broken config.
    path = tmp_path / "knight.toml"
    path.write_text('[authorization]\nresolvers = ["https://", "https://dns.google/dns-query"]\n')
    with pytest.raises(authorize.AuthorizationError, match=r"\[authorization\] resolver 'https://' names no host$"):
        authorize.resolvers(path)


@pytest.mark.parametrize("path", ["dns", "well_known", "attested"])
def test_a_default_prover_asks_through_doh_https_at_request_time(monkeypatch, path):
    # The default argument held the doh.https of import time, so no patch of it reached a default Prover. The client
    # bound then is cut off here too, so the run before the fix reached no network.
    asked = []

    def offline(url, body=None, headers=None, limit=doh.DOH_LIMIT):
        asked.append(url)
        raise doh.DnsError(f"offline: {url}")

    def cut(*args, **kwargs):
        raise doh.DnsError("the client bound at import time was called")

    monkeypatch.setattr(doh, "_request", cut)
    monkeypatch.setattr(doh, "https", offline)
    sc = {"dns": letter(), "well_known": letter(well_known=[NAME]), "attested": attested()}[path]
    authorize.Prover(now=lambda: f.NOW, recheck=5).attach(sc, "203.0.113.5" if path == "attested" else NAME)
    first = {"dns": "https://cloudflare-dns.com/dns-query", "well_known": WK, "attested": RDAP}[path]
    assert asked[:1] == [first]


def test_the_non_global_ranges_match_the_gates_special_ranges():
    # Python 3.12's is_global calls 192.0.0.9 global, so the screen copies the gate's own list, both families.
    rows = gate_list("special_ranges")
    assert [str(n) for n in addresses.NON_GLOBAL_V4] == [r for r in rows if ":" not in r]
    assert [str(n) for n in addresses.NON_GLOBAL_V6] == [r for r in rows if ":" in r]


def test_the_carrying_ranges_are_one_list():
    # authorize.py kept its own list, which lacked the gate's ::/96, so letter mode attested an IPv4-compatible range.
    assert [str(n) for n in addresses.CARRYING] == gate_list("translated_ranges")
    assert all(any(n.subnet_of(t) for t in authorize.TRANSLATED) for n in addresses.CARRYING)
    assert authorize._translated(ipaddress.ip_network("::c000:200/120"))


# Each test below pins behavior 10b must keep.


def test_loopback_attestation_survives_the_carrying_list():
    # ::1 sits inside ::/96, so TRANSLATED with the gate's ::/96 and no carve-out would refuse a loopback attestation.
    sc = letter(targets=("::1/128",), attested=[{"range": "::1/128", "owner": "Client", "statement": "s"}])
    world = World()
    assert proofs_for(world, sc, "::1")["::1/128"]["attested"]
    assert world.prover().attach_address(sc, "::1")["authorization"]["address_proofs"]["::1"] == {"attested": True, "range": "::1/128"}
