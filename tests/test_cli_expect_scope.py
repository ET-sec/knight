"""`knight plan`, `knight run` and `knight verify` with `--expect-scope` (the campaign loop plan).

A run's credential renews every minute, and each renewal reads and verifies
the scope file again (cli.py hands the dispatcher that recheck). A renewal
adopts whatever scope verifies, so a scope the operator signed again in the
middle of a run is taken up with no word. The campaign loop starts each step
of a turn as a child command and names the scope it began under: with
`--expect-scope HASH` a child refuses to start under another scope, and its
recheck raises on another, which revokes the run credential at the next
renewal through the path a scope that stopped verifying already takes
(credential.py `_verified_again`), and each call asks the same. Without the
option nothing changes, but for `knight verify --retest`, whose calls are held to
the scope the retest began with.
"""

import json

import pytest
import yaml

from knight import audit, cli, consult, credential, decision, dispatch, passkey, plan, records, run, scope, verifier
from test_decision import EXAMPLE, home, keys, signed  # noqa: F401 - fixtures

ENGAGEMENT = "lab-001"
OTHER = "0" * 64
CALL = {"engagement": ENGAGEMENT, "run_id": "r1", "lane": "recon", "tool": "nmap", "profile": "tcp-top100", "target": "juice-shop.lab.test"}


def sha256_of(path, keys):
    return decision.scope_sha256(scope.verify(path, keys[1]))


def sign_again(path, keys, **changes):
    """The operator edits the scope and signs it again: it verifies, under another hash."""
    doc = yaml.safe_load(path.read_text())
    doc["scope"].update(changes)
    path.write_text(yaml.safe_dump(doc))
    scope.sign(path, keys[0])


def calls_file(tmp_path):
    out = tmp_path / "calls.json"
    out.write_text(json.dumps([CALL]))
    return out


def one_call(tmp_path):
    out = tmp_path / "call.json"
    out.write_text(json.dumps(CALL))
    return out


@pytest.fixture
def seen(monkeypatch):
    """Stand-ins for the three places a command starts work, each recording what it was handed and doing nothing."""
    got = {}

    def execute_many(calls, verified_scope, public_key, **kwargs):
        got["run"] = {"scope": verified_scope, **kwargs}
        return dispatch.Results()

    def execute(call, verified_scope, public_key, **kwargs):
        got["call"] = {"scope": verified_scope, **kwargs}
        return run.Result("refused", call, reasons=["stand-in"])

    def verify(engagement, run_id, verified_scope, public_key, **kwargs):
        got["verify"] = {"scope": verified_scope, **kwargs}
        return verifier.Report([], [])

    def plan_key(engagement, verified_scope):
        # The planner's first write, the plan's key, which it makes right after its one read of the scope file.
        got["plan"] = {"scope": verified_scope}
        raise records.RecordError("stand-in: the planner went on to its work")

    monkeypatch.setattr(dispatch, "execute_many", execute_many)
    monkeypatch.setattr(run, "execute", execute)
    monkeypatch.setattr(verifier, "verify", verify)
    monkeypatch.setattr(records, "plan_key", plan_key)
    return got


def commands(tmp_path, path, keys):
    """Each command that takes --expect-scope, by the stand-in it reaches, as the argument list before the option."""
    at = ["--scope", str(path), "--pub", str(keys[1])]
    return {
        "run": ["run", *at, "--calls", str(calls_file(tmp_path))],
        "call": ["run", *at, "--call", str(one_call(tmp_path))],
        "verify": ["verify", ENGAGEMENT, *at, "--run-id", "v1"],
        # A rule set planned by plan.make alone, and the default set, web-1, which goes through consult.make_plan.
        "plan": ["plan", ENGAGEMENT, *at, "--rules", "mcp-1"],
        "advised": ["plan", ENGAGEMENT, *at],
    }


# The stand-in each command reaches when it goes on to its work.
REACHES = {"run": "run", "call": "call", "verify": "verify", "plan": "plan", "advised": "plan"}
SITES = list(REACHES)


@pytest.mark.parametrize("site", SITES)
def test_a_start_under_another_scope_is_refused_before_any_call(home, tmp_path, keys, seen, capsys, site):
    path = signed(tmp_path, keys)
    sha = sha256_of(path, keys)
    before = audit.read(ENGAGEMENT) if audit.chain_path(ENGAGEMENT).exists() else []
    argv = commands(tmp_path, path, keys)[site]
    capsys.readouterr()
    assert cli.main([*argv, "--expect-scope", OTHER]) == 2
    got = capsys.readouterr()
    assert got.err == f"refuse: the scope on disk is another than --expect-scope names: its hash is {sha}, not {OTHER}\n"
    # Refused before the dispatcher, the run loop or the verifier was reached, and before the planner's first write: no
    # call, no credential, no plan key.
    assert seen == {} and got.out == ""
    assert (audit.read(ENGAGEMENT) if audit.chain_path(ENGAGEMENT).exists() else []) == before
    # Under the scope it names, the command goes on to its work as it does with no option.
    cli.main([*argv, "--expect-scope", sha])
    assert list(seen) == [REACHES[site]] and decision.scope_sha256(seen[REACHES[site]]["scope"]) == sha
    seen.clear()
    cli.main(argv)
    assert list(seen) == [REACHES[site]]


@pytest.mark.parametrize("site", ["run", "verify"])
def test_a_scope_signed_again_mid_run_revokes_the_credential_at_the_next_renewal(home, tmp_path, keys, seen, site):
    path = signed(tmp_path, keys)
    sha = sha256_of(path, keys)
    cli.main([*commands(tmp_path, path, keys)[site], "--expect-scope", sha])
    # The recheck the command handed the dispatcher, under the run credential the dispatcher makes with it.
    cred = credential.RunCredential(ENGAGEMENT, {"r1"}, seen[site]["recheck"], seen[site]["scope"])
    assert cred.renew() and decision.scope_sha256(cred.scope) == sha
    sign_again(path, keys, targets=["juice-shop.lab.test", "added.lab.test"])
    newer = sha256_of(path, keys)
    assert newer != sha
    # The next renewal reads a scope that verifies and is another: revoked at once, in that refusal's own words.
    assert not cred.renew()
    assert cred.revoked_reason == f"the scope on disk is another than --expect-scope names: its hash is {newer}, not {sha}"
    assert decision.scope_sha256(cred.scope) == sha
    with pytest.raises(credential.CredentialError, match="is another than --expect-scope names"):
        cred.check()
    tail = [e for e in audit.read(ENGAGEMENT) if e["kind"].startswith("credential_")]
    assert [e["kind"] for e in tail] == ["credential_issue", "credential_renew", "credential_revoke"]
    assert tail[-1]["data"]["reason"] == cred.revoked_reason
    # Signing the first scope back does not bring a revoked credential back.
    sign_again(path, keys, targets=yaml.safe_load(EXAMPLE.read_text())["scope"]["targets"])
    assert sha256_of(path, keys) == sha and not cred.renew()


@pytest.mark.parametrize("option", [False, True], ids=["alone", "with --expect-scope"])
def test_a_retest_is_held_to_the_scope_it_began_with(home, tmp_path, keys, seen, option):
    # Its entry names that scope. Failed before: a retest's calls took up the new scope.
    path = signed(tmp_path, keys)
    sha = sha256_of(path, keys)
    cli.main([*commands(tmp_path, path, keys)["verify"], "--retest", "F-" + "a" * 16, *(["--expect-scope", sha] if option else [])])
    cred = credential.RunCredential(ENGAGEMENT, {"v1"}, seen["verify"]["recheck"], seen["verify"]["scope"])
    assert decision.scope_sha256(cred.in_force()) == sha
    sign_again(path, keys, targets=["juice-shop.lab.test", "added.lab.test"])
    with pytest.raises(credential.CredentialError, match="the scope on disk is another than|the scope was signed again with another content"):
        cred.in_force()
    # In words of its own when nobody gave --expect-scope, and in that option's when somebody did.
    assert ("--expect-scope" in cred.revoked_reason) is option and (cli.RETEST_SCOPE in cred.revoked_reason) is not option
    assert decision.scope_sha256(cred.scope) == sha


def test_a_retest_under_a_scope_signed_as_halted_says_halted_and_the_same_scope_signed_anew_goes_on(home, tmp_path, keys, seen):
    #  Failed before: a halt was told as "signed again; run the retest again".
    path = signed(tmp_path, keys)
    cli.main([*commands(tmp_path, path, keys)["verify"], "--retest", "F-" + "a" * 16])
    cred = credential.RunCredential(ENGAGEMENT, {"v1"}, seen["verify"]["recheck"], seen["verify"]["scope"])
    sign_again(path, keys)
    assert cred.in_force()["halted"] is False
    sign_again(path, keys, halted=True)
    with pytest.raises(credential.CredentialError, match="revoked: engagement halted"):
        cred.in_force()
    assert cred.revoked_reason == "engagement halted"


@pytest.mark.parametrize("site", ["run", "verify"])
def test_without_the_option_a_renewal_adopts_the_new_scope_as_today(home, tmp_path, keys, seen, site):
    path = signed(tmp_path, keys)
    sha = sha256_of(path, keys)
    cli.main(commands(tmp_path, path, keys)[site])
    cred = credential.RunCredential(ENGAGEMENT, {"r1"}, seen[site]["recheck"], seen[site]["scope"])
    sign_again(path, keys, targets=["juice-shop.lab.test", "added.lab.test"])
    newer = sha256_of(path, keys)
    assert newer != sha
    assert cred.renew() and cred.revoked_reason is None
    assert decision.scope_sha256(cred.scope) == newer and "added.lab.test" in cred.scope["targets"]
    assert [e["kind"] for e in audit.read(ENGAGEMENT) if e["kind"].startswith("credential_")] == ["credential_issue", "credential_renew"]


def test_a_scope_that_stops_verifying_mid_run_still_revokes_under_the_option(home, tmp_path, keys, seen):
    path = signed(tmp_path, keys)
    cli.main([*commands(tmp_path, path, keys)["run"], "--expect-scope", sha256_of(path, keys)])
    cred = credential.RunCredential(ENGAGEMENT, {"r1"}, seen["run"]["recheck"], seen["run"]["scope"])
    # Edited and not signed again: the check the option adds never hides the one that was there.
    doc = yaml.safe_load(path.read_text())
    doc["scope"]["targets"] = [*doc["scope"]["targets"], "added.lab.test"]
    path.write_text(yaml.safe_dump(doc))
    assert not cred.renew()
    assert cred.revoked_reason.startswith("scope no longer verifies: ") and "--expect-scope" not in cred.revoked_reason


@pytest.mark.parametrize("value", ["", "abc", "0" * 63, "0" * 65, "A" * 64, "g" * 64, " " + "0" * 63, "0" * 64 + "\n"])
@pytest.mark.parametrize("site", SITES)
def test_a_value_that_is_no_sha256_is_refused_before_the_scope_is_read(home, tmp_path, keys, seen, capsys, monkeypatch, site, value):
    path = signed(tmp_path, keys)
    argv = commands(tmp_path, path, keys)[site]
    monkeypatch.setattr(scope, "verify", lambda *a, **k: pytest.fail("the scope was read"))
    capsys.readouterr()
    assert cli.main([*argv, f"--expect-scope={value}"]) == 2
    assert capsys.readouterr().err == "refuse: --expect-scope takes a scope's SHA-256, 64 lowercase hex characters\n"
    assert seen == {}


@pytest.mark.parametrize("case", ["rules alone", "advisor off", "advisor on"])
def test_a_scope_signed_again_before_the_planner_reads_it_is_refused_at_that_read(home, tmp_path, keys, capsys, monkeypatch, case):
    path = signed(tmp_path, keys)
    sha = sha256_of(path, keys)
    real = plan.make
    real_key = records.plan_key
    keyed = []
    rules = ["--rules", "mcp-1"] if case == "rules alone" else []
    if case == "advisor on":
        # The default rule set with a provider configured: consult.make_plan hands the planner an advisor round to run.
        config = tmp_path / "knight.toml"
        shipped = (EXAMPLE.parents[2] / "config" / "knight.toml").read_text()
        # Two sections hold the line, [advisor] first and [model_pipe] after it: the first is the advisor's.
        assert shipped.count('\nprovider = "off"') == 2
        assert shipped.index("\n[advisor]\n") < shipped.index('\nprovider = "off"') < shipped.index("\n[model_pipe]\n")
        config.write_text(shipped.replace('\nprovider = "off"', '\nprovider = "anthropic"\nmodel = "claude-sonnet-5"', 1))
        assert consult.load_config(config)["provider"] == "anthropic"
        rules = ["--config", str(config)]

    def make(engagement, scope_path, pub, *args, **kwargs):
        # The scope is signed again after the command started and before the planner's one read of the file.
        sign_again(path, keys, targets=["juice-shop.lab.test", "added.lab.test"])
        return real(engagement, scope_path, pub, *args, **kwargs)

    monkeypatch.setattr(plan, "make", make)
    # The plan's key is made as it always is, and noted; the advisor round fails the test if it is ever reached.
    monkeypatch.setattr(records, "plan_key", lambda *a, **k: keyed.append(a) or real_key(*a, **k))
    monkeypatch.setattr(consult, "consult", lambda *a, **k: pytest.fail("the advisor was asked"))
    out = tmp_path / "calls.json"
    capsys.readouterr()
    assert cli.main(["plan", ENGAGEMENT, "--scope", str(path), "--pub", str(keys[1]), *rules, "--calls-out", str(out), "--run-id", "r1",
                     "--expect-scope", sha]) == 2
    newer = sha256_of(path, keys)
    assert newer != sha
    assert capsys.readouterr().err == f"refuse: the scope on disk is another than --expect-scope names: its hash is {newer}, not {sha}\n"
    # Refused at the planner's own read: no plan key, no entry in the chain, no plan file and no calls file came of it.
    # (This scope lists no passkey approver, so its verification records nothing either.)
    assert keyed == [] and not out.exists()
    assert not audit.chain_path(ENGAGEMENT).exists() or audit.read(ENGAGEMENT) == []
    assert not records.plans_dir(ENGAGEMENT).exists() or list(records.plans_dir(ENGAGEMENT).iterdir()) == []


def test_the_planner_compares_the_hash_at_its_one_read_and_plans_as_before_with_none(home, tmp_path, keys, monkeypatch):
    path = signed(tmp_path, keys)
    sha = sha256_of(path, keys)
    reads = []
    real = scope.verify
    monkeypatch.setattr(scope, "verify", lambda *a, **k: reads.append(a) or real(*a, **k))
    with pytest.raises(plan.PlanError, match=f"^the scope on disk is another than --expect-scope names: its hash is {sha}, not {OTHER}$"):
        plan.make(ENGAGEMENT, path, keys[1], rules="mcp-1", expect_scope=OTHER)
    # One read of the scope file, and nothing written after it.
    assert len(reads) == 1 and not audit.chain_path(ENGAGEMENT).exists()
    assert plan.ANOTHER_SCOPE == "the scope on disk is another than --expect-scope names"
    # The same plan with the right hash as with none.
    with_hash = plan.make(ENGAGEMENT, path, keys[1], rules="mcp-1", dry_run=True, expect_scope=sha)
    with_none = plan.make(ENGAGEMENT, path, keys[1], rules="mcp-1", dry_run=True)
    assert with_hash == with_none and with_hash["inputs"]["scope_sha256"] == sha


@pytest.mark.parametrize("when", ["before the planner reads", "after the planner read", "only while the planner reads"])
def test_the_plan_dry_run_holds_both_its_reads_of_the_scope_to_the_hash(home, tmp_path, keys, capsys, monkeypatch, when):
    path = signed(tmp_path, keys)
    sha = sha256_of(path, keys)
    real = plan.make

    def make(engagement, scope_path, pub, *args, **kwargs):
        # knight plan --dry-run reads the scope file twice: the planner's read, and one more to ask the gate under.
        first = yaml.safe_load(path.read_text())["scope"]["targets"]
        if when != "after the planner read":
            sign_again(path, keys, targets=["juice-shop.lab.test", "added.lab.test"])
        try:
            doc = real(engagement, scope_path, pub, *args, **kwargs)
        finally:
            if when == "only while the planner reads":
                # Signed back before the second read, so only the planner's own check can refuse this one.
                sign_again(path, keys, targets=first)
        if when == "after the planner read":
            sign_again(path, keys, targets=["juice-shop.lab.test", "added.lab.test"])
        return doc

    monkeypatch.setattr(plan, "make", make)
    monkeypatch.setattr(cli, "_dry_candidates", lambda *a, **k: pytest.fail("the gate was asked under another scope"))
    capsys.readouterr()
    assert cli.main(["plan", ENGAGEMENT, "--scope", str(path), "--pub", str(keys[1]), "--rules", "mcp-1", "--dry-run", "--expect-scope", sha]) == 2
    got = capsys.readouterr()
    # Refused with no candidate of either scope printed, naming the hash of the other scope that was read.
    assert got.out == "" and got.err.startswith("refuse: the scope on disk is another than --expect-scope names: its hash is ")
    assert got.err.endswith(f", not {sha}\n") and got.err.count(sha) == 1


def test_a_plan_under_the_scope_it_names_is_made_and_recorded_as_with_no_option(home, tmp_path, keys, capsys):
    path = signed(tmp_path, keys)
    sha = sha256_of(path, keys)
    code = cli.main(["plan", ENGAGEMENT, "--scope", str(path), "--pub", str(keys[1]), "--rules", "mcp-1", "--expect-scope", sha])
    assert code in (0, 1), capsys.readouterr().err
    (entry,) = [e for e in audit.read(ENGAGEMENT) if e["kind"] == decision.PLAN]
    assert entry["data"]["scope_sha256"] == sha


@pytest.mark.parametrize("argv, said", [
    (["plan", "--check", "x.plan", "--pub", "PUB"], "--expect-scope goes with making a plan; --check and --estimate read everything from the plan file"),
    (["plan", "--estimate", "x.plan", "--pub", "PUB"], "--expect-scope goes with making a plan; --check and --estimate read everything from the plan file"),
])
def test_expect_scope_is_refused_where_no_scope_file_is_read(home, tmp_path, keys, capsys, argv, said):
    argv = [str(keys[1]) if a == "PUB" else a for a in argv]
    assert cli.main([*argv, "--expect-scope", OTHER]) == 2
    assert capsys.readouterr().err == f"refuse: {said}\n"


def test_expect_scope_is_refused_with_detach_which_hands_the_scope_to_knightd(home, tmp_path, keys, seen, capsys, monkeypatch):
    path = signed(tmp_path, keys)
    monkeypatch.setattr(cli, "_start_knightd", lambda: pytest.fail("knightd was started"))
    assert cli.main(["run", "--scope", str(path), "--pub", str(keys[1]), "--calls", str(calls_file(tmp_path)), "--detach", "--expect-scope", sha256_of(path, keys)]) == 2
    assert capsys.readouterr().err == ("refuse: --detach hands a calls file to knightd, and --expect-scope is for knight run in the foreground\n")
    assert seen == {}


def test_the_dry_runs_and_emit_calls_refuse_another_scope(home, tmp_path, keys, seen, capsys):
    path = signed(tmp_path, keys)
    at = ["--scope", str(path), "--pub", str(keys[1])]
    for argv in (["run", *at, "--calls", str(calls_file(tmp_path)), "--dry-run"], ["verify", ENGAGEMENT, *at, "--run-id", "v1", "--dry-run"],
                 ["plan", ENGAGEMENT, *at, "--rules", "mcp-1", "--dry-run"], ["verify", ENGAGEMENT, *at, "--run-id", "v1", "--emit-calls", str(tmp_path)]):
        capsys.readouterr()
        assert cli.main([*argv, "--expect-scope", OTHER]) == 2, argv
        assert "refuse: the scope on disk is another than --expect-scope names" in capsys.readouterr().err
    assert seen == {}


def test_the_refusal_is_a_scope_error_which_no_renewal_retries():
    # A renewal retries only credential.TRANSIENT (a chain write or scope read that failed on Knight's own side). The
    # option's refusal must never be one of them, or a scope signed again would be asked three more times before the stop.
    assert not issubclass(scope.ScopeError, credential.TRANSIENT)
    assert issubclass(scope.AnotherScope, scope.ScopeError) and not issubclass(scope.AnotherScope, credential.TRANSIENT)


# --- a scope that was not expected writes no passkey state ----
# An ordinary verify of a scope with a passkey approver may write for its engagement: the first pin of its approvers,
# the note that it starts without the pin other engagements here have, and the passkey settings in force. With
# --expect-scope those writes came before the hash was compared, so a scope signed again left state the loop never
# expected. Each test below failed before the fix.
def passkey_scope(tmp_path, keys):
    """The lab scope with one passkey approver, signed, on a machine that holds no pin for its engagement and holds
    another engagement's pin: the first ordinary verify of it writes all three records."""
    from softauth import SoftAuthenticator

    auth = SoftAuthenticator()
    path = tmp_path / "scope.yaml"
    path.write_text(EXAMPLE.read_text())
    scope.add_approver(path, auth.approver("laptop"))
    scope.sign(path, keys[0], auth.signer())
    unpin(auth)
    return path


def unpin(auth):
    """As on a machine the scope was not signed on: no pin for this engagement, and a pin for another one."""
    passkey.write_pin(ENGAGEMENT, [])
    passkey.write_pin("other-001", [auth.approver("desk")], "0" * 64)


def passkey_state():
    return passkey.pinned(ENGAGEMENT), passkey.fresh_noted(ENGAGEMENT), [e["kind"] for e in audit.read(ENGAGEMENT)]


@pytest.mark.parametrize("site", SITES)
def test_a_start_under_a_scope_that_was_not_expected_writes_no_pin_no_settings_record_and_no_fresh_note(home, tmp_path, keys, seen, site):
    path = passkey_scope(tmp_path, keys)
    before = passkey_state()
    assert before[:2] == (None, False)
    assert cli.main([*commands(tmp_path, path, keys)[site], "--expect-scope", OTHER]) == 2
    assert seen == {} and passkey_state() == before
    # Under the hash of the scope on disk the same command verifies it in the ordinary way, which writes all three.
    cli.main([*commands(tmp_path, path, keys)[site], "--expect-scope", decision.scope_sha256(scope.load(path))])
    pin, noted, kinds = passkey_state()
    assert REACHES[site] in seen and [a["name"] for a in pin["approvers"]] == ["laptop"] and noted is True
    assert len(kinds) > len(before[2])


@pytest.mark.parametrize("site", ["run", "verify"])
def test_a_renewal_that_reads_a_scope_that_was_not_expected_writes_no_passkey_state(home, tmp_path, keys, seen, site):
    from softauth import SoftAuthenticator

    path = signed(tmp_path, keys)
    sha = sha256_of(path, keys)
    cli.main([*commands(tmp_path, path, keys)[site], "--expect-scope", sha])
    recheck = seen[site]["recheck"]
    # The operator signs the scope again with a passkey approver added, somewhere this machine's pin does not show.
    auth = SoftAuthenticator()
    scope.add_approver(path, auth.approver("laptop"))
    scope.sign(path, keys[0], auth.signer())
    unpin(auth)
    before = passkey_state()
    assert before[:2] == (None, False)
    with pytest.raises(scope.ScopeError, match="the scope on disk is another than --expect-scope names"):
        recheck()
    assert passkey_state() == before
    # Without the option the same renewal adopts the scope, as today, and its verify writes the pin.
    cli.main(commands(tmp_path, path, keys)[site])
    assert passkey_state() != before and passkey.pinned(ENGAGEMENT) is not None


def test_a_refused_scope_is_handed_on_only_when_its_passkey_half_holds_and_nothing_is_written_for_it(home, tmp_path, keys):
    # The owner's side is asked about another scope only when that scope verifies whole.
    path = passkey_scope(tmp_path, keys)
    before = passkey_state()
    with pytest.raises(scope.AnotherScope) as caught:
        scope.verify(path, keys[1], expected=OTHER)
    assert decision.scope_sha256(caught.value.read) == decision.scope_sha256(scope.load(path))
    scope.passkey_path(path).unlink()
    with pytest.raises(scope.AnotherScope) as caught:
        scope.verify(path, keys[1], expected=OTHER)
    assert caught.value.read is None and passkey_state() == before


def test_every_recheck_of_a_command_reads_the_scope_by_the_one_way():
    import inspect

    text = inspect.getsource(cli)
    assert text.count("recheck=lambda: _reads_again(args, prover, ") == text.count("recheck=lambda:") == 3


def test_the_hash_of_a_scope_as_loaded_is_the_hash_of_the_scope_as_verified(home, tmp_path, keys):
    # scope.verify makes the hash it compares itself, from the canonical bytes of the signed fields, beside
    # decision.scope_sha256, which a plan records: the two are one, for a scope as loaded and as verified.
    path = passkey_scope(tmp_path, keys)
    with pytest.raises(scope.Unrecorded):
        scope.verify(path, keys[1], read_only=True)
    loaded = decision.scope_sha256(scope.load(path))
    assert loaded == decision.scope_sha256(scope.verify(path, keys[1])) == sha256_of(path, keys)


@pytest.mark.parametrize("site", SITES)
def test_a_scope_signed_again_after_the_one_read_is_not_the_scope_the_command_acts_on(home, tmp_path, keys, seen, site, monkeypatch):
    # The file is read once, verified and compared in that
    # one read, so a scope signed again after it is never read, and the command goes on under the scope it expected.
    path = signed(tmp_path, keys)
    sha = sha256_of(path, keys)
    real, reads = scope.verify, []

    def verify(scope_path, pub, read_only=False, expected=None):
        got = real(scope_path, pub, read_only=read_only, expected=expected)
        reads.append((read_only, expected))
        sign_again(path, keys, targets=["juice-shop.lab.test", "added.lab.test"])
        return got

    monkeypatch.setattr(scope, "verify", verify)
    cli.main([*commands(tmp_path, path, keys)[site], "--expect-scope", sha])
    monkeypatch.setattr(scope, "verify", real)
    assert reads == [(False, sha)] and sha256_of(path, keys) != sha
    assert decision.scope_sha256(seen[REACHES[site]]["scope"]) == sha


@pytest.mark.parametrize("site", SITES)
def test_the_scope_file_is_read_once_when_a_hash_is_expected(home, tmp_path, keys, seen, site, monkeypatch):
    # Failed before its fix: a read only verify read the file and compared it, then an ordinary verify read
    # it again, and a scope swapped in between was the one the second read's passkey writes were made for.
    path = signed(tmp_path, keys)
    sha = sha256_of(path, keys)
    real, loads = scope.load, []
    monkeypatch.setattr(scope, "load", lambda *a, **k: loads.append(a) or real(*a, **k))
    cli.main([*commands(tmp_path, path, keys)[site], "--expect-scope", sha])
    assert REACHES[site] in seen and len(loads) == 1


@pytest.mark.parametrize("site", SITES)
def test_a_passkey_scope_swapped_in_after_the_one_read_writes_no_pin(home, tmp_path, keys, seen, site, monkeypatch):
    # Failed before its fix: another scope the operator's key signed, with a passkey approver, swapped in
    # after the read only check passed, was verified in the ordinary way, which pinned its approver before the second
    # compare refused it. Now the one read is the expected scope, and the swap is never read.
    path = signed(tmp_path, keys)
    sha = sha256_of(path, keys)
    other = tmp_path / "other"
    other.mkdir()
    swapped = passkey_scope(other, keys)
    # Its note that it starts without the pin the other engagement has, so the read only check of it passes.
    scope.verify(path, keys[1])
    assert passkey.pinned(ENGAGEMENT) is None and passkey.fresh_noted(ENGAGEMENT)
    real = scope.verify

    def verify(*a, **k):
        got = real(*a, **k)
        for name in (swapped.name, scope.signature_path(swapped).name, scope.passkey_path(swapped).name):
            (path.parent / name).write_bytes((other / name).read_bytes())
        return got

    monkeypatch.setattr(scope, "verify", verify)
    cli.main([*commands(tmp_path, path, keys)[site], "--expect-scope", sha])
    monkeypatch.setattr(scope, "verify", real)
    assert decision.scope_sha256(scope.load(path)) != sha
    assert passkey.pinned(ENGAGEMENT) is None and decision.scope_sha256(seen[REACHES[site]]["scope"]) == sha


def test_verify_compares_the_expected_hash_before_it_writes_any_passkey_state(home, tmp_path, keys):
    path = passkey_scope(tmp_path, keys)
    before = passkey_state()
    sha = decision.scope_sha256(scope.load(path))
    for read_only in (False, True):
        with pytest.raises(scope.ScopeError) as refused:
            scope.verify(path, keys[1], read_only=read_only, expected=OTHER)
        assert str(refused.value) == f"the scope on disk is another than --expect-scope names: its hash is {sha}, not {OTHER}"
        assert passkey_state() == before
    assert scope.ANOTHER_SCOPE == plan.ANOTHER_SCOPE == "the scope on disk is another than --expect-scope names"
    # The read only path is kept: under the right hash it still finds the records missing, and writes none of them.
    with pytest.raises(scope.Unrecorded):
        scope.verify(path, keys[1], read_only=True, expected=sha)
    assert passkey_state() == before
    # Under the right hash the ordinary verify writes them, and with none expected it verifies as before.
    assert decision.scope_sha256(scope.verify(path, keys[1], expected=sha)) == sha
    assert [a["name"] for a in passkey.pinned(ENGAGEMENT)["approvers"]] == ["laptop"]
    assert scope.verify(path, keys[1]) == scope.verify(path, keys[1], expected=sha)
