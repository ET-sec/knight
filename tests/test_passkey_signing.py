"""Passkeys on scopes, approvals, batches and the run loop (decision 0013)."""

import json
import shutil
from datetime import timedelta
from pathlib import Path

import pytest
import yaml
from opabin import needs_opa

import pairfix
from knight import approval, audit, authenticator, batch, campaign, cli, commit, decision, doctor, osint, passkey, records, run, schema, scope, signer
from softauth import SoftAuthenticator
from test_binding import reclassed
from test_decision import docker, home, keys  # noqa: F401 - fixtures

# The edition rules are tested here from settings files, and team and enterprise refuse to start until they have code (MODE-01).
pytestmark = pytest.mark.usefixtures("unbuilt_editions_allowed")

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "scope" / "lab.yaml"


@pytest.fixture
def owner():
    return SoftAuthenticator()


def enrolled(tmp_path, keys, auth, name="laptop", **changes):
    """The lab scope with one passkey approver, signed with the key file and the passkey."""
    path = tmp_path / "scope.yaml"
    doc = yaml.safe_load(EXAMPLE.read_text())
    doc["scope"].update(changes)
    path.write_text(yaml.safe_dump(doc))
    scope.add_approver(path, auth.approver(name))
    scope.sign(path, keys[0], auth.signer())
    return path


def edit(path, change):
    doc = yaml.safe_load(path.read_text())
    change(doc["scope"])
    path.write_text(yaml.safe_dump(doc))


# --- scopes --------------------------------------------------------------------


def test_scope_carries_both_signatures_and_pins_its_approvers(tmp_path, keys, owner):
    path = enrolled(tmp_path, keys, owner)
    assert scope.passkey_path(path).exists()
    # Signing with the first passkey writes the pin.
    assert [a["name"] for a in passkey.pinned("lab-001")["approvers"]] == ["laptop"]
    verified = scope.verify(path, keys[1])
    assert verified["authorization"]["signature_verified"] is True


def test_a_scope_signed_elsewhere_is_pinned_on_first_verify(tmp_path, keys, owner):
    path = enrolled(tmp_path, keys, owner)
    passkey.write_pin("lab-001", [])
    scope.verify(path, keys[1])
    assert [a["name"] for a in passkey.pinned("lab-001")["approvers"]] == ["laptop"]


def test_scope_with_approvers_needs_its_passkey_signature(tmp_path, keys, owner):
    path = enrolled(tmp_path, keys, owner)
    scope.passkey_path(path).unlink()
    with pytest.raises(scope.ScopeError, match="carries no passkey signature"):
        scope.verify(path, keys[1])
    scope.passkey_path(path).write_text("{")
    with pytest.raises(scope.ScopeError, match="cannot read passkey signature"):
        scope.verify(path, keys[1])


def test_key_file_alone_cannot_widen_a_passkey_scope(tmp_path, keys, owner):
    path = enrolled(tmp_path, keys, owner)
    scope.verify(path, keys[1])
    # A copied key file re-signs a wider scope; the old passkey signature no longer covers it.
    edit(path, lambda s: s["targets"].append("bank.example"))
    pairfix.sign_scope_file(path, keys[0])
    with pytest.raises(scope.ScopeError, match="challenge does not match"):
        scope.verify(path, keys[1])


def test_a_copied_key_file_cannot_add_its_own_approver(tmp_path, keys, owner):
    path = enrolled(tmp_path, keys, owner)
    scope.verify(path, keys[1])
    thief = SoftAuthenticator()
    scope.add_approver(path, thief.approver("thief"))
    with pytest.raises(scope.ScopeError, match="changes the pinned approvers"):
        scope.sign(path, keys[0], thief.signer())
    with pytest.raises(scope.ScopeError, match="not a listed approver"):
        scope.sign(path, keys[0], thief.signer(), change_approvers=True)
    # Writing the files by hand gets no further: verify wants a pinned approver too.
    doc = scope.load(path)
    pairfix.sign_scope_file(path, keys[0])
    scope.passkey_path(path).write_text(json.dumps(thief.assertion(scope.canonical_bytes(doc))))
    with pytest.raises(scope.ScopeError, match="not a listed approver"):
        scope.verify(path, keys[1])


def test_a_pinned_approver_confirms_a_change_and_the_pin_moves(tmp_path, keys, owner):
    path = enrolled(tmp_path, keys, owner)
    scope.verify(path, keys[1])
    second = SoftAuthenticator(passkey.RS256)
    old = scope.add_approver(path, second.approver("desk key"))
    assert "approvers:" in old
    scope.sign(path, keys[0], owner.signer(), change_approvers=True)
    assert {a["name"] for a in passkey.pinned("lab-001")["approvers"]} == {"laptop", "desk key"}
    scope.verify(path, keys[1])
    # The new approver may now sign on its own.
    scope.sign(path, keys[0], second.signer())
    scope.verify(path, keys[1])


def test_verify_refuses_approvers_that_differ_from_the_pin(tmp_path, keys, owner):
    path = enrolled(tmp_path, keys, owner)
    scope.verify(path, keys[1])
    scope.add_approver(path, SoftAuthenticator().approver("other"))
    doc = scope.load(path)
    pairfix.sign_scope_file(path, keys[0])
    scope.passkey_path(path).write_text(json.dumps(owner.assertion(scope.canonical_bytes(doc))))
    with pytest.raises(scope.ScopeError, match="differ from the ones pinned"):
        scope.verify(path, keys[1])


def test_removing_the_last_approver_needs_the_pinned_passkey(tmp_path, keys, owner):
    path = enrolled(tmp_path, keys, owner)
    scope.verify(path, keys[1])
    edit(path, lambda s: s.pop("approvers"))
    with pytest.raises(scope.ScopeError, match="changes the pinned approvers"):
        scope.sign(path, keys[0], owner.signer())
    with pytest.raises(scope.ScopeError, match="needs a passkey signature from a pinned approver"):
        scope.sign(path, keys[0], change_approvers=True)
    scope.sign(path, keys[0], owner.signer(), change_approvers=True)
    assert passkey.pinned("lab-001") is None
    scope.verify(path, keys[1])
    # Back to the key file alone: the next signature needs no passkey and drops the old assertion.
    scope.sign(path, keys[0])
    assert not scope.passkey_path(path).exists()
    scope.verify(path, keys[1])


def test_sign_needs_a_signer_for_a_scope_with_approvers(tmp_path, keys, owner):
    path = tmp_path / "scope.yaml"
    shutil.copy(EXAMPLE, path)
    scope.add_approver(path, owner.approver())
    with pytest.raises(scope.ScopeError, match="from a listed approver"):
        scope.sign(path, keys[0])


def test_mode_rules_apply_at_verify(tmp_path, keys, owner, monkeypatch):
    path = tmp_path / "plain.yaml"
    shutil.copy(EXAMPLE, path)
    scope.sign(path, keys[0])
    (passkey.home()).mkdir(parents=True, exist_ok=True)
    (passkey.home() / "knight.toml").write_text('mode = "team"\n[passkeys]\nrequired = true\n')
    with pytest.raises(scope.ScopeError, match="team mode requires a passkey"):
        scope.verify(path, keys[1])
    (passkey.home() / "knight.toml").write_text('mode = "enterprise"\n')
    synced = SoftAuthenticator(backup=True)
    with pytest.raises(scope.ScopeError, match="device-bound passkeys only"):
        enrolled(tmp_path, keys, synced)


def test_scope_summary_names_what_is_signed(tmp_path, owner):
    text = scope.summary({"engagement": "e", "operator": "o", "targets": ["a", "b"], "window": {"start": "s", "end": "f"}, "approvers": [{"name": "k", "credential_id": "abcdefghijklmnop"}]})
    assert text.startswith("scope for engagement 'e', operator 'o'; targets 'a', 'b'; window 's' to 'f'; approvers 'k' ('abcdefghijkl'); approval signers webauthn")
    assert "approvers none" in scope.summary({"window": "x"})


def test_scope_summary_shows_every_field_that_grants_authority():
    doc = {
        "engagement": "e",
        "approvers": [{"name": "k", "credential_id": "c1"}],
        "approval_signers": ["webauthn", "pair"],
        "require_attestation": True,
        "autonomy": {"level": "standing", "allow_never_auto": ["data_change"]},
        "standing_approvals": [{"lane": "web", "tool": "zap", "profile": "active", "target": "t", "exec_sha256": "ab" * 32, "expires": "2027-12-31T23:59:59Z"}, {"lane": "infra", "tool": "x", "target": "u"}],
        "capture": ["10.0.0.0/24"],
    }
    text = scope.summary(doc)
    for part in ("approval signers pair, webauthn", "require attestation yes", "autonomy standing, never-auto lifted: data_change", "standing approvals 2: 'web'/'zap'/'active' on 't' exec 'abababababab' until '2027-12-31T23:59:59Z', 'infra'/'x' on 'u' exec none until none", "capture '10.0.0.0/24'"):
        assert part in text


def test_the_schema_holds_approver_entries(owner):
    doc = yaml.safe_load(EXAMPLE.read_text())
    good = owner.approver()
    doc["scope"]["approvers"] = [good]
    doc["scope"]["approval_signers"] = ["webauthn", "pair"]
    doc["scope"]["require_attestation"] = False
    assert schema.check_scope(doc) == []
    doc["scope"]["approvers"] = [{**good, "rp_id": "evil.test", "alg": -36, "extra": 1}]
    doc["scope"]["approval_signers"] = ["password"]
    problems = " ".join(schema.check_scope(doc))
    assert "rp_id" in problems and "alg" in problems and "unknown field 'extra'" in problems and "password" in problems


# --- writing approvers into the scope file ------------------------------------------


def test_add_approver_appends_and_keeps_comments(tmp_path, owner):
    path = tmp_path / "scope.yaml"
    shutil.copy(EXAMPLE, path)
    before = path.read_text()
    entry = owner.approver()
    assert scope.add_approver(path, entry) == before
    after = path.read_text()
    assert after.startswith(before.rstrip("\n")) and "#" in after
    assert scope.load(path)["approvers"] == [entry]
    with pytest.raises(scope.ScopeError, match="already a listed approver"):
        scope.add_approver(path, entry)


def test_add_approver_refusals(tmp_path, owner):
    path = tmp_path / "scope.yaml"
    path.write_text("scope: {engagement: e}\n")
    with pytest.raises(scope.ScopeError, match="plain `scope:` line"):
        scope.add_approver(path, owner.approver())
    path.write_text("scope:\n  engagement: e\n  approvers: x\n")
    with pytest.raises(scope.ScopeError, match="not a list"):
        scope.add_approver(path, owner.approver())
    # A file that ends its document with "..." cannot take appended text; the file is put back.
    path.write_text("scope:\n  engagement: e\n...\n")
    old = path.read_text()
    with pytest.raises(scope.ScopeError, match="add it by hand"):
        scope.add_approver(path, owner.approver())
    assert path.read_text() == old


def test_add_approver_to_an_empty_scope_mapping(tmp_path, owner):
    path = tmp_path / "scope.yaml"
    path.write_text("scope:\n")
    with pytest.raises(scope.ScopeError, match="no top-level `scope` mapping"):
        scope.add_approver(path, owner.approver())


# --- approvals -------------------------------------------------------------------

CALL = {"engagement": "lab-001", "run_id": "r1", "lane": "infra", "tool": "metasploit", "profile": "check", "target": "juice-shop.lab.test", "args_sha256": "a" * 64, "exec_sha256": "e" * 64}


def test_approval_with_a_passkey(tmp_path, keys, owner):
    verified = scope.verify(enrolled(tmp_path, keys, owner), keys[1])
    signed = approval.sign(dict(CALL), "operator-1", keys[0], approvers=verified["approvers"], passkey_signer=owner.signer())
    got = approval.verify(signed, CALL, "operator-1", keys[1], verified)
    assert got["signer"]["kind"] == "webauthn" and got["signer"]["name"] == "laptop" and got["signer"]["synced"] is False
    # The passkey field is outside the bytes the key file signs, and inside nothing else.
    assert approval.canonical_bytes(signed) == approval.canonical_bytes({k: v for k, v in signed.items() if k != "passkey"})


def test_approval_needs_the_passkey_when_the_scope_says_so(tmp_path, keys, owner):
    verified = scope.verify(enrolled(tmp_path, keys, owner), keys[1])
    plain = approval.sign(dict(CALL), "operator-1", keys[0])
    with pytest.raises(approval.ApprovalError, match="needs a passkey signature"):
        approval.verify(plain, CALL, "operator-1", keys[1], verified)
    with pytest.raises(approval.ApprovalError, match="needs a passkey signature"):
        approval.sign(dict(CALL), "operator-1", keys[0], approvers=verified["approvers"])


def test_approval_passkey_from_someone_else_is_refused(tmp_path, keys, owner):
    verified = scope.verify(enrolled(tmp_path, keys, owner), keys[1])
    stranger = SoftAuthenticator()
    signed = approval.sign(dict(CALL), "operator-1", keys[0], approvers=[stranger.approver()], passkey_signer=stranger.signer())
    with pytest.raises(approval.ApprovalError, match="not a listed approver"):
        approval.verify(signed, CALL, "operator-1", keys[1], verified)


def test_approval_passkey_for_another_approval_is_refused(tmp_path, keys, owner):
    verified = scope.verify(enrolled(tmp_path, keys, owner), keys[1])
    first = approval.sign(dict(CALL), "operator-1", keys[0], approvers=verified["approvers"], passkey_signer=owner.signer())
    second = approval.sign(dict(CALL), "operator-1", keys[0], approvers=verified["approvers"], passkey_signer=owner.signer())
    swapped = {**second, "passkey": first["passkey"]}
    with pytest.raises(approval.ApprovalError, match="challenge does not match"):
        approval.verify(swapped, CALL, "operator-1", keys[1], verified)


def watch_check_document(monkeypatch):
    """Every call that reaches passkey.check_document, recorded before it runs as it would."""
    checked, real = [], passkey.check_document

    def watched(*args, **kwargs):
        checked.append(args)
        return real(*args, **kwargs)

    monkeypatch.setattr(passkey, "check_document", watched)
    return checked


FORGES = ["the ML-DSA half stripped", "the ML-DSA half of another pair"]


@pytest.mark.parametrize("forge", FORGES)
def test_an_approval_with_a_bad_mldsa_half_is_refused_before_its_passkey_is_read(tmp_path, keys, owner, monkeypatch, forge):
    # Car W2: the passkey assertion is the owner's, over the approval's bytes; the pair's document beside it is not
    # whole. The pair is checked first, so passkey.check_document is never reached. Failing before: the approval
    # held a base64 Ed25519 signature, and a document in its place was refused as not base64.
    import pairfix

    verified = scope.verify(enrolled(tmp_path, keys, owner), keys[1])
    signed = approval.sign(dict(CALL), "operator-1", keys[0], approvers=verified["approvers"], passkey_signer=owner.signer())
    signed["signature"] = pairfix.FORGED[forge]("approval", approval.canonical_bytes(signed), keys[0])
    checked = watch_check_document(monkeypatch)
    with pytest.raises(approval.ApprovalError, match="approval signature does not match its contents"):
        approval.verify(signed, CALL, "operator-1", keys[1], verified)
    assert checked == []
    # The pair's own document beside the same assertion passes, through passkey.check_document.
    signed["signature"] = pairfix.pair_signed("approval", approval.canonical_bytes(signed), keys[0])
    assert approval.verify(signed, CALL, "operator-1", keys[1], verified)["signer"]["kind"] == "webauthn"
    assert len(checked) == 1


@pytest.mark.parametrize("forge", FORGES)
def test_a_batch_with_a_bad_mldsa_half_is_refused_before_its_passkey_is_read(tmp_path, keys, owner, monkeypatch, forge):
    import pairfix

    verified = scope.verify(enrolled(tmp_path, keys, owner), keys[1])
    doc = {"format": batch.FORMAT, "engagement": "lab-001", "run_id": "r1", "plan_sha256": "b" * 64, "plan_entry": 1, "items": [],
           "signed_by": "operator-1", "expires": (approval._now() + timedelta(minutes=5)).strftime(approval.STAMP), "nonce": "n" * 22}
    covered = batch.canonical_bytes(doc)
    doc["passkey"] = owner.signer()(covered, verified["approvers"], "approve plan bbbbbbbbbbbb")
    doc["signature"] = pairfix.FORGED[forge]("batch", covered, keys[0])
    checked = watch_check_document(monkeypatch)
    with pytest.raises(batch.BatchError, match="batch signature does not match its contents"):
        batch.expand(doc, dict(CALL), {"rank": 1, "sha256": "b" * 64}, "operator-1", keys[1], verified)
    assert checked == []
    # The pair's own document gets past the signature to the passkey check, and on to the items, which list nothing.
    doc["signature"] = pairfix.pair_signed("batch", covered, keys[0])
    with pytest.raises(batch.BatchError, match="batch does not approve rank 1"):
        batch.expand(doc, dict(CALL), {"rank": 1, "sha256": "b" * 64}, "operator-1", keys[1], verified)
    assert len(checked) == 1


def test_key_file_alone_when_the_scope_allows_it(tmp_path, keys, owner):
    # W3 (P7): the key file's word is pair, and [webauthn, pair] takes the key file alone as [webauthn, ed25519] did.
    verified = scope.verify(enrolled(tmp_path, keys, owner, approval_signers=["webauthn", "pair"]), keys[1])
    plain = approval.sign(dict(CALL), "operator-1", keys[0])
    got = approval.verify(plain, CALL, "operator-1", keys[1], verified)["signer"]
    assert got == {"kind": "pair", "signature_sha256": passkey.digest_json({"pair": plain["signature"]})}


ED25519_REFUSED = "approval_signers names ed25519, the Ed25519 key alone; the key file signs with the signer pair now: name pair"


def test_a_scope_naming_ed25519_in_approval_signers_is_refused_with_pair_in_the_reason(tmp_path, keys, owner):
    # Failing before W3: the scope signed and verified, and its key file alone approved, under a word that says Ed25519
    # while the key file signs with the pair. Signing with a passkey checks the scope's passkey fields and refuses it.
    with pytest.raises(scope.ScopeError, match=ED25519_REFUSED):
        enrolled(tmp_path, keys, owner, approval_signers=["webauthn", "ed25519"])
    # A scope with no approvers signs with the key file alone, which reads no passkey field, and verify refuses it.
    path = tmp_path / "plain.yaml"
    doc = yaml.safe_load(EXAMPLE.read_text())
    doc["scope"]["approval_signers"] = ["ed25519"]
    path.write_text(yaml.safe_dump(doc))
    scope.sign(path, keys[0])
    with pytest.raises(scope.ScopeError, match=ED25519_REFUSED):
        scope.verify(path, keys[1])


# --- the run loop and the audit chain ----------------------------------------------------

SCAN = {"engagement": "lab-001", "run_id": "r1", "lane": "scout", "tool": "nmap", "target": "juice-shop.lab.test", "inputs": {"port_profile": "top100"}}


@pytest.fixture
def exploit_scan(monkeypatch, tmp_path, rootless_daemon):
    from knight import profile

    data = dict(profile.load("scout", "nmap").data, **{"class": "exploit"})
    # binding.members refuses a profile whose class is not the catalog's.
    reclassed("nmap", "exploit", tmp_path, monkeypatch)
    real_read = profile.read
    # The harness reads a profile once (profile.read) and hashes those bytes, so the stand-in is the bytes of `data`.
    monkeypatch.setattr(profile, "read", lambda lane, tool, root=None, catalog_profile=None: (profile.Profile(data), f"profiles/{lane}/{tool}.yaml", yaml.safe_dump(data).encode()) if tool == "nmap" else real_read(lane, tool, root, catalog_profile))
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, [], approval_basis="signed"))


def test_a_spent_passkey_approval_names_its_signer_in_the_chain(tmp_path, home, keys, owner, docker, exploit_scan):
    verified = scope.verify(enrolled(tmp_path, keys, owner), keys[1])
    dry = run.execute(dict(SCAN), verified, keys[1], dry_run=True)
    signed = approval.sign(dry.call, "operator-1", keys[0], approvers=verified["approvers"], passkey_signer=owner.signer())
    assert run.execute(dict(SCAN), verified, keys[1], approval_doc=signed).status == "done"
    (spent,) = [e["data"] for e in approval.spends(audit.read("lab-001"))]
    signer = spent["signer"]
    assert signer["kind"] == "webauthn" and signer["credential_id"] == verified["approvers"][0]["credential_id"]
    assert signer["synced"] is False and len(signer["signature_sha256"]) == 64 and "counter_warning" not in signer


def test_a_counter_that_did_not_go_up_is_warned_in_the_chain(tmp_path, home, keys, owner, docker, exploit_scan):
    verified = scope.verify(enrolled(tmp_path, keys, owner), keys[1])
    dry = run.execute(dict(SCAN), verified, keys[1], dry_run=True)
    first = approval.sign(dry.call, "operator-1", keys[0], approvers=verified["approvers"], passkey_signer=owner.signer())
    owner.counter -= 1
    second = approval.sign(dry.call, "operator-1", keys[0], approvers=verified["approvers"], passkey_signer=owner.signer())
    assert run.execute(dict(SCAN), verified, keys[1], approval_doc=first).status == "done"
    assert run.execute(dict(SCAN), verified, keys[1], approval_doc=second).status == "done"
    spent = [e["data"]["signer"] for e in approval.spends(audit.read("lab-001"))]
    assert "counter_warning" not in spent[0] and "did not increase" in spent[1]["counter_warning"]


def test_a_call_handed_back_under_the_chain_lock_stores_no_counter_so_its_rerun_warns_of_none(tmp_path, home, keys, owner, docker, exploit_scan):
    """The commit stored the passkey's signature counter before it took the chain's lock,
    so a call the hold handed back there, with nothing in the chain, had stored it already, and its rerun with the
    same approval read a counter that did not go up and wrote a false clone warning into the chain. The counter is
    now stored only once the hold under the lock lets the commit go ahead."""
    verified = scope.verify(enrolled(tmp_path, keys, owner), keys[1])
    dry = run.execute(dict(SCAN), verified, keys[1], dry_run=True)
    signed = approval.sign(dry.call, "operator-1", keys[0], approvers=verified["approvers"], passkey_signer=owner.signer())
    asked: list[bool] = []

    def held() -> bool:
        # Lets the call through every ask but its first under the chain lock, as a pause that lands while the commit
        # waits for that lock and lifts before the rerun would.
        if not run.under_chain_lock():
            return False
        asked.append(True)
        return len(asked) == 1

    first = run.execute(dict(SCAN), verified, keys[1], approval_doc=signed, held=held)
    assert first.held_back and first.reasons == [run.HELD_BEFORE_COMMIT]
    assert list(approval.spends(audit.read("lab-001"))) == []
    assert run.execute(dict(SCAN), verified, keys[1], approval_doc=signed, held=held).status == "done"
    assert len(asked) == 2
    (spent,) = [e["data"]["signer"] for e in approval.spends(audit.read("lab-001"))]
    assert "counter_warning" not in spent


def test_the_run_loop_refuses_a_key_file_approval_for_a_passkey_scope(tmp_path, home, keys, owner, docker, exploit_scan):
    verified = scope.verify(enrolled(tmp_path, keys, owner), keys[1])
    dry = run.execute(dict(SCAN), verified, keys[1], dry_run=True)
    plain = approval.sign(dry.call, "operator-1", keys[0])
    result = run.execute(dict(SCAN), verified, keys[1], approval_doc=plain)
    assert result.status == "refused" and "needs a passkey signature" in result.reasons[0]
    assert docker == [] or all("nmap" not in " ".join(c) for c in docker)


def test_a_key_file_spend_names_its_signer_too(tmp_path, home, keys, docker, exploit_scan):
    path = tmp_path / "plain.yaml"
    shutil.copy(EXAMPLE, path)
    scope.sign(path, keys[0])
    verified = scope.verify(path, keys[1])
    dry = run.execute(dict(SCAN), verified, keys[1], dry_run=True)
    assert run.execute(dict(SCAN), verified, keys[1], approval_doc=approval.sign(dry.call, "operator-1", keys[0])).status == "done"
    (spent,) = [e["data"] for e in approval.spends(audit.read("lab-001"))]
    assert spent["signer"]["kind"] == "pair"


# --- the command line ---------------------------------------------------------------


@pytest.fixture
def soft(monkeypatch, owner):
    """The command line's authenticator is the software one."""
    monkeypatch.setattr(authenticator, "register", lambda method, name, challenge, device_bound=False, attestation=False, summary="": owner.register(challenge))
    monkeypatch.setattr(authenticator, "signer", lambda method: owner.signer())
    return owner


def test_approver_add_enrolls_signs_and_records(tmp_path, keys, soft, capsys):
    path = tmp_path / "scope.yaml"
    shutil.copy(EXAMPLE, path)
    assert cli.main(["approver", "add", str(path), "--key", str(keys[0]), "--name", "laptop", "--yes"]) == 0
    said = capsys.readouterr().out
    assert "Nothing about you leaves this machine" in said and "added device-bound passkey laptop" in said
    assert f"credential ID {passkey.b64url(soft.credential_id)[:12]}" in said and "model 00010203-0405-0607-0809-0a0b0c0d0e0f" in said
    assert scope.load(path)["approvers"][0]["name"] == "laptop"
    scope.verify(path, keys[1])
    (entry,) = [e for e in audit.read("lab-001") if e["kind"] == "approver_added"]
    assert entry["data"]["settings"]["mode"] == "solo" and entry["data"]["synced"] is False
    assert cli.main(["approver", "list", str(path)]) == 0
    listed = capsys.readouterr().out
    assert "pinned" in listed and "laptop  device-bound" in listed and "approval signers webauthn" in listed


def test_approver_list_with_none(tmp_path, capsys):
    path = tmp_path / "scope.yaml"
    shutil.copy(EXAMPLE, path)
    assert cli.main(["approver", "list", str(path)]) == 0
    assert "no passkey approvers" in capsys.readouterr().out


def test_approver_add_refuses_a_synced_passkey_when_device_bound(tmp_path, keys, monkeypatch, capsys):
    synced = SoftAuthenticator(backup=True)
    monkeypatch.setattr(authenticator, "register", lambda method, name, challenge, device_bound=False, attestation=False, summary="": synced.register(challenge))
    # Never a real browser, even if a regression gets past the refusal.
    monkeypatch.setattr(authenticator, "signer", lambda method: synced.signer())
    path = tmp_path / "scope.yaml"
    shutil.copy(EXAMPLE, path)
    before = path.read_text()
    assert cli.main(["approver", "add", str(path), "--key", str(keys[0]), "--name", "phone", "--device-bound", "--yes"]) == 2
    assert "you asked for --device-bound" in capsys.readouterr().err
    passkey.home().mkdir(parents=True, exist_ok=True)
    (passkey.home() / "knight.toml").write_text('mode = "enterprise"\n')
    assert cli.main(["approver", "add", str(path), "--key", str(keys[0]), "--name", "phone", "--yes"]) == 2
    assert "enterprise mode takes device-bound passkeys only" in capsys.readouterr().err
    assert path.read_text() == before


def test_approver_add_honours_require_attestation(tmp_path, keys, soft, capsys):
    path = tmp_path / "scope.yaml"
    doc = yaml.safe_load(EXAMPLE.read_text())
    doc["scope"]["require_attestation"] = True
    path.write_text(yaml.safe_dump(doc))
    assert cli.main(["approver", "add", str(path), "--key", str(keys[0]), "--name", "x", "--yes"]) == 2
    assert "requires attestation" in capsys.readouterr().err


def test_approver_add_puts_the_file_back_when_signing_fails(tmp_path, keys, soft, monkeypatch, capsys):
    path = tmp_path / "scope.yaml"
    shutil.copy(EXAMPLE, path)
    scope.sign(path, keys[0])
    before = path.read_text()

    def refuse(method):
        def sign(document, approvers, summary):
            raise passkey.PasskeyError("the browser did not sign: NotAllowedError")
        return sign

    monkeypatch.setattr(authenticator, "signer", refuse)
    assert cli.main(["approver", "add", str(path), "--key", str(keys[0]), "--name", "x", "--yes"]) == 2
    assert "NotAllowedError" in capsys.readouterr().err
    assert path.read_text() == before
    scope.verify(path, keys[1])


def test_scope_sign_from_the_command_line(tmp_path, keys, soft, capsys):
    plain = tmp_path / "plain.yaml"
    shutil.copy(EXAMPLE, plain)
    assert cli.main(["scope", "sign", str(plain), "--key", str(keys[0])]) == 0
    assert "passkey" not in capsys.readouterr().out
    path = tmp_path / "scope.yaml"
    shutil.copy(EXAMPLE, path)
    scope.add_approver(path, soft.approver())
    assert cli.main(["scope", "sign", str(path), "--key", str(keys[0])]) == 0
    assert "passkey signature in" in capsys.readouterr().out
    # The engagement is pinned now, so its plain scope is an approver change that needs the flag and the passkey.
    assert cli.main(["scope", "sign", str(plain), "--key", str(keys[0])]) == 2
    assert "--change-approvers" in capsys.readouterr().err
    assert cli.main(["scope", "sign", str(plain), "--key", str(keys[0]), "--change-approvers"]) == 0
    assert "passkey signature in" in capsys.readouterr().out


# A sign with the key alone through the command removes the passkey signature an earlier
# sign left beside the file. Passes on the branch and fails on the mutant that leaves it: scope.sign runs
# on a private copy, so only the command removes the stale one, and it then named that file as the passkey signature.
def test_scope_sign_with_the_key_alone_removes_a_stale_passkey_signature(tmp_path, keys, soft, capsys):
    path = tmp_path / "scope.yaml"
    shutil.copy(EXAMPLE, path)
    scope.add_approver(path, soft.approver())
    assert cli.main(["scope", "sign", str(path), "--key", str(keys[0])]) == 0
    # The last approver removed: the pinned passkey signs the change, its signature stays beside the file and the pin goes.
    edit(path, lambda s: s.pop("approvers"))
    assert cli.main(["scope", "sign", str(path), "--key", str(keys[0]), "--change-approvers"]) == 0
    assert scope.passkey_path(path).exists() and passkey.pinned("lab-001") is None
    edit(path, lambda s: s["window"].update(end="2027-06-30T23:59:59Z"))
    capsys.readouterr()
    assert cli.main(["scope", "sign", str(path), "--key", str(keys[0])]) == 0
    assert "passkey signature in" not in capsys.readouterr().out
    assert not scope.passkey_path(path).exists()
    scope.verify(path, keys[1])


def _callback_statement_text() -> str:
    """A scope file made of exactly a phone callback statement's seven keys, for an engagement with no passkey."""
    from knight import callback

    statement = {
        "kind": callback.STATEMENT, "engagement": "probe-forge", "summary_sha256": "a" * 64, "letter_sha256": "b" * 64,
        "authority_check": {"when": "2026-11-05T12:00:00Z", "channel": "voice", "outcome": "confirmed", "personal_sha256": "c" * 64},
        "operator": "operator", "time": "2026-11-05T12:00:00Z",
    }
    assert set(statement) == callback.STATEMENT_KEYS
    return yaml.safe_dump({"scope": statement})


def _signed_over(path, public) -> bool:
    """Whether the signature beside `path` verifies over the file's canonical bytes now."""
    try:
        document = signer.parse_document(scope.signature_path(path).read_text(encoding="ascii"))
        signer.verify("scope", scope.canonical_bytes(scope.load(path)), document, scope.public_pair(public))
    except (OSError, signer.SignerError):
        return False
    return True


# knight scope sign signs the bytes it checked. Failed before: the schema check read the
# file once and scope.sign read it again, so on a scope listing a passkey for an engagement not pinned yet, a file
# swapped in between for the seven-key callback statement was signed with the key alone and the command said signed.
def test_scope_sign_never_signs_a_file_swapped_in_after_its_check(tmp_path, keys, soft, monkeypatch, capsys):
    path = tmp_path / "scope.yaml"
    shutil.copy(EXAMPLE, path)
    scope.add_approver(path, soft.approver())
    assert passkey.pinned("lab-001") is None
    forged, real = _callback_statement_text(), cli._signer

    def swap(args):
        path.write_text(forged)
        return real(args)

    monkeypatch.setattr(cli, "_signer", swap)
    capsys.readouterr()
    assert cli.main(["scope", "sign", str(path), "--key", str(keys[0])]) == 2
    out = capsys.readouterr()
    assert "signed" not in out.out and out.err.startswith(f"refuse: {path} changed while it was signed")
    assert not scope.signature_path(path).exists() and not scope.passkey_path(path).exists()
    assert path.read_text() == forged and not _signed_over(path, keys[1])
    # The pin sign wrote for the bytes it signed goes back to none, since no file holds them.
    assert passkey.pinned("lab-001") is None


# knight approver add signs the bytes it checked too. Failed before: it called scope.sign
# with no schema check, which read the file again after add_approver wrote it, so the swapped statement was signed.
def test_approver_add_never_signs_a_file_swapped_in_after_its_check(tmp_path, keys, soft, monkeypatch, capsys):
    path = tmp_path / "scope.yaml"
    shutil.copy(EXAMPLE, path)
    scope.sign(path, keys[0])
    before = path.read_text()
    forged = _callback_statement_text()

    def swap(method):
        path.write_text(forged)
        return soft.signer()

    monkeypatch.setattr(authenticator, "signer", swap)
    capsys.readouterr()
    assert cli.main(["approver", "add", str(path), "--key", str(keys[0]), "--name", "laptop", "--yes"]) == 2
    assert capsys.readouterr().err.startswith(f"refuse: {path} changed while it was signed")
    # The file goes back to what it was, and its old signature still matches it.
    assert path.read_text() == before and not scope.passkey_path(path).exists()
    assert passkey.pinned("lab-001") is None
    scope.verify(path, keys[1])
    assert not [e for e in audit.read("lab-001") if e["kind"] == "approver_added"]


# A file swapped in before knight approver add reads it to sign must list the passkey it
# just added. Failed before: a scope that lists no approver was signed with the key alone, and no passkey was asked.
def test_approver_add_never_signs_a_file_without_the_passkey_it_added(tmp_path, keys, soft, monkeypatch, capsys):
    path = tmp_path / "scope.yaml"
    shutil.copy(EXAMPLE, path)
    scope.sign(path, keys[0])
    before = path.read_text()
    real = scope.add_approver

    def add_then_swap(scope_path, entry):
        old = real(scope_path, entry)
        scope_path.write_text(before)
        return old

    monkeypatch.setattr(scope, "add_approver", add_then_swap)
    asked = []
    monkeypatch.setattr(authenticator, "signer", lambda method: asked.append(method) or soft.signer())
    capsys.readouterr()
    assert cli.main(["approver", "add", str(path), "--key", str(keys[0]), "--name", "laptop", "--yes"]) == 2
    assert capsys.readouterr().err.startswith(f"refuse: {path} does not list the passkey laptop that was just added")
    assert asked == [] and path.read_text() == before
    scope.verify(path, keys[1])
    assert passkey.pinned("lab-001") is None


def file_call(path, keys):
    """A call knight approve --call can dry-run, as a call file holds it, and the call the harness makes of it."""
    dry = run.execute(dict(SCAN), scope.load(path), keys[1], dry_run=True)
    return SCAN | {"args_sha256": dry.call["args_sha256"]}, dry.call


def test_approve_a_call_from_the_command_line(tmp_path, keys, soft, capsys):
    path = enrolled(tmp_path, keys, soft)
    body, harness = file_call(path, keys)
    call = tmp_path / "call.json"
    call.write_text(json.dumps(body))
    out = tmp_path / "approval.json"
    assert cli.main(["approve", "--scope", str(path), "--key", str(keys[0]), "--call", str(call), "--out", str(out)]) == 0
    signed = json.loads(out.read_text())
    assert approval.verify(signed, harness, "operator-1", keys[1], scope.verify(path, keys[1]))["signer"]["kind"] == "webauthn"
    assert cli.main(["approve", "--scope", str(path), "--key", str(keys[0]), "--call", str(call), "--out", str(out), "--no-passkey"]) == 2
    assert "does not accept the key file alone" in capsys.readouterr().err


def test_approve_with_the_key_file_alone_when_allowed(tmp_path, keys, soft):
    path = enrolled(tmp_path, keys, soft, approval_signers=["webauthn", "pair"])
    call = tmp_path / "call.json"
    call.write_text(json.dumps(file_call(path, keys)[0]))
    out = tmp_path / "approval.json"
    assert cli.main(["approve", "--scope", str(path), "--key", str(keys[0]), "--call", str(call), "--out", str(out), "--no-passkey"]) == 0
    assert "passkey" not in json.loads(out.read_text())


# --- lifting a halt -----------------------------------------------------


def no_authenticator(method):
    def sign(document, approvers, summary):
        raise passkey.PasskeyError("no authenticator answered")

    return sign


def resume_args(path, keys, *extra):
    return ["resume", "lab-001", "--scope", str(path), "--key", str(keys[0]), "--pub", str(keys[1]), *extra]


def resumes():
    return [e for e in audit.read("lab-001") if e["kind"] == "resume"]


def test_a_resume_with_pinned_approvers_and_only_the_key_file_is_refused(tmp_path, home, keys, owner, monkeypatch, capsys):
    # Failed before: a copied key file alone lifted a halt even when the scope pins passkey approvers.
    path = enrolled(tmp_path, keys, owner)
    audit.halt("lab-001", "drill", "tester")
    monkeypatch.setattr(authenticator, "signer", no_authenticator)
    assert cli.main(resume_args(path, keys)) == 2
    assert "no authenticator answered" in capsys.readouterr().err
    assert cli.main(resume_args(path, keys, "--no-passkey")) == 2
    assert "does not accept the key file alone" in capsys.readouterr().err
    with pytest.raises(audit.AuditError, match="needs a passkey signature from a listed approver to lift a halt"):
        audit.resume("lab-001", "operator-1", keys[0], keys[1], verified_scope=scope.verify(path, keys[1]))
    assert audit.halted("lab-001") and resumes() == []


def test_a_resume_signed_by_a_listed_passkey_names_its_signer(tmp_path, home, keys, soft, capsys):
    path = enrolled(tmp_path, keys, soft)
    audit.halt("lab-001", "drill", "tester")
    (halt,) = [e for e in audit.read("lab-001") if e["kind"] == "halt"]
    assert cli.main(resume_args(path, keys)) == 0
    assert f"resumed lab-001: lifted the halt at audit chain entry {halt['seq']}, signed with passkey laptop" in capsys.readouterr().out
    assert not audit.halted("lab-001")
    (entry,) = resumes()
    data = entry["data"]
    named = {"seq": halt["seq"], "hash": halt["hash"]}
    assert data["halt_entry"] == named and json.loads(data["statement"])["halt_entry"] == named
    signer = data["signer"]
    assert signer["kind"] == "webauthn" and signer["credential_id"] == scope.load(path)["approvers"][0]["credential_id"]
    assert signer["name"] == "laptop" and signer["synced"] is False and len(signer["signature_sha256"]) == 64
    # The assertion is kept whole, since every start checks it again, and the signer's digest covers it.
    assert set(data["passkey"]) == set(passkey.ASSERTION_FIELDS)
    assert signer["signature_sha256"] == passkey.digest_json({"pair": data["signature"], "passkey": data["passkey"]})
    kinds = [e["kind"] for e in audit.read("lab-001")]
    assert "passkey_policy" in kinds[: kinds.index("resume")]


def test_a_resume_assertion_for_one_halt_cannot_lift_the_next(tmp_path, home, keys, owner, monkeypatch, capsys):
    path = enrolled(tmp_path, keys, owner)
    made = []

    def keep(method):
        def sign(document, approvers, summary):
            made.append(owner.signer()(document, approvers, summary))
            return made[-1]

        return sign

    audit.halt("lab-001", "drill", "tester")
    monkeypatch.setattr(authenticator, "signer", keep)
    assert cli.main(resume_args(path, keys)) == 0
    # The second halt gets the first one's assertion back: it was made over a statement naming the first halt.
    audit.halt("lab-001", "drill again", "tester")
    monkeypatch.setattr(authenticator, "signer", lambda method: lambda document, approvers, summary: made[0])
    assert cli.main(resume_args(path, keys)) == 2
    assert "challenge does not match" in capsys.readouterr().err
    assert audit.halted("lab-001") and len(resumes()) == 1

    # A halt that lands while the passkey is being touched is a newer halt than the one the statement names.
    def halt_meanwhile(method):
        def sign(document, approvers, summary):
            audit.halt("lab-001", "a third halt", "tester")
            return owner.signer()(document, approvers, summary)

        return sign

    monkeypatch.setattr(authenticator, "signer", halt_meanwhile)
    assert cli.main(resume_args(path, keys)) == 2
    assert "landed while this resume was signed" in capsys.readouterr().err
    assert audit.halted("lab-001") and len(resumes()) == 1


def test_a_scope_that_allows_the_key_file_resumes_with_it_and_says_so(tmp_path, home, keys, owner, monkeypatch, capsys):
    path = enrolled(tmp_path, keys, owner, approval_signers=["webauthn", "pair"])
    audit.halt("lab-001", "drill", "tester")
    monkeypatch.setattr(authenticator, "signer", no_authenticator)
    assert cli.main(resume_args(path, keys, "--no-passkey")) == 0
    assert "signed with the key file" in capsys.readouterr().out
    assert not audit.halted("lab-001")
    (entry,) = resumes()
    assert entry["data"]["signer"]["kind"] == "pair" and len(entry["data"]["signer"]["signature_sha256"]) == 64


# --- lifting a pause ------------------------------------------------------


def acknowledge_args(path, keys, *extra):
    return ["audit", "acknowledge", "lab-001", "--run-id", "r1", "--scope", str(path), "--key", str(keys[0]), "--pub", str(keys[1]), *extra]


def acknowledgements():
    return [e for e in audit.read("lab-001") if e["kind"] == audit.ACKNOWLEDGED]


def pause_r1():
    return audit.append("lab-001", "injection_suspected", {"run_ids": ["r1"], "threshold": 3, "refusals": []})


def test_an_acknowledgement_with_pinned_approvers_and_only_the_key_file_is_refused(tmp_path, home, keys, owner, monkeypatch, capsys):
    # Failed before its fix: a copied key file alone lifted an injection pause even when the scope pins
    # passkey approvers, though it could no longer lift a halt.
    path = enrolled(tmp_path, keys, owner)
    pause_r1()
    monkeypatch.setattr(authenticator, "signer", no_authenticator)
    assert cli.main(acknowledge_args(path, keys)) == 2
    assert "no authenticator answered" in capsys.readouterr().err
    assert cli.main(acknowledge_args(path, keys, "--no-passkey")) == 2
    assert "does not accept the key file alone" in capsys.readouterr().err
    with pytest.raises(audit.AuditError, match="needs a passkey signature from a listed approver to lift a pause"):
        audit.acknowledge("lab-001", "r1", "operator-1", keys[0], keys[1], verified_scope=scope.verify(path, keys[1]))
    assert audit.paused(audit.entries("lab-001"), "r1", keys[1]) is not None and acknowledgements() == []


def test_an_acknowledgement_signed_by_a_listed_passkey_names_its_signer(tmp_path, home, keys, soft, capsys):
    path = enrolled(tmp_path, keys, soft)
    pause = pause_r1()
    assert cli.main(acknowledge_args(path, keys)) == 0
    assert f"acknowledged the pause of run r1 at audit chain entry {pause['seq']}, signed with passkey laptop" in capsys.readouterr().out
    assert audit.paused(audit.entries("lab-001"), "r1", keys[1]) is None
    (entry,) = acknowledgements()
    data = entry["data"]
    assert data["pause_entry"] == {"seq": pause["seq"], "hash": pause["hash"]}
    signer = data["signer"]
    assert signer["kind"] == "webauthn" and signer["credential_id"] == scope.load(path)["approvers"][0]["credential_id"]
    assert signer["name"] == "laptop" and len(signer["signature_sha256"]) == 64
    # The assertion is kept whole, since every reader checks it again, and the signer's digest covers it.
    assert set(data["passkey"]) == set(passkey.ASSERTION_FIELDS)
    assert signer["signature_sha256"] == passkey.digest_json({"pair": data["signature"], "passkey": data["passkey"]})
    kinds = [e["kind"] for e in audit.read("lab-001")]
    assert "passkey_policy" in kinds[: kinds.index(audit.ACKNOWLEDGED)]


def test_an_acknowledgement_assertion_for_one_pause_cannot_lift_another(tmp_path, home, keys, owner, monkeypatch):
    # The clock is held still, so the statements differ only in the run id and the pause entry they name.
    monkeypatch.setattr(audit, "_now", lambda: "2026-10-26T00:00:00.000000Z")
    verified = scope.verify(enrolled(tmp_path, keys, owner), keys[1])
    audit.append("lab-001", "injection_suspected", {"run_ids": ["r1", "r2"], "threshold": 3, "refusals": []})
    made = []

    def keep(document, approvers, summary):
        made.append(owner.signer()(document, approvers, summary))
        return made[-1]

    audit.acknowledge("lab-001", "r1", "operator-1", keys[0], keys[1], verified_scope=verified, passkey_signer=keep)
    assert audit.paused(audit.entries("lab-001"), "r1", keys[1]) is None

    def replay(document, approvers, summary):
        return made[0]

    # Another run id under the same pause gets the first assertion back: it was made over a statement naming r1.
    with pytest.raises(audit.AuditError, match="challenge does not match"):
        audit.acknowledge("lab-001", "r2", "operator-1", keys[0], keys[1], verified_scope=verified, passkey_signer=replay)
    # So does a newer pause of the same run id: the statement names the pause it answers.
    pause_r1()
    with pytest.raises(audit.AuditError, match="challenge does not match"):
        audit.acknowledge("lab-001", "r1", "operator-1", keys[0], keys[1], verified_scope=verified, passkey_signer=replay)
    assert audit.paused(audit.entries("lab-001"), "r1", keys[1]) is not None
    assert audit.paused(audit.entries("lab-001"), "r2", keys[1]) is not None
    assert len(acknowledgements()) == 1


def test_an_acknowledgement_counter_that_did_not_go_up_is_warned_in_the_chain_and_on_stderr(tmp_path, home, keys, soft, capsys):
    path = enrolled(tmp_path, keys, soft)
    pause_r1()
    assert cli.main(acknowledge_args(path, keys)) == 0
    pause_r1()
    soft.counter -= 1
    capsys.readouterr()
    assert cli.main(acknowledge_args(path, keys)) == 0
    out, err = capsys.readouterr()
    assert "warning: passkey 'laptop' counter" in err and "did not increase" in err and "warning" not in out
    first, second = [e["data"]["signer"] for e in acknowledgements()]
    assert "counter_warning" not in first and "did not increase" in second["counter_warning"]


def test_a_scope_that_allows_the_key_file_acknowledges_with_it_and_says_so(tmp_path, home, keys, owner, monkeypatch, capsys):
    path = enrolled(tmp_path, keys, owner, approval_signers=["webauthn", "pair"])
    pause_r1()
    monkeypatch.setattr(authenticator, "signer", no_authenticator)
    assert cli.main(acknowledge_args(path, keys, "--no-passkey")) == 0
    assert "signed with the key file" in capsys.readouterr().out
    chain, verified = audit.entries("lab-001"), scope.verify(path, keys[1])
    assert audit.paused(chain, "r1", keys[1], verified_scope=verified) is None
    # A reader with no scope in hand goes by the pinned approvers, and so takes no key file alone.
    assert audit.paused(chain, "r1", keys[1]) is not None
    (entry,) = acknowledgements()
    assert "passkey" not in entry["data"]
    assert entry["data"]["signer"]["kind"] == "pair" and len(entry["data"]["signer"]["signature_sha256"]) == 64


def _by_hand(keys, kind, statement, data):
    """An entry as whoever holds the key file and can append to the chain writes it, with any word for its signer."""
    said = json.dumps({"engagement": "lab-001", "operator": "operator-1", "time": "2026-12-31T00:00:00Z", **statement}, sort_keys=True).encode()
    purpose = {audit.ACKNOWLEDGED: "acknowledge", audit.HOLD_RELEASED: "release_hold", "resume": "resume"}[kind]
    document, _ = audit.sign_statement(purpose, said, keys[0], keys[1], chain=audit.entries("lab-001"))
    return audit.append_signed("lab-001", kind, {"operator": "operator-1", "statement": said.decode(), "signature": document, **data}, "operator-1", keys[0], keys[1])


SAYS = [{"signer": {"kind": "pair"}}, {"signer": {"kind": "webauthn", "name": "laptop", "signature_sha256": "0" * 64}},
        {"signer": {"kind": "webauthn"}, "passkey": {"credential_id": "x", "authenticator_data": "", "client_data_json": "", "signature": ""}},
        {"signer": {"kind": "webauthn"}, "passkey": "yes"}]


@pytest.mark.parametrize("says", SAYS, ids=["key-file", "a-passkeys-word", "a-made-up-answer", "no-answer"])
def test_an_acknowledgement_the_key_file_alone_wrote_into_the_chain_lifts_no_pause(tmp_path, home, keys, owner, says):
    """The commands asked for the passkey, and the readers of the log never did: an entry from before the answer was kept reads so too,
    and the pause is acknowledged once more."""
    verified = scope.verify(enrolled(tmp_path, keys, owner), keys[1])
    pause = pause_r1()
    named = {"seq": pause["seq"], "hash": pause["hash"]}
    _by_hand(keys, audit.ACKNOWLEDGED, {"run_id": "r1", "acknowledge": "pause", "pause_entry": named}, {"run_id": "r1", "pause_entry": named, **says})
    for given in ({"verified_scope": verified}, {}):
        assert audit.paused(audit.entries("lab-001"), "r1", keys[1], **given) == pause
        assert campaign.unanswered(audit.entries("lab-001"), keys[1], **given) == [pause]
    assert run.pause_refusal("lab-001", "r1", keys[1], verified)[1] is True
    audit.acknowledge("lab-001", "r1", "operator-1", keys[0], keys[1], verified_scope=verified, passkey_signer=owner.signer())
    for given in ({"verified_scope": verified}, {}):
        assert audit.paused(audit.entries("lab-001"), "r1", keys[1], **given) is None and campaign.unanswered(audit.entries("lab-001"), keys[1], **given) == []
    assert run.pause_refusal("lab-001", "r1", keys[1], verified) is None


@pytest.mark.parametrize("says", SAYS, ids=["key-file", "a-passkeys-word", "a-made-up-answer", "no-answer"])
def test_a_release_the_key_file_alone_wrote_into_the_chain_lifts_no_legal_hold(tmp_path, home, keys, owner, says):
    verified = scope.verify(enrolled(tmp_path, keys, owner), keys[1])
    pause = pause_r1()
    named = {"seq": pause["seq"], "hash": pause["hash"]}
    held = {"hold_entry": named, "through": named}
    _by_hand(keys, audit.HOLD_RELEASED, {"release": "legal_hold", "reason": "x", **held}, {"reason": "x", "held": 1, **held, **says})
    for given in ({"verified_scope": verified}, {}):
        assert audit.legal_hold(audit.entries("lab-001"), keys[1], **given) == pause
    audit.release_hold("lab-001", "operator-1", keys[0], keys[1], reason="settled", verified_scope=verified, passkey_signer=owner.signer())
    for given in ({"verified_scope": verified}, {}):
        assert audit.legal_hold(audit.entries("lab-001"), keys[1], **given) is None


def test_an_old_release_with_no_passkeys_answer_bars_no_key_upgrade(tmp_path, home, keys, owner, monkeypatch):
    """`knight scope keygen --upgrade` reads the chain as the Knight that wrote it did. That one kept no answer, so an upgrade that asked for it could
    never be made; once the keys are upgraded the hold stands again and is released with the passkey."""
    scope.verify(enrolled(tmp_path, keys, owner), keys[1])
    pause = pause_r1()
    named = {"seq": pause["seq"], "hash": pause["hash"]}
    held = {"hold_entry": named, "through": named}
    _by_hand(keys, audit.HOLD_RELEASED, {"release": "legal_hold", "reason": "x", **held}, {"reason": "x", "held": 1, **held, "signer": {"kind": "ed25519"}})
    chain, pair = audit.entries("lab-001"), scope.public_pair(keys[1])
    # The signature's own form is not the matter here: the entry is taken as one its time's Knight signed.
    monkeypatch.setattr(audit, "statement_signed", lambda *args: True)
    assert audit.hold_under(chain, pair) is None and audit.legal_hold(chain, keys[1]) == pause


def _halt_only_the_chain_shows():
    """A halt whose file is gone, as whoever can write Knight's folder can take it away: the chain alone says that nothing may start."""
    audit.halt("lab-001", "the client said stop", "tester")
    audit.halt_path("lab-001").unlink()
    halt = [e for e in audit.entries("lab-001") if e["kind"] == "halt"][-1]
    return {"seq": halt["seq"], "hash": halt["hash"]}


def _starts(key, verified):
    """Why no call starts, as each road asks it: as a call begins in either lane, and under the chain's lock at its commit."""
    chain = audit.entries("lab-001")
    begins = run.pause_refusal("lab-001", "r1", key, verified)
    call = {"engagement": "lab-001", "run_id": "r1", "lane": "scout", "tool": "nmap", "target": "juice-shop.lab.test"}
    commits = commit.check(chain, call, nonce=None, ref=None, verified_scope=verified, expect_entry=None, **({"public_key": key} if "public_key" in commit.check.__kwdefaults__ else {})).reason
    looks = osint._start_refusal("lab-001", chain, None, [], [], *([key, verified] if "public_key" in osint._start_refusal.__annotations__ else []))
    return [begins and begins[0], commits, looks]


@pytest.mark.parametrize("says", SAYS, ids=["key-file", "a-passkeys-word", "a-made-up-answer", "no-answer"])
def test_a_resume_the_key_file_alone_wrote_into_the_chain_lifts_no_halt(tmp_path, home, keys, owner, says):
    """knight resume asked for the passkey, and every start took any entry of its kind for the answer: with the key file, the halt file taken away and a
    line in the chain, calls went on after the client's stop. What `knight resume` writes keeps the passkey's answer, and every start reads it."""
    verified = scope.verify(enrolled(tmp_path, keys, owner), keys[1])
    halt = _halt_only_the_chain_shows()
    _by_hand(keys, "resume", {"resume": True, "halt_entry": halt}, {"halt_entry": halt, **says})
    for why in _starts(keys[1], verified):
        assert why is not None and f"audit chain entry {halt['seq']} is a halt no resume has lifted" in why and "does not count" in why, why
    audit.resume("lab-001", "operator-1", keys[0], keys[1], verified_scope=verified, passkey_signer=owner.signer())
    assert _starts(keys[1], verified) == [None, None, None]
    assert set(audit.entries("lab-001")[-1]["data"]["passkey"]) == set(passkey.ASSERTION_FIELDS)


@pytest.mark.parametrize("what", ["no-signature", "another-halt", "another-kind", "another-key", "signed"])
def test_a_resume_lifts_the_halt_it_was_signed_for_and_no_other(tmp_path, home, keys, what):
    """Where the key file alone may sign, it has to: an entry of the kind with no signature, one signed for an older halt, for another
    purpose or by another key lifts nothing."""
    path = tmp_path / "scope.yaml"
    path.write_text(EXAMPLE.read_text())
    scope.sign(path, keys[0])
    verified = scope.verify(path, keys[1])
    first, halt = _halt_only_the_chain_shows(), _halt_only_the_chain_shows()
    named = first if what == "another-halt" else halt
    said = {"resume": True, "halt_entry": named}
    if what == "no-signature":
        audit.append("lab-001", "resume", {"operator": "operator-1", "halt_entry": named})
    elif what == "another-kind":
        # A true signature of the same key, made for another purpose and moved here.
        made = _by_hand(keys, audit.ACKNOWLEDGED, said, {"run_id": "r1"})
        audit.append("lab-001", "resume", {**made["data"], "halt_entry": named})
    else:
        _by_hand(keys, "resume", said, {"halt_entry": named, "signer": {"kind": "pair"}})
    key = keys[1]
    if what == "another-key":
        key = tmp_path / "other.pub"
        scope.generate_key(tmp_path / "other.key", key)
    if what == "signed":
        assert _starts(key, verified) == [None, None, None]
    else:
        assert all(why is not None and f"entry {halt['seq']} is a halt no resume has lifted" in why for why in _starts(key, verified))


def test_an_acknowledgement_lapses_when_its_passkey_leaves_the_scope_and_one_answer_serves_no_other_statement(tmp_path, home, keys, owner):
    path = enrolled(tmp_path, keys, owner)
    verified = scope.verify(path, keys[1])
    pause_r1()
    entry = audit.acknowledge("lab-001", "r1", "operator-1", keys[0], keys[1], verified_scope=verified, passkey_signer=owner.signer())
    another = {**verified, "approvers": [SoftAuthenticator().approver("desk")]}
    chain = audit.entries("lab-001")
    assert audit.paused(chain, "r1", keys[1], verified_scope=verified) is None
    assert audit.paused(chain, "r1", keys[1], verified_scope=another) is not None
    # The true answer of the first pause beside a statement for a second one.
    second = pause_r1()
    named = {"seq": second["seq"], "hash": second["hash"]}
    _by_hand(keys, audit.ACKNOWLEDGED, {"run_id": "r1", "acknowledge": "pause", "pause_entry": named},
             {"run_id": "r1", "pause_entry": named, "signer": entry["data"]["signer"], "passkey": entry["data"]["passkey"]})
    assert audit.paused(audit.entries("lab-001"), "r1", keys[1], verified_scope=verified) == second


def test_where_no_passkey_is_asked_for_an_older_acknowledgement_counts_as_before(tmp_path, home, keys):
    path = tmp_path / "scope.yaml"
    path.write_text(EXAMPLE.read_text())
    scope.sign(path, keys[0])
    pause = pause_r1()
    named = {"seq": pause["seq"], "hash": pause["hash"]}
    _by_hand(keys, audit.ACKNOWLEDGED, {"run_id": "r1", "acknowledge": "pause", "pause_entry": named}, {"run_id": "r1", "pause_entry": named, "signer": {"kind": "pair"}})
    for given in ({"verified_scope": scope.verify(path, keys[1])}, {}):
        assert audit.paused(audit.entries("lab-001"), "r1", keys[1], **given) is None


def test_a_screen_judges_no_answer_where_nothing_here_says_whether_it_needs_a_passkey(tmp_path, home, keys):
    """knight campaign watch with the public key alone took an answer of the key file's for one that counts, on a chain of a passkey engagement
    read where no pin is kept."""
    said = []
    assert audit.judging_key([], "lab-001", keys[1], None) == keys[1] and audit.judging_key([], "lab-001", None, None) is None
    for kind, judged in (("passkey_policy", False), ("passkey_pin_moved", False), ("passkey_pin_dropped", True), ("passkey_policy_changed", True), ("passkey_pin_moved", False)):
        said.append({"kind": kind})
        assert (audit.judging_key(said, "lab-001", keys[1], None) == keys[1]) is judged, kind
        # With the scope in hand it says what each answer needs.
        assert audit.judging_key(said, "lab-001", keys[1], {"engagement": "lab-001"}) == keys[1]
    passkey.write_pin("lab-001", [{"name": "laptop", "credential_id": "x", "public_key": "", "alg": -7, "rp_id": "localhost", "synced": False}])
    assert audit.judging_key(said, "lab-001", keys[1], None) == keys[1]


def test_every_reader_of_an_answer_is_handed_the_scope_in_force():
    """A reader that forgets it falls back to the pin, which takes no key file alone where the scope would: too strict, and never unseen."""
    import ast

    src, asks = Path(audit.__file__).parent, {"paused", "legal_hold", "unanswered_crash", "unanswered", "refusals", "counted_refusals", "answered", "pause_refusal", "pause_check", "standing", "halt_stands"}
    defined = {"audit": {"paused", "legal_hold", "standing", "halt_stands"}, "control": {"unanswered_crash"}, "run": {"pause_refusal", "pause_check"},
               "campaign": {"unanswered", "refusals", "counted_refusals", "answered"}}
    bare = []
    for path in sorted(src.glob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            name = getattr(node.func, "attr", getattr(node.func, "id", "")) if isinstance(node, ast.Call) else ""
            of = getattr(getattr(node.func, "value", None), "id", path.stem) if isinstance(node, ast.Call) else ""
            if name in asks and (of in ("audit", "control", "campaign", "run") and (isinstance(node.func, ast.Attribute) or name in defined.get(path.stem, ()))) and not any(
                    k.arg == "verified_scope" for k in node.keywords) and not any(isinstance(a, ast.Name) and a.id in ("verified_scope", "sc") for a in node.args):
                bare.append(f"{path.stem} {ast.unparse(node)}")
    # The first asks only whether the entry is a pause of that run id; the second and the last count no answer at all, with no key.
    assert bare == ["campaign audit.paused([pause], run_id, None)", "datastatus audit.legal_hold(entries, None)",
                    "modelpipe audit.halt_stands(engagement, entries, None, None)"], bare


def test_every_call_that_may_hand_a_reader_of_an_answer_no_scope_is_named_here():
    """With no scope the pin says whether the key file alone is enough, and a lost pin says that it is. So each call of a reader whose scope is not a
    parameter typed as a plain mapping of its own function stands in this list: one typed with None, a local, an attribute, a value written there or none at
    all. A new one fails until it is read and named. What the list cannot say is why each is right; the words beside them do."""
    import ast

    readers = {"audit": {"paused", "legal_hold", "standing", "halt_stands", "touched"}, "campaign": {"unanswered", "refusals", "counted_refusals", "answered"},
               "control": {"unanswered_crash"}, "run": {"pause_refusal", "pause_check"}, "commit": {"check", "last_moment"}, "consult": {"ended"}, "osint": {"_start_refusal"}}
    found = set()

    def walk(node, params, where, module):
        for child in ast.iter_child_nodes(node):
            inner, at = params, where
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                args = [*child.args.posonlyargs, *child.args.args, *child.args.kwonlyargs]
                inner = {**params, **{a.arg: ast.unparse(a.annotation) if a.annotation is not None else "" for a in args}}
            if not isinstance(child, ast.Lambda) and hasattr(child, "name") and isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                at = f"{where}.{child.name}"
            if isinstance(child, ast.Call):
                of = getattr(getattr(child.func, "value", None), "id", "") if isinstance(child.func, ast.Attribute) else module
                name = getattr(child.func, "attr", getattr(child.func, "id", ""))
                scopes = [k.value for k in child.keywords if k.arg == "verified_scope"] + [a for a in child.args if isinstance(a, ast.Name) and a.id in ("verified_scope", "sc")]
                if name in readers.get(of, ()) and not any(isinstance(s, ast.Name) and params.get(s.id) == "dict[str, Any]" for s in scopes):
                    found.add(f"{at} {name}")
            walk(child, inner, at, module)

    for path in sorted(Path(audit.__file__).parent.rglob("*.py")):
        walk(ast.parse(path.read_text(encoding="utf-8")), {}, path.stem, path.stem)
    assert found == {
        # The readers themselves, which pass on what they were given.
        "audit.halt_stands standing", "audit._lifts touched", "audit._acknowledges touched", "audit._release_through touched", "control._answers touched",
        # What the campaign counts for its page, and the loop, whose scope is the one it verified as it began.
        "campaign.answered paused", "campaign.unanswered paused", "campaign.refusals counted_refusals", "campaign.counted_refusals answered",
        "campaign.counted_refusals paused", "campaign.Supervisor.injected unanswered", "campaign.Supervisor.injected refusals", "campaign.Supervisor.owed_pause counted_refusals",
        # A continue with no scope has no key either, and with no key nothing counts. So it is for the next two, which are given none on purpose.
        "control.Control.proceed unanswered_crash", "datastatus._state legal_hold", "modelpipe.Pipe.__init__ halt_stands",
        # The run loop's commit, whose local is its own copy of the scope it was given, which its type says it always is.
        "run._execute check", "run._execute.commit_call.checked check",
        # The watch screen, which shows and starts nothing, and which audit.judging_key keeps the key from where nobody can say.
        "screen.view unanswered"}, found


@needs_opa
def test_one_touch_approves_a_whole_plan(tmp_path, home, keys, soft, capsys, docker):
    path = enrolled(tmp_path, keys, soft)
    calls_file = tmp_path / "calls.json"
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1]), "--calls-out", str(calls_file), "--run-id", "r9", "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    # The file knight plan sealed, which the plan's record in the chain names.
    plan_file = records.plans_dir("lab-001") / decision.plan_entry(audit.read("lab-001"), doc["sha256"])["data"]["file"]
    out = tmp_path / "batch.json"
    base = ["approve", "--scope", str(path), "--key", str(keys[0]), "--pub", str(keys[1]), "--plan", str(plan_file), "--run-id", "r9", "--out", str(out)]
    assert cli.main([*base, "--no-passkey"]) == 2
    assert "does not accept the key file alone" in capsys.readouterr().err
    touches = soft.counter
    assert cli.main(base) == 0
    assert soft.counter == touches + 1
    signed = json.loads(out.read_text())
    assert "passkey" in signed and len(signed["items"]) == len(doc["candidates"])
    assert cli.main(["run", "--scope", str(path), "--pub", str(keys[1]), "--calls", str(calls_file), "--batch", str(out)]) == 0
    spent = [e["data"]["signer"] for e in approval.spends(audit.read("lab-001"))]
    assert spent and all(s["kind"] == "webauthn" for s in spent)


@needs_opa
def test_a_batch_without_its_passkey_is_refused(tmp_path, home, keys, soft, capsys, docker):
    path = enrolled(tmp_path, keys, soft)
    calls_file = tmp_path / "calls.json"
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1]), "--calls-out", str(calls_file), "--run-id", "r9", "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    verified = scope.verify(path, keys[1])
    with pytest.raises(batch.BatchError, match="needs a passkey signature"):
        batch.sign(doc, verified, keys[1], keys[0], "r9")
    signed = batch.sign(doc, verified, keys[1], keys[0], "r9", passkey_signer=soft.signer())
    bare = {k: v for k, v in signed.items() if k != "passkey"}
    calls = json.loads(calls_file.read_text())
    result = run.execute(dict(calls[0]), verified, keys[1], batch_doc=bare)
    assert result.status == "refused" and "batch passkey" in result.reasons[0]
    assert "rank 1 scout/naabu on juice-shop.lab.test" in batch.summary(signed)


@needs_opa
def test_a_batch_with_the_key_file_alone_when_allowed(tmp_path, home, keys, soft, capsys, docker):
    path = enrolled(tmp_path, keys, soft, approval_signers=["webauthn", "pair"])
    calls_file = tmp_path / "calls.json"
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1]), "--calls-out", str(calls_file), "--run-id", "r9", "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    verified = scope.verify(path, keys[1])
    signed = batch.sign(doc, verified, keys[1], keys[0], "r9")
    assert "passkey" not in signed
    expanded = batch.expand(signed, dict(json.loads(calls_file.read_text())[0], args_sha256=signed["items"][0]["args_sha256"], exec_sha256=signed["items"][0]["exec_sha256"]), {"sha256": doc["sha256"], "rank": 1}, "operator-1", keys[1], verified)
    assert expanded["signer"]["kind"] == "pair"


# --- doctor --------------------------------------------------------------------------


def test_doctor_mentions_passkeys(tmp_path, keys, owner):
    assert "nothing about you leaves this machine" in doctor.passkeys().detail
    passkey.home().mkdir(parents=True, exist_ok=True)
    (passkey.home() / "knight.toml").write_text('mode = "team"\n[passkeys]\nrequired = true\n')
    assert doctor.passkeys().status == doctor.WARN
    scope.verify(enrolled(tmp_path, keys, owner), keys[1])
    assert doctor.passkeys().detail.startswith("1 engagement(s) pin passkey approvers (team mode)")
    (passkey.home() / "knight.toml").write_text("mode = 5")
    assert doctor.passkeys().status == doctor.FAIL


@needs_opa
def test_gate_check_holds_approvals_to_the_scope_approvers(tmp_path, keys, soft, capsys):
    path = enrolled(tmp_path, keys, soft)
    call_file = tmp_path / "call.json"
    call_file.write_text(json.dumps(CALL))
    plain = tmp_path / "plain-approval.json"
    plain.write_text(json.dumps(approval.sign(dict(CALL), "operator-1", keys[0])))
    assert cli.main(["gate", "check", "--scope", str(path), "--pub", str(keys[1]), "--call", str(call_file), "--approval", str(plain)]) == 2
    assert "needs a passkey signature" in capsys.readouterr().err


# --- More cases -----------------------------------------------------------------------


def resign_key_file(path, keys):
    pairfix.sign_scope_file(path, keys[0])


def test_an_older_passkey_signed_scope_put_back_is_refused(tmp_path, keys, owner):
    path = enrolled(tmp_path, keys, owner, approval_signers=["webauthn", "pair"], targets=["juice-shop.lab.test", "wide.lab.test"])
    old = {f: f.read_bytes() for f in (path, scope.signature_path(path), scope.passkey_path(path))}
    edit(path, lambda s: s.update(approval_signers=["webauthn"], targets=["juice-shop.lab.test"]))
    scope.sign(path, keys[0], owner.signer())
    tightened = scope.verify(path, keys[1])
    plain = approval.sign(dict(CALL), "operator-1", keys[0])
    with pytest.raises(approval.ApprovalError, match="needs a passkey signature"):
        approval.verify(plain, CALL, "operator-1", keys[1], tightened)
    # Someone with the key file and write access puts the older, wider, key-file-friendly scope back.
    for f, data in old.items():
        f.write_bytes(data)
    with pytest.raises(scope.ScopeError, match="not the latest scope"):
        scope.verify(path, keys[1])


def test_engagement_ids_that_differ_only_by_case_are_refused(tmp_path, keys, owner):
    path = enrolled(tmp_path, keys, owner)
    scope.verify(path, keys[1])
    twin = tmp_path / "twin.yaml"
    doc = yaml.safe_load(EXAMPLE.read_text())
    doc["scope"]["engagement"] = "LAB-001"
    twin.write_text(yaml.safe_dump(doc))
    # Signing goes by the pin, which is keyed without case, so it already asks for the pinned passkey.
    with pytest.raises(scope.ScopeError, match="changes the pinned approvers"):
        scope.sign(twin, keys[0])
    resign_key_file(twin, keys)
    with pytest.raises(scope.ScopeError, match="differs only by case"):
        scope.verify(twin, keys[1])
    with pytest.raises(audit.AuditError, match="differs only by case"):
        audit.append("LAB-001", "note", {})
    with pytest.raises(audit.AuditError, match="differs only by case"):
        audit.halt_path("LAB-001")


def test_a_fresh_engagement_beside_pinned_ones_is_warned_and_recorded_once(tmp_path, keys, owner, capsys):
    scope.verify(enrolled(tmp_path, keys, owner), keys[1])
    swap = tmp_path / "swap.yaml"
    doc = yaml.safe_load(EXAMPLE.read_text())
    doc["scope"]["engagement"] = "lab-001b"
    swap.write_text(yaml.safe_dump(doc))
    scope.sign(swap, keys[0])
    scope.verify(swap, keys[1])
    scope.verify(swap, keys[1])
    err = capsys.readouterr().err
    # Said once, when it is recorded, never on every verify after.
    assert err.count("engagement lab-001b starts without the passkey pin that lab-001 on this machine have") == 1
    # The chain holds how many there are and never which.
    assert [(e["kind"], e["data"]) for e in audit.read("lab-001b")] == [("passkey_fresh_engagement", {"pinned_elsewhere_count": 1})]


def test_enterprise_holds_a_new_engagement_to_the_administrators_approvers(tmp_path, keys, owner, monkeypatch):
    folder = tmp_path / "etc-knight"
    folder.mkdir(mode=0o755)
    admin = folder / "knight.toml"
    monkeypatch.setattr(passkey, "admin_path", lambda: admin)
    monkeypatch.setattr(passkey, "ROOT_UID", __import__("os").getuid())
    admin.write_text(f'mode = "enterprise"\n[passkeys]\napprovers = ["{passkey.b64url(owner.credential_id)}"]\n')
    scope.verify(enrolled(tmp_path, keys, owner), keys[1])
    thief = SoftAuthenticator()
    other = tmp_path / "other"
    other.mkdir()
    with pytest.raises(scope.ScopeError, match="not on the administrator's approver list"):
        enrolled(other, keys, thief, engagement="lab-002")
    # The operator's own file cannot switch enterprise off.
    passkey.home().mkdir(parents=True, exist_ok=True)
    (passkey.home() / "knight.toml").write_text('mode = "solo"\n')
    assert passkey.settings().mode == "enterprise"


def test_a_passkey_slipped_in_under_a_familiar_name_is_refused(tmp_path, keys, owner):
    path = enrolled(tmp_path, keys, owner)
    thief = SoftAuthenticator()
    scope.add_approver(path, thief.approver("laptop"))
    with pytest.raises(scope.ScopeError, match="share a name"):
        scope.sign(path, keys[0], owner.signer(), change_approvers=True)


def test_an_approver_change_is_named_and_needs_the_flag(tmp_path, keys, owner):
    path = enrolled(tmp_path, keys, owner)
    thief = SoftAuthenticator()
    scope.add_approver(path, thief.approver("desk"))
    shown = []

    def touch(document, approvers, summary):
        shown.append(summary)
        return owner.assertion(document)

    with pytest.raises(scope.ScopeError, match=f"adds 'desk' \\('{passkey.b64url(thief.credential_id)[:12]}'\\)"):
        scope.sign(path, keys[0], touch)
    assert shown == []
    scope.sign(path, keys[0], touch, change_approvers=True)
    assert f"APPROVER CHANGE: adds 'desk' ('{passkey.b64url(thief.credential_id)[:12]}'); removes none" in shown[0]


def answered(auth, *kinds):
    """Answers on findings as the chain records them of the passkey `auth`, or of the key file alone with None."""
    from knight import audit

    signer = {"kind": "pair"} if auth is None else {"kind": "webauthn", "credential_id": passkey.b64url(auth.credential_id)}
    for kind in kinds:
        audit.append("lab-001", kind, {"finding": "F-" + "1" * 24, "signer": signer})


def lapses(path, keys, by):
    """The parts of the signing summary that say whose answers lapse, for a change `by` signs."""
    shown = []
    scope.sign(path, keys[0], lambda document, _approvers, summary: (shown.append(summary), by.assertion(document))[1], change_approvers=True)
    return [part for part in shown[0].split(scope.SEPARATOR) if part.startswith("LAPSES")]


def test_a_scope_that_takes_an_approver_off_says_how_many_of_their_answers_lapse(tmp_path, keys, owner):
    """The default. Failed before: the signer read that a passkey goes and nothing of the findings that lose their answer."""
    path = enrolled(tmp_path, keys, owner)
    desk = SoftAuthenticator()
    scope.add_approver(path, desk.approver("desk"))
    answered(owner, "finding_confirmed", "finding_confirmed", "finding_rejected")
    answered(desk, "finding_rejected")
    # Nobody goes, so nothing lapses.
    assert lapses(path, keys, owner) == []
    edit(path, lambda s: s.update(approvers=[a for a in s["approvers"] if a["name"] == "desk"]))
    assert lapses(path, keys, desk) == [f"LAPSES: 2 yes and 1 no on findings by 'laptop' ('{passkey.b64url(owner.credential_id)[:12]}'), "
                                        "which count no more under this scope until said again"]
    # It is said once, by the signature that does it.
    assert lapses(path, keys, desk) == []


def test_a_passkey_that_answered_nothing_goes_with_no_word_on_answers(tmp_path, keys, owner):
    path = enrolled(tmp_path, keys, owner)
    desk = SoftAuthenticator()
    scope.add_approver(path, desk.approver("desk"))
    assert lapses(path, keys, owner) == []
    answered(desk, "finding_confirmed")
    edit(path, lambda s: s.update(approvers=[a for a in s["approvers"] if a["name"] == "desk"]))
    assert lapses(path, keys, desk) == []


@pytest.mark.parametrize("signers, said", [(None, 1), (["webauthn", "pair"], 0)], ids=["the passkey takes its place", "the key file still counts"])
def test_the_first_passkey_ends_the_key_files_own_answers_and_the_summary_says_so(tmp_path, keys, owner, signers, said):
    """Failed before: every yes and no of an engagement's first weeks lapsed the day a passkey was enrolled, and nothing said so."""
    answered(None, "finding_confirmed", "finding_rejected")
    path = tmp_path / "scope.yaml"
    shutil.copy(EXAMPLE, path)
    scope.add_approver(path, owner.approver("laptop"))
    if signers is not None:
        edit(path, lambda s: s.update(approval_signers=signers))
    want = ["LAPSES: 1 yes and 1 no on findings by the operator's key file alone, which count no more under this scope until said again"]
    assert lapses(path, keys, owner) == want * said


def test_a_chain_that_does_not_read_is_said_where_somebody_goes(tmp_path, keys, owner, monkeypatch):
    from knight import audit

    path = enrolled(tmp_path, keys, owner)
    desk = SoftAuthenticator()
    scope.add_approver(path, desk.approver("desk"))

    def torn(_engagement):
        raise audit.AuditError("entry 1 does not verify")

    with monkeypatch.context() as broken:
        broken.setattr(audit, "entries", torn)
        assert lapses(path, keys, owner) == []
        edit(path, lambda s: s.update(approvers=[a for a in s["approvers"] if a["name"] == "desk"]))
        assert lapses(path, keys, desk) == ["LAPSES: the audit chain does not read, so nothing here says how many answers on findings lapse with this change"]


def test_an_authority_change_shows_in_the_summary(tmp_path, keys, owner):
    path = enrolled(tmp_path, keys, owner)
    seen = []
    scope.sign(path, keys[0], lambda d, a, s: (seen.append(s), owner.assertion(d))[1])
    edit(path, lambda s: s.update(approval_signers=["webauthn", "pair"]))
    scope.sign(path, keys[0], lambda d, a, s: (seen.append(s), owner.assertion(d))[1])
    assert seen[0] != seen[1] and "approval signers pair, webauthn" in seen[1]


def test_a_relaxed_setting_is_recorded_in_the_chain(tmp_path, keys, owner):
    path = enrolled(tmp_path, keys, owner)
    scope.verify(path, keys[1])
    passkey.home().mkdir(parents=True, exist_ok=True)
    (passkey.home() / "knight.toml").write_text('mode = "team"\n[passkeys]\nrequired = true\n')
    scope.verify(path, keys[1])
    (passkey.home() / "knight.toml").write_text('mode = "solo"\n')
    scope.verify(path, keys[1])
    records = [(e["kind"], e["data"]["settings"]["mode"]) for e in audit.read("lab-001") if e["kind"].startswith("passkey_policy")]
    assert records == [("passkey_policy", "solo"), ("passkey_policy_changed", "team"), ("passkey_policy_changed", "solo")]


def test_a_synced_passkey_called_device_bound_is_caught_at_approval(tmp_path, keys):
    synced = SoftAuthenticator(backup=True)
    path = tmp_path / "scope.yaml"
    shutil.copy(EXAMPLE, path)
    entry = {**synced.approver("phone"), "synced": False}
    scope.add_approver(path, entry)
    with pytest.raises(scope.ScopeError, match="recorded as device-bound"):
        scope.sign(path, keys[0], synced.signer())


def test_dropping_the_approvers_and_the_passkey_file_does_not_get_back_to_the_key_file(tmp_path, keys, owner):
    """Lesson K2, end to end: a pinned engagement's scope needs the pinned passkey even with no approvers listed."""
    path = enrolled(tmp_path, keys, owner)
    scope.verify(path, keys[1])
    edit(path, lambda s: s.pop("approvers"))
    resign_key_file(path, keys)
    scope.passkey_path(path).unlink()
    with pytest.raises(scope.ScopeError, match="carries no passkey signature"):
        scope.verify(path, keys[1])


@pytest.mark.parametrize(
    "toml, changes, why",
    [
        ('mode = "enterprise"\n', {"approval_signers": ["webauthn", "pair"]}, "does not accept key file approvals"),
        ("", {"require_attestation": True}, "attestation chained to a vendor root"),
        ("", {"approval_signers": ["pair"]}, "must include webauthn"),
    ],
)
def test_scope_verify_applies_the_passkey_rules(tmp_path, keys, owner, toml, changes, why):
    path = enrolled(tmp_path, keys, owner)
    if toml:
        (passkey.home() / "knight.toml").write_text(toml)
    edit(path, lambda s: s.update(changes))
    resign_key_file(path, keys)
    with pytest.raises(scope.ScopeError, match=why):
        scope.verify(path, keys[1])


def test_approver_add_asks_before_using_the_new_passkey(tmp_path, keys, soft, monkeypatch, capsys):
    path = tmp_path / "scope.yaml"
    shutil.copy(EXAMPLE, path)
    before = path.read_text()
    monkeypatch.setattr("builtins.input", lambda prompt: "n")
    assert cli.main(["approver", "add", str(path), "--key", str(keys[0]), "--name", "laptop"]) == 1
    assert "nothing was added" in capsys.readouterr().out
    assert path.read_text() == before and passkey.pinned("lab-001") is None

    def eof(prompt):
        raise EOFError

    monkeypatch.setattr("builtins.input", eof)
    assert cli.main(["approver", "add", str(path), "--key", str(keys[0]), "--name", "laptop"]) == 1
    monkeypatch.setattr("builtins.input", lambda prompt: "y")
    assert cli.main(["approver", "add", str(path), "--key", str(keys[0]), "--name", "laptop"]) == 0


def test_approver_add_puts_the_file_back_on_ctrl_c(tmp_path, keys, soft, monkeypatch):
    path = tmp_path / "scope.yaml"
    shutil.copy(EXAMPLE, path)
    scope.sign(path, keys[0])
    before = path.read_text()

    def interrupted(method):
        def sign(document, approvers, summary):
            raise KeyboardInterrupt
        return sign

    monkeypatch.setattr(authenticator, "signer", interrupted)
    with pytest.raises(KeyboardInterrupt):
        cli.main(["approver", "add", str(path), "--key", str(keys[0]), "--name", "x", "--yes"])
    assert path.read_text() == before
    scope.verify(path, keys[1])


def test_approver_add_says_when_comments_are_dropped(tmp_path, keys, owner, monkeypatch, capsys):
    path = enrolled(tmp_path, keys, owner)
    path.write_text("# a comment\n" + path.read_text())
    scope.sign(path, keys[0], owner.signer())
    second = SoftAuthenticator()
    monkeypatch.setattr(authenticator, "register", lambda method, name, challenge, device_bound=False, attestation=False, summary="": second.register(challenge))
    monkeypatch.setattr(authenticator, "signer", lambda method: owner.signer())
    assert cli.main(["approver", "add", str(path), "--key", str(keys[0]), "--name", "desk", "--yes"]) == 0
    assert "its comments were dropped" in capsys.readouterr().out
    assert {a["name"] for a in passkey.pinned("lab-001")["approvers"]} == {"laptop", "desk"}


def test_a_setting_changed_before_a_spend_is_recorded_with_it(tmp_path, home, keys, owner, docker, exploit_scan):
    verified = scope.verify(enrolled(tmp_path, keys, owner), keys[1])
    dry = run.execute(dict(SCAN), verified, keys[1], dry_run=True)
    signed = approval.sign(dry.call, "operator-1", keys[0], approvers=verified["approvers"], passkey_signer=owner.signer())
    (passkey.home() / "knight.toml").write_text('mode = "team"\n')
    assert run.execute(dict(SCAN), verified, keys[1], approval_doc=signed).status == "done"
    entries = audit.read("lab-001")
    kinds = [e["kind"] for e in entries]
    # The settings are recorded before the call's commit, the call_started entry that holds the spend.
    (spent,) = approval.spends(entries)
    assert spent["kind"] == "call_started" and kinds.index("passkey_policy_changed") < spent["seq"]


# --- And more -------------------------------------------------------------------------


def test_a_swapped_key_under_the_owners_credential_id_never_moves_the_pin(tmp_path, keys, owner):
    path = enrolled(tmp_path, keys, owner)
    scope.verify(path, keys[1])
    evil = SoftAuthenticator()
    evil.credential_id = owner.credential_id
    edit(path, lambda s: s["approvers"][0].update(public_key=passkey.b64url(evil.cose())))
    touched = []
    for flag in (False, True):
        with pytest.raises(scope.ScopeError, match="REPLACES KEY of 'laptop'"):
            scope.sign(path, keys[0], lambda d, a, s: touched.append(s) or owner.assertion(d), change_approvers=flag)
    assert touched == []
    assert passkey.pinned("lab-001")["approvers"][0]["public_key"] == passkey.b64url(owner.cose())


def test_a_new_engagement_pinned_by_signing_is_recorded(tmp_path, keys, owner, capsys):
    scope.verify(enrolled(tmp_path, keys, owner), keys[1])
    other = tmp_path / "other"
    other.mkdir()
    enrolled(other, keys, SoftAuthenticator(), engagement="lab-002")
    # The note first, then the pin the signing set.
    noted, moved = audit.read("lab-002")
    assert (noted["kind"], moved["kind"]) == ("passkey_fresh_engagement", "passkey_pin_moved")
    assert moved["data"]["first"] is True and len(moved["data"]["added"]) == 1 and moved["data"]["removed"] == []
    assert "engagement lab-002 starts without the passkey pin that lab-001" in capsys.readouterr().err


def test_relaxing_and_removing_the_approvers_together_is_recorded(tmp_path, keys, owner):
    passkey.home().mkdir(parents=True, exist_ok=True)
    toml = passkey.home() / "knight.toml"
    toml.write_text('mode = "enterprise"\n')
    path = enrolled(tmp_path, keys, owner)
    scope.verify(path, keys[1])
    toml.unlink()
    edit(path, lambda s: s.pop("approvers"))
    scope.sign(path, keys[0], owner.signer(), change_approvers=True)
    scope.verify(path, keys[1])
    kinds = [e["kind"] for e in audit.read("lab-001")]
    assert "passkey_pin_dropped" in kinds and kinds[-1] == "passkey_policy_changed"


def test_the_approver_being_removed_cannot_sign_its_removal(tmp_path, keys, owner):
    path = enrolled(tmp_path, keys, owner)
    second = SoftAuthenticator()
    scope.add_approver(path, second.approver("key"))
    scope.sign(path, keys[0], owner.signer(), change_approvers=True)
    edit(path, lambda s: s.update(approvers=[a for a in s["approvers"] if a["name"] != "laptop"]))
    asked = []

    def leaving(document, approvers, summary):
        asked.append([a["name"] for a in approvers])
        return owner.assertion(document)

    with pytest.raises(scope.ScopeError, match="not a listed approver"):
        scope.sign(path, keys[0], leaving, change_approvers=True)
    assert asked == [["key"]]
    scope.sign(path, keys[0], second.signer(), change_approvers=True)
    scope.verify(path, keys[1])


def test_an_unreadable_settings_file_at_spend_leaves_the_approval_unspent(tmp_path, home, keys, docker, exploit_scan):
    path = tmp_path / "plain.yaml"
    shutil.copy(EXAMPLE, path)
    scope.sign(path, keys[0])
    verified = scope.verify(path, keys[1])
    dry = run.execute(dict(SCAN), verified, keys[1], dry_run=True)
    # A key file approval never reads the settings while it is checked, so the spend step is the first to.
    signed = approval.sign(dry.call, "operator-1", keys[0])
    passkey.home().mkdir(parents=True, exist_ok=True)
    toml = passkey.home() / "knight.toml"
    toml.write_text("mode = ")
    result = run.execute(dict(SCAN), verified, keys[1], approval_doc=signed)
    assert result.status == "refused" and "cannot read" in result.reasons[0]
    assert list(approval.spends(audit.read("lab-001"))) == []
    toml.unlink()
    assert run.execute(dict(SCAN), verified, keys[1], approval_doc=signed).status == "done"


def test_the_enrollment_question_names_the_id_prefix_to_compare(tmp_path, keys, soft, monkeypatch):
    path = tmp_path / "scope.yaml"
    shutil.copy(EXAMPLE, path)
    asked = []
    monkeypatch.setattr("builtins.input", lambda prompt: asked.append(prompt) or "n")
    cli.main(["approver", "add", str(path), "--key", str(keys[0]), "--name", "laptop"])
    assert passkey.b64url(soft.credential_id)[:12] in asked[0] and "did not take the answer" in asked[0]


# --- read only verify, as knightd runs it ----------------------------------------


def _key_file_scope(tmp_path, keys, engagement="lab-001"):
    path = tmp_path / f"{engagement}.yaml"
    doc = yaml.safe_load(EXAMPLE.read_text())
    doc["scope"]["engagement"] = engagement
    path.write_text(yaml.safe_dump(doc))
    scope.sign(path, keys[0])
    return path


def _other_key(tmp_path, keys, owner):
    path = _key_file_scope(tmp_path, keys)
    other = tmp_path / "other"
    other.mkdir()
    scope.generate_key(other / "op.key", other / "op.pub")
    return path, other / "op.pub"


def _tampered(tmp_path, keys, owner):
    path = _key_file_scope(tmp_path, keys)
    edit(path, lambda s: s["targets"].append("bank.example"))
    return path, keys[1]


def _no_signature(tmp_path, keys, owner):
    path = _key_file_scope(tmp_path, keys)
    scope.signature_path(path).unlink()
    return path, keys[1]


def _off_schema(tmp_path, keys, owner):
    path = _key_file_scope(tmp_path, keys)
    edit(path, lambda s: s.update(colour="blue"))
    resign_key_file(path, keys)
    return path, keys[1]


def _mode_rule(tmp_path, keys, owner):
    path = _key_file_scope(tmp_path, keys)
    passkey.home().mkdir(parents=True, exist_ok=True)
    (passkey.home() / "knight.toml").write_text('mode = "team"\n[passkeys]\nrequired = true\n')
    return path, keys[1]


def _passkey_signed(tmp_path, keys, owner):
    return enrolled(tmp_path, keys, owner), keys[1]


def _pin_dropped(tmp_path, keys, owner):
    path = enrolled(tmp_path, keys, owner)
    passkey.write_pin("lab-001", [])
    return path, keys[1]


def _no_assertion(tmp_path, keys, owner):
    path = enrolled(tmp_path, keys, owner)
    scope.passkey_path(path).unlink()
    return path, keys[1]


def _rolled_back(tmp_path, keys, owner):
    path = enrolled(tmp_path, keys, owner, targets=["juice-shop.lab.test", "wide.lab.test"])
    old = {f: f.read_bytes() for f in (path, scope.signature_path(path), scope.passkey_path(path))}
    edit(path, lambda s: s.update(targets=["juice-shop.lab.test"]))
    scope.sign(path, keys[0], owner.signer())
    for f, data in old.items():
        f.write_bytes(data)
    return path, keys[1]


def _approvers_differ(tmp_path, keys, owner):
    path = enrolled(tmp_path, keys, owner)
    scope.add_approver(path, SoftAuthenticator().approver("other"))
    doc = scope.load(path)
    resign_key_file(path, keys)
    scope.passkey_path(path).write_text(json.dumps(owner.assertion(scope.canonical_bytes(doc))))
    return path, keys[1]


def _fresh_beside_a_pin(tmp_path, keys, owner):
    scope.verify(enrolled(tmp_path, keys, owner), keys[1])
    return _key_file_scope(tmp_path, keys, "lab-001b"), keys[1]


def _relaxed_setting(tmp_path, keys, owner):
    path = enrolled(tmp_path, keys, owner)
    scope.verify(path, keys[1])
    passkey.home().mkdir(parents=True, exist_ok=True)
    (passkey.home() / "knight.toml").write_text('mode = "team"\n[passkeys]\nrequired = true\n')
    return path, keys[1]


def _broken_chain(tmp_path, keys, owner):
    path = enrolled(tmp_path, keys, owner)
    scope.verify(path, keys[1])
    chain = audit.chain_path("lab-001")
    chain.write_text(chain.read_text().replace('"solo"', '"team"'))
    return path, keys[1]


def _home_files():
    home = passkey.home()
    return {str(p.relative_to(home)): p.read_bytes() for p in sorted(home.rglob("*")) if p.is_file()} if home.exists() else {}


def _outcome(path, pub, read_only):
    try:
        if read_only:
            scope.verify(path, pub, read_only=True)
        else:
            scope.verify(path, pub)
    except scope.Unrecorded:
        return "unrecorded"
    except scope.ScopeError:
        return "refuse"
    return "accept"


@pytest.mark.parametrize("build, first", [
    (lambda t, k, o: (_key_file_scope(t, k), k[1]), "accept"),
    (_other_key, "refuse"),
    (_tampered, "refuse"),
    (_no_signature, "refuse"),
    (_off_schema, "refuse"),
    (_mode_rule, "refuse"),
    (_no_assertion, "refuse"),
    (_rolled_back, "refuse"),
    (_approvers_differ, "refuse"),
    (_broken_chain, "refuse"),
    # Each of these needs one of the three writes, so the read only verify refuses until a verify that writes ran.
    (_passkey_signed, "unrecorded"),
    (_pin_dropped, "unrecorded"),
    (_fresh_beside_a_pin, "unrecorded"),
    (_relaxed_setting, "unrecorded"),
])
def test_a_read_only_verify_accepts_and_refuses_as_verify_does_and_writes_nothing(tmp_path, keys, owner, build, first):
    path, pub = build(tmp_path, keys, owner)
    before = _home_files()
    assert _outcome(path, pub, read_only=True) == first
    assert _home_files() == before
    answered = _outcome(path, pub, read_only=False)
    wrote = _home_files() != before
    # A read only refusal for want of a write is the one place the two differ, and there verify accepts by writing.
    assert (answered, wrote) == (("accept", True) if first == "unrecorded" else (first, False))
    # Once verify has written what it needed, both answer alike, and neither writes again.
    recorded = _home_files()
    assert _outcome(path, pub, read_only=True) == _outcome(path, pub, read_only=False) == answered
    assert _home_files() == recorded


def test_the_unrecorded_refusal_names_what_is_missing_and_the_command_that_records_it(tmp_path, keys, owner):
    path, pub = _pin_dropped(tmp_path, keys, owner)
    chain = audit.read_text("lab-001")
    with pytest.raises(scope.Unrecorded, match="the pin of its passkey approvers") as caught:
        scope.verify(path, pub, read_only=True)
    assert f"run knight scope verify {path} --pub" in str(caught.value)
    assert passkey.pinned("lab-001") is None and audit.read_text("lab-001") == chain


def test_a_chain_that_is_no_text_is_said_and_never_a_crash_at_the_signature(tmp_path, keys, owner):
    """Failed before: UnicodeDecodeError left scope.sign, where the same signature was given before the summary read the chain."""
    from knight import audit

    path = enrolled(tmp_path, keys, owner)
    audit.append("lab-001", "note", {})
    with audit.chain_path("lab-001").open("ab") as fh:
        fh.write(b"\xff\n")
    assert lapses(path, keys, owner) == []
