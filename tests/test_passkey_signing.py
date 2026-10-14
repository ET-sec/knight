"""Passkeys on scopes, approvals, batches and the run loop (decision 0013)."""

import json
import shutil
from pathlib import Path

import pytest
import yaml

from knight import approval, audit, authenticator, batch, cli, doctor, passkey, run, schema, scope
from softauth import SoftAuthenticator
from test_decision import docker, home, keys  # noqa: F401 - fixtures

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "scope" / "lab.yaml"
needs_opa = pytest.mark.skipif(shutil.which("opa") is None, reason="opa not installed")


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
    assert [a["name"] for a in passkey.pinned("lab-001")] == ["laptop"]
    verified = scope.verify(path, keys[1])
    assert verified["authorization"]["signature_verified"] is True


def test_a_scope_signed_elsewhere_is_pinned_on_first_verify(tmp_path, keys, owner):
    path = enrolled(tmp_path, keys, owner)
    passkey.write_pin("lab-001", [])
    scope.verify(path, keys[1])
    assert [a["name"] for a in passkey.pinned("lab-001")] == ["laptop"]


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
    (path.with_name(path.name + ".sig")).write_text(__import__("base64").b64encode(scope._private_key(keys[0]).sign(scope.canonical_bytes(scope.load(path)))).decode())
    with pytest.raises(scope.ScopeError, match="challenge does not match"):
        scope.verify(path, keys[1])


def test_a_copied_key_file_cannot_add_its_own_approver(tmp_path, keys, owner):
    path = enrolled(tmp_path, keys, owner)
    scope.verify(path, keys[1])
    thief = SoftAuthenticator()
    scope.add_approver(path, thief.approver("thief"))
    with pytest.raises(scope.ScopeError, match="not a listed approver"):
        scope.sign(path, keys[0], thief.signer())
    # Writing the files by hand gets no further: verify wants a pinned approver too.
    doc = scope.load(path)
    path.with_name(path.name + ".sig").write_text(__import__("base64").b64encode(scope._private_key(keys[0]).sign(scope.canonical_bytes(doc))).decode())
    scope.passkey_path(path).write_text(json.dumps(thief.assertion(scope.canonical_bytes(doc))))
    with pytest.raises(scope.ScopeError, match="not a listed approver"):
        scope.verify(path, keys[1])


def test_a_pinned_approver_confirms_a_change_and_the_pin_moves(tmp_path, keys, owner):
    path = enrolled(tmp_path, keys, owner)
    scope.verify(path, keys[1])
    second = SoftAuthenticator(passkey.RS256)
    old = scope.add_approver(path, second.approver("desk key"))
    assert "approvers:" in old
    scope.sign(path, keys[0], owner.signer())
    assert {a["name"] for a in passkey.pinned("lab-001")} == {"laptop", "desk key"}
    scope.verify(path, keys[1])
    # The new approver may now sign on its own.
    scope.sign(path, keys[0], second.signer())
    scope.verify(path, keys[1])


def test_verify_refuses_approvers_that_differ_from_the_pin(tmp_path, keys, owner):
    path = enrolled(tmp_path, keys, owner)
    scope.verify(path, keys[1])
    scope.add_approver(path, SoftAuthenticator().approver("other"))
    doc = scope.load(path)
    path.with_name(path.name + ".sig").write_text(__import__("base64").b64encode(scope._private_key(keys[0]).sign(scope.canonical_bytes(doc))).decode())
    scope.passkey_path(path).write_text(json.dumps(owner.assertion(scope.canonical_bytes(doc))))
    with pytest.raises(scope.ScopeError, match="differ from the ones pinned"):
        scope.verify(path, keys[1])


def test_removing_the_last_approver_needs_the_pinned_passkey(tmp_path, keys, owner):
    path = enrolled(tmp_path, keys, owner)
    scope.verify(path, keys[1])
    edit(path, lambda s: s.pop("approvers"))
    with pytest.raises(scope.ScopeError, match="needs a passkey signature from a pinned approver"):
        scope.sign(path, keys[0])
    scope.sign(path, keys[0], owner.signer())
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
    text = scope.summary({"engagement": "e", "operator": "o", "targets": ["a", "b"], "window": {"start": "s", "end": "f"}, "approvers": [{"name": "k"}]})
    assert text == "scope for engagement e, operator o; targets a, b; window s to f; approvers k"
    assert "approvers none" in scope.summary({"window": "x"})


def test_the_schema_holds_approver_entries(owner):
    doc = yaml.safe_load(EXAMPLE.read_text())
    good = owner.approver()
    doc["scope"]["approvers"] = [good]
    doc["scope"]["approval_signers"] = ["webauthn", "ed25519"]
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

CALL = {"engagement": "lab-001", "run_id": "r1", "lane": "infra", "tool": "metasploit", "profile": "check", "target": "juice-shop.lab.test", "args_sha256": "a" * 64}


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


def test_key_file_alone_when_the_scope_allows_it(tmp_path, keys, owner):
    verified = scope.verify(enrolled(tmp_path, keys, owner, approval_signers=["webauthn", "ed25519"]), keys[1])
    plain = approval.sign(dict(CALL), "operator-1", keys[0])
    assert approval.verify(plain, CALL, "operator-1", keys[1], verified)["signer"]["kind"] == "ed25519"


# --- the run loop and the audit chain ----------------------------------------------------

SCAN = {"engagement": "lab-001", "run_id": "r1", "lane": "scout", "tool": "nmap", "target": "juice-shop.lab.test", "inputs": {"port_profile": "top100"}}


@pytest.fixture
def exploit_scan(monkeypatch):
    from knight import profile

    data = dict(profile.load("scout", "nmap").data, **{"class": "exploit"})
    real_load = profile.load
    monkeypatch.setattr(profile, "load", lambda lane, tool, root=None, catalog_profile=None: profile.Profile(data) if tool == "nmap" else real_load(lane, tool, root, catalog_profile))
    monkeypatch.setattr(doctor, "rootless", lambda: doctor.Check("rootless runtime", doctor.OK, "rootless"))
    monkeypatch.setattr(run.gate, "ask", lambda call, s: run.gate.Decision(True, [], approval_basis="signed"))


def test_a_spent_passkey_approval_names_its_signer_in_the_chain(tmp_path, home, keys, owner, docker, exploit_scan):
    verified = scope.verify(enrolled(tmp_path, keys, owner), keys[1])
    dry = run.execute(dict(SCAN), verified, keys[1], dry_run=True)
    signed = approval.sign(dry.call, "operator-1", keys[0], approvers=verified["approvers"], passkey_signer=owner.signer())
    assert run.execute(dict(SCAN), verified, keys[1], approval_doc=signed).status == "done"
    (spent,) = [e["data"] for e in audit.read("lab-001") if e["kind"] == "approval_spent"]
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
    spent = [e["data"]["signer"] for e in audit.read("lab-001") if e["kind"] == "approval_spent"]
    assert "counter_warning" not in spent[0] and "did not increase" in spent[1]["counter_warning"]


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
    (spent,) = [e["data"] for e in audit.read("lab-001") if e["kind"] == "approval_spent"]
    assert spent["signer"]["kind"] == "ed25519"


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
    assert cli.main(["approver", "add", str(path), "--key", str(keys[0]), "--name", "laptop"]) == 0
    said = capsys.readouterr().out
    assert "Nothing about you leaves this machine" in said and "added device-bound passkey laptop" in said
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
    path = tmp_path / "scope.yaml"
    shutil.copy(EXAMPLE, path)
    before = path.read_text()
    assert cli.main(["approver", "add", str(path), "--key", str(keys[0]), "--name", "phone", "--device-bound"]) == 2
    assert "you asked for --device-bound" in capsys.readouterr().err
    passkey.home().mkdir(parents=True, exist_ok=True)
    (passkey.home() / "knight.toml").write_text('mode = "enterprise"\n')
    assert cli.main(["approver", "add", str(path), "--key", str(keys[0]), "--name", "phone"]) == 2
    assert "enterprise mode takes device-bound passkeys only" in capsys.readouterr().err
    assert path.read_text() == before


def test_approver_add_honours_require_attestation(tmp_path, keys, soft, capsys):
    path = tmp_path / "scope.yaml"
    doc = yaml.safe_load(EXAMPLE.read_text())
    doc["scope"]["require_attestation"] = True
    path.write_text(yaml.safe_dump(doc))
    assert cli.main(["approver", "add", str(path), "--key", str(keys[0]), "--name", "x"]) == 2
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
    assert cli.main(["approver", "add", str(path), "--key", str(keys[0]), "--name", "x"]) == 2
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
    # The engagement is pinned now, so even its plain scope needs the passkey.
    assert cli.main(["scope", "sign", str(plain), "--key", str(keys[0])]) == 0
    assert "passkey signature in" in capsys.readouterr().out


def test_approve_a_call_from_the_command_line(tmp_path, keys, soft, capsys):
    path = enrolled(tmp_path, keys, soft)
    call = tmp_path / "call.json"
    call.write_text(json.dumps(CALL))
    out = tmp_path / "approval.json"
    assert cli.main(["approve", "--scope", str(path), "--key", str(keys[0]), "--call", str(call), "--out", str(out)]) == 0
    signed = json.loads(out.read_text())
    assert approval.verify(signed, CALL, "operator-1", keys[1], scope.verify(path, keys[1]))["signer"]["kind"] == "webauthn"
    assert cli.main(["approve", "--scope", str(path), "--key", str(keys[0]), "--call", str(call), "--out", str(out), "--no-passkey"]) == 2
    assert "does not accept the key file alone" in capsys.readouterr().err


def test_approve_with_the_key_file_alone_when_allowed(tmp_path, keys, soft):
    path = enrolled(tmp_path, keys, soft, approval_signers=["webauthn", "ed25519"])
    call = tmp_path / "call.json"
    call.write_text(json.dumps(CALL))
    out = tmp_path / "approval.json"
    assert cli.main(["approve", "--scope", str(path), "--key", str(keys[0]), "--call", str(call), "--out", str(out), "--no-passkey"]) == 0
    assert "passkey" not in json.loads(out.read_text())


@needs_opa
def test_one_touch_approves_a_whole_plan(tmp_path, home, keys, soft, capsys, docker):
    path = enrolled(tmp_path, keys, soft)
    calls_file = tmp_path / "calls.json"
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1]), "--calls-out", str(calls_file), "--run-id", "r9", "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    plan_file = tmp_path / "plan.json"
    plan_file.write_text(json.dumps(doc))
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
    spent = [e["data"]["signer"] for e in audit.read("lab-001") if e["kind"] == "approval_spent"]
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
    assert "rank 1 scout/nmap on juice-shop.lab.test" in batch.summary(signed)


@needs_opa
def test_a_batch_with_the_key_file_alone_when_allowed(tmp_path, home, keys, soft, capsys, docker):
    path = enrolled(tmp_path, keys, soft, approval_signers=["webauthn", "ed25519"])
    calls_file = tmp_path / "calls.json"
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1]), "--calls-out", str(calls_file), "--run-id", "r9", "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    verified = scope.verify(path, keys[1])
    signed = batch.sign(doc, verified, keys[1], keys[0], "r9")
    assert "passkey" not in signed
    expanded = batch.expand(signed, dict(json.loads(calls_file.read_text())[0], args_sha256=signed["items"][0]["args_sha256"]), {"sha256": doc["sha256"], "rank": 1}, "operator-1", keys[1], verified)
    assert expanded["signer"]["kind"] == "ed25519"


# --- doctor --------------------------------------------------------------------------


def test_doctor_mentions_passkeys(tmp_path, keys, owner):
    assert "optional and recommended" in doctor.passkeys().detail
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
