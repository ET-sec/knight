import json
import shutil
from datetime import timedelta
from pathlib import Path

import pytest
from opabin import needs_opa

from knight import approval, audit, binding, cli, scope

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "scope" / "lab.yaml"

CALL = {
    "engagement": "lab-001",
    "run_id": "r1",
    "lane": "infra",
    "tool": "metasploit",
    "profile": "check",
    "target": "juice-shop.lab.test",
    "args_sha256": "a" * 64,
}


@pytest.fixture
def keys(tmp_path):
    private, public = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, public)
    return private, public


@pytest.fixture
def signed(keys):
    return approval.sign(dict(CALL), "operator-1", keys[0])


def test_sign_then_verify_sets_the_flag(signed, keys):
    verified = approval.verify(signed, CALL, "operator-1", keys[1])
    assert verified["signature_verified"] is True
    assert verified["nonce"] == signed["nonce"]


def test_every_approval_gets_its_own_nonce(keys):
    first = approval.sign(dict(CALL), "operator-1", keys[0])
    second = approval.sign(dict(CALL), "operator-1", keys[0])
    assert first["nonce"] != second["nonce"]


@pytest.mark.parametrize("field", ["engagement", "run_id", "lane", "tool", "profile", "target", "args_sha256"])
def test_approval_for_another_call_is_refused(signed, keys, field):
    other = dict(CALL, **{field: "other"})
    with pytest.raises(approval.ApprovalError, match=f"approval {field}"):
        approval.verify(signed, other, "operator-1", keys[1])


def test_a_profile_dropped_from_the_call_is_refused(signed, keys):
    call = {k: v for k, v in CALL.items() if k != "profile"}
    with pytest.raises(approval.ApprovalError, match="approval profile"):
        approval.verify(signed, call, "operator-1", keys[1])


@pytest.mark.parametrize("field", ["target", "expires", "nonce", "signed_by"])
def test_an_edited_field_breaks_the_signature(signed, keys, field):
    signed[field] = "changed"
    with pytest.raises(approval.ApprovalError, match="does not match its contents"):
        approval.verify(signed, CALL, "operator-1", keys[1])


def test_an_added_field_breaks_the_signature(signed, keys):
    signed["standing"] = True
    with pytest.raises(approval.ApprovalError, match="does not match its contents"):
        approval.verify(signed, CALL, "operator-1", keys[1])


def test_a_claimed_flag_is_discarded_before_checking(signed, keys):
    signed["signature_verified"] = False
    assert approval.verify(signed, CALL, "operator-1", keys[1])["signature_verified"] is True


def test_another_key_is_refused(signed, tmp_path):
    other_private, other_public = tmp_path / "x.key", tmp_path / "x.pub"
    scope.generate_key(other_private, other_public)
    with pytest.raises(approval.ApprovalError, match="does not match its contents"):
        approval.verify(signed, CALL, "operator-1", other_public)


def test_another_operator_is_refused(signed, keys):
    with pytest.raises(approval.ApprovalError, match="scope operator"):
        approval.verify(signed, CALL, "operator-2", keys[1])


@pytest.mark.parametrize("value", ["", "not base64!"])
def test_missing_or_garbled_signature_is_refused(signed, keys, value):
    signed["signature"] = value
    with pytest.raises(approval.ApprovalError):
        approval.verify(signed, CALL, "operator-1", keys[1])


def test_expired_approval_is_refused(signed, keys, monkeypatch):
    later = approval._now() + timedelta(minutes=approval.TTL_DEFAULT_MINUTES + 1)
    monkeypatch.setattr(approval, "_now", lambda: later)
    with pytest.raises(approval.ApprovalError, match="expired"):
        approval.verify(signed, CALL, "operator-1", keys[1])


def test_unparseable_expiry_is_refused(keys):
    # Signed with a bad expiry so the signature itself is valid.
    bad = approval.sign(dict(CALL), "operator-1", keys[0])
    bad["expires"] = "tomorrow"
    bad.pop("signature")
    bad["signature"] = approval.base64.b64encode(
        approval._private_key(keys[0]).sign(approval.canonical_bytes(bad))
    ).decode()
    with pytest.raises(approval.ApprovalError, match="not a UTC timestamp"):
        approval.verify(bad, CALL, "operator-1", keys[1])


def test_expiry_past_the_cap_is_refused_even_when_signed(keys):
    long = approval.sign(dict(CALL), "operator-1", keys[0])
    long["expires"] = (approval._now() + timedelta(hours=24)).strftime(approval.STAMP)
    long.pop("signature")
    long["signature"] = approval.base64.b64encode(
        approval._private_key(keys[0]).sign(approval.canonical_bytes(long))
    ).decode()
    with pytest.raises(approval.ApprovalError, match="more than 30 minutes away"):
        approval.verify(long, CALL, "operator-1", keys[1])


def test_unsigned_nonce_missing_is_refused(keys):
    bad = approval.sign(dict(CALL), "operator-1", keys[0])
    bad.pop("nonce")
    bad.pop("signature")
    bad["signature"] = approval.base64.b64encode(
        approval._private_key(keys[0]).sign(approval.canonical_bytes(bad))
    ).decode()
    with pytest.raises(approval.ApprovalError, match="no nonce"):
        approval.verify(bad, CALL, "operator-1", keys[1])


@pytest.mark.parametrize("ttl", [0, approval.TTL_MAX_MINUTES + 1])
def test_ttl_out_of_bounds_is_refused(keys, ttl):
    with pytest.raises(approval.ApprovalError, match="ttl"):
        approval.sign(dict(CALL), "operator-1", keys[0], ttl)


def test_call_without_an_argument_hash_cannot_be_approved(keys):
    with pytest.raises(approval.ApprovalError, match="args_sha256"):
        approval.sign({k: v for k, v in CALL.items() if k != "args_sha256"}, "operator-1", keys[0])


def test_a_nonce_is_spent_once(signed, tmp_path):
    ledger = approval.Ledger(tmp_path / "state" / "approvals.db")
    assert not ledger.is_spent(signed["nonce"])
    ledger.spend(signed)
    assert ledger.is_spent(signed["nonce"])
    with pytest.raises(approval.ApprovalError, match="already used"):
        ledger.spend(signed)
    ledger.close()


def test_spent_nonces_survive_a_restart(signed, tmp_path):
    path = tmp_path / "approvals.db"
    first = approval.Ledger(path)
    first.spend(signed)
    first.close()
    second = approval.Ledger(path)
    assert second.is_spent(signed["nonce"])
    second.close()


# --- command line ------------------------------------------------------------


@pytest.fixture
def lab(tmp_path, keys):
    path = tmp_path / "lab.yaml"
    shutil.copy(EXAMPLE, path)
    scope.sign(path, keys[0])
    return path


@pytest.fixture
def files(tmp_path, lab, keys):
    call = tmp_path / "call.json"
    call.write_text(json.dumps(CALL))
    signed = tmp_path / "approval.json"
    assert cli.main(["approve", "--scope", str(lab), "--key", str(keys[0]), "--call", str(call), "--out", str(signed)]) == 0
    return call, signed


def check(lab, keys, call, *extra):
    return cli.main(["gate", "check", "--scope", str(lab), "--pub", str(keys[1]), "--call", str(call), *extra])


ZAP_CALL = {"engagement": "lab-001", "run_id": "r1", "lane": "web", "tool": "zap", "profile": "baseline", "target": "juice-shop.lab.test",
            "inputs": {"scheme": "http", "port": 3000, "spider_minutes": 1, "max_depth": 3}}
FORGED = {"exec_sha256": "f" * 64, "isolation": "none", "network_mode": "host", "effective_class": "free", "artifact_proofs": [{"sha256": "0" * 64}]}


def test_check_strips_and_sets_exec_sha256(lab, keys, tmp_path, monkeypatch, capsys):
    # Slice 3.4/2: knight gate check hands the gate the harness's exec_sha256, as knight run does, and drops a call
    # file's value for every field only the harness may set.
    asked = []
    monkeypatch.setattr(cli.gate, "ask", lambda call, s: asked.append(dict(call)) or cli.gate.Decision(True, []))
    call = tmp_path / "zap.json"
    call.write_text(json.dumps(dict(ZAP_CALL, subject_kind="host", **FORGED)))
    assert check(lab, keys, call) == 0
    (seen,) = asked
    assert seen["exec_sha256"] == binding.exec_sha256("web", "zap", "baseline", ZAP_CALL["inputs"])
    assert not {"isolation", "network_mode", "effective_class", "artifact_proofs"} & seen.keys()
    assert seen["subject_kind"] == "host" and seen["egress_port"] == 3000
    # A call the hash cannot read (no profile file for it) loses the file's value and gets none, so the gate judges it without one.
    call.write_text(json.dumps(dict(CALL, **FORGED)))
    assert check(lab, keys, call) == 0
    assert not {"exec_sha256", "isolation", "network_mode", "effective_class", "artifact_proofs"} & asked[1].keys()


@needs_opa
def test_cli_exploit_call_needs_the_approval(lab, keys, files, tmp_path, capsys):
    call, signed = files
    ledger = str(tmp_path / "approvals.db")
    assert check(lab, keys, call) == 2
    assert "needs a signed approval" in capsys.readouterr().out
    assert check(lab, keys, call, "--approval", str(signed), "--ledger", ledger) == 0
    assert capsys.readouterr().out.strip() == "allow"


@needs_opa
def test_cli_discards_an_approval_smuggled_in_the_call(lab, keys, files, tmp_path, capsys):
    call, signed = files
    smuggled = dict(CALL, approval=dict(json.loads(signed.read_text()), signature_verified=True))
    call.write_text(json.dumps(smuggled))
    assert check(lab, keys, call) == 2
    assert "needs a signed approval" in capsys.readouterr().out


def test_cli_refuses_a_tampered_approval(lab, keys, files, tmp_path, capsys):
    call, signed = files
    doc = json.loads(signed.read_text())
    doc["target"] = "example.com"
    signed.write_text(json.dumps(doc))
    assert check(lab, keys, call, "--approval", str(signed), "--ledger", str(tmp_path / "a.db")) == 2
    assert "does not match its contents" in capsys.readouterr().err


def test_cli_refuses_a_spent_approval(lab, keys, files, tmp_path, capsys):
    call, signed = files
    path = tmp_path / "a.db"
    ledger = approval.Ledger(path)
    ledger.spend(json.loads(signed.read_text()))
    ledger.close()
    assert check(lab, keys, call, "--approval", str(signed), "--ledger", str(path)) == 2
    assert "already used" in capsys.readouterr().err


def test_cli_default_ledger_lives_under_knight_home(tmp_path, monkeypatch):
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    assert approval.default_ledger() == tmp_path / "home" / "approvals.db"


# Each test below failed before its fix.


def test_cli_gate_check_refuses_an_approval_the_chain_records_as_spent(lab, keys, files, tmp_path, capsys):
    call, signed = files
    nonce = json.loads(signed.read_text())["nonce"]
    audit.append("lab-001", "call_started", {"run_id": "r1"})
    spent = audit.append("lab-001", "approval_spent", {"nonce": nonce, "run_id": "r1"})
    # The ledger is new and empty: only the chain names the nonce.
    assert check(lab, keys, call, "--approval", str(signed), "--ledger", str(tmp_path / "a.db")) == 2
    assert f"approval nonce {nonce} was already used: spent at audit chain entry {spent['seq']}" in capsys.readouterr().err


def test_cli_gate_check_refuses_a_chain_it_cannot_decode_with_a_reason(lab, keys, files, tmp_path, capsys):
    # Failed before its fix: a chain file holding a byte that is not UTF-8 raised
    # UnicodeDecodeError as a traceback. The scope check reads the chain first, for the passkey policy record, so that
    # is where a real file of such bytes is refused, with the reason, before the nonce lookup is reached.
    call, signed = files
    audit.append("lab-001", "call_started", {"run_id": "r1"})
    path = audit.chain_path("lab-001")
    path.write_bytes(path.read_bytes()[:-2] + b"\xff}\n")
    assert check(lab, keys, call, "--approval", str(signed), "--ledger", str(tmp_path / "a.db")) == 2
    assert "the audit chain does not verify: it holds bytes that are not UTF-8 text" in capsys.readouterr().err


def test_cli_gate_check_refuses_an_approval_that_names_no_engagement(lab, keys, files, tmp_path, monkeypatch, capsys):
    # A verified approval without an engagement raised KeyError as a traceback.
    call, signed = files
    monkeypatch.setattr(cli.approval, "verify", lambda *a, **k: {"signature_verified": True})
    assert check(lab, keys, call, "--approval", str(signed), "--ledger", str(tmp_path / "a.db")) == 2
    assert "names no engagement" in capsys.readouterr().err


def test_spent_at_names_the_entry_that_spent_the_nonce():
    entries = [
        {"seq": 0, "kind": "call_started", "data": {"nonce": "n1"}},
        {"seq": 1, "kind": "approval_spent", "data": {"nonce": "n2"}},
        {"seq": 2, "kind": "approval_spent", "data": {"nonce": "n1"}},
    ]
    assert approval.spent_at(entries, "n1") == 2
    assert approval.spent_at(entries, "n2") == 1
    assert approval.spent_at(entries, "n3") is None
    assert approval.spent_at([], "n1") is None


def test_a_nonce_spent_inside_a_start_is_spent():
    # Failed before the fix: spent_at read approval_spent entries only, so a nonce the commit spent inside its call
    # start read as unspent and the approval could run again.
    entries = [
        {"seq": 0, "kind": "call_started", "data": {"run_id": "r1", "spend": {"nonce": "n1", "batch": None, "signer": None}}},
        {"seq": 1, "kind": "approval_spent", "data": {"nonce": "n2"}},
        {"seq": 2, "kind": "call_started", "data": {"run_id": "r1", "spend": {"nonce": "n3", "batch": "b1", "signer": None}}},
        # Only the spend object spends: not a top-level nonce, a spend that is not an object, or another kind.
        {"seq": 3, "kind": "call_started", "data": {"spend": "n4"}},
        {"seq": 4, "kind": "call", "data": {"spend": {"nonce": "n5"}}},
        {"seq": 5, "kind": "call_started", "data": "n6"},
    ]
    assert [approval.spent_at(entries, n) for n in ("n1", "n2", "n3", "n4", "n5", "n6")] == [0, 1, 2, None, None, None]


def test_cli_approve_needs_an_operator(tmp_path, keys, capsys):
    bare = tmp_path / "bare.yaml"
    bare.write_text("scope:\n  engagement: lab-001\n")
    call = tmp_path / "call.json"
    call.write_text(json.dumps(CALL))
    out = tmp_path / "a.json"
    assert cli.main(["approve", "--scope", str(bare), "--key", str(keys[0]), "--call", str(call), "--out", str(out)]) == 2
    assert "names no operator" in capsys.readouterr().err


def test_cli_unreadable_call_is_refused(lab, keys, tmp_path, capsys):
    call = tmp_path / "call.json"
    call.write_text("[1, 2]")
    assert check(lab, keys, call) == 2
    assert "not a JSON object" in capsys.readouterr().err
