import json
import shutil
from pathlib import Path

import pytest
import yaml

from knight import cli, gate, scope

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "scope" / "lab.yaml"
needs_opa = pytest.mark.skipif(shutil.which("opa") is None, reason="opa not installed")


@pytest.fixture
def keys(tmp_path):
    private, public = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, public)
    return private, public


@pytest.fixture
def lab(tmp_path):
    path = tmp_path / "lab.yaml"
    shutil.copy(EXAMPLE, path)
    return path


def test_private_key_is_owner_only(keys):
    assert keys[0].stat().st_mode & 0o077 == 0


def test_sign_then_verify_sets_the_flag(lab, keys):
    scope.sign(lab, keys[0])
    verified = scope.verify(lab, keys[1])
    assert verified["authorization"]["signature_verified"] is True


def test_reformatting_the_yaml_keeps_the_signature(lab, keys):
    scope.sign(lab, keys[0])
    doc = yaml.safe_load(lab.read_text())
    lab.write_text(yaml.safe_dump(doc, sort_keys=True, indent=4))
    scope.verify(lab, keys[1])


def test_changed_value_breaks_the_signature(lab, keys):
    scope.sign(lab, keys[0])
    lab.write_text(lab.read_text().replace("juice-shop.lab.test", "example.com"))
    with pytest.raises(scope.ScopeError, match="does not match"):
        scope.verify(lab, keys[1])


def test_other_key_is_refused(lab, keys, tmp_path):
    scope.sign(lab, keys[0])
    other_private, other_public = tmp_path / "x.key", tmp_path / "x.pub"
    scope.generate_key(other_private, other_public)
    with pytest.raises(scope.ScopeError):
        scope.verify(lab, other_public)


def test_missing_signature_is_refused(lab, keys):
    with pytest.raises(scope.ScopeError, match="no readable signature"):
        scope.verify(lab, keys[1])


def test_a_claimed_flag_in_the_file_is_ignored(lab, keys):
    # Signing strips the flag, so adding it afterward does not change the signed
    # bytes; verify then sets it from the signature, never from the file.
    scope.sign(lab, keys[0])
    doc = yaml.safe_load(lab.read_text())
    doc["scope"]["authorization"]["signature_verified"] = False
    lab.write_text(yaml.safe_dump(doc))
    assert scope.verify(lab, keys[1])["authorization"]["signature_verified"] is True
    assert "signature_verified" not in scope.unverified(doc["scope"])["authorization"]


def test_unsigned_scope_never_gets_the_flag(lab):
    assert "signature_verified" not in scope.load(lab)["authorization"]


def test_not_a_scope_file(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("targets: [x]\n")
    with pytest.raises(scope.ScopeError, match="no top-level"):
        scope.load(bad)


@needs_opa
def test_gate_allows_in_scope_call_on_a_verified_scope(lab, keys):
    scope.sign(lab, keys[0])
    call = {"engagement": "lab-001", "run_id": "r1", "lane": "scout", "tool": "nmap", "target": "juice-shop.lab.test"}
    decision = gate.ask(call, scope.verify(lab, keys[1]))
    assert decision == gate.Decision(True, [])


@needs_opa
def test_gate_refuses_with_reasons(lab, keys):
    scope.sign(lab, keys[0])
    call = {"engagement": "lab-001", "run_id": "r1", "lane": "web", "tool": "metasploit", "target": "example.com"}
    decision = gate.ask(call, scope.verify(lab, keys[1]))
    assert not decision.allow
    assert 'target "example.com" is not in scope' in decision.reasons
    assert "scope signature has not been verified" not in decision.reasons


@needs_opa
def test_cli_check_exit_codes(lab, keys, tmp_path, capsys):
    scope.sign(lab, keys[0])
    ok, bad = tmp_path / "ok.json", tmp_path / "bad.json"
    ok.write_text(json.dumps({"engagement": "lab-001", "run_id": "r1", "lane": "scout", "tool": "nmap", "target": "juice-shop.lab.test"}))
    bad.write_text(json.dumps({"engagement": "lab-001", "run_id": "r1", "lane": "scout", "tool": "nmap", "target": "example.com"}))
    assert cli.main(["gate", "check", "--scope", str(lab), "--pub", str(keys[1]), "--call", str(ok)]) == 0
    assert cli.main(["gate", "check", "--scope", str(lab), "--pub", str(keys[1]), "--call", str(bad)]) == 2
    assert "not in scope" in capsys.readouterr().out


def test_cli_refuses_tampered_scope(lab, keys, tmp_path, capsys):
    scope.sign(lab, keys[0])
    lab.write_text(lab.read_text().replace("lab-001", "lab-002"))
    call = tmp_path / "c.json"
    call.write_text("{}")
    assert cli.main(["gate", "check", "--scope", str(lab), "--pub", str(keys[1]), "--call", str(call)]) == 2
    assert "does not match" in capsys.readouterr().err


def test_a_signed_scope_that_breaks_the_schema_is_refused(lab, keys):
    doc = yaml.safe_load(lab.read_text())
    doc["scope"]["exclusions"] = ["typo for excluded"]
    lab.write_text(yaml.safe_dump(doc))
    scope.sign(lab, keys[0])
    with pytest.raises(scope.ScopeError, match="unknown field 'exclusions'"):
        scope.verify(lab, keys[1])


def test_an_unquoted_window_time_is_refused(lab, keys):
    lab.write_text(lab.read_text().replace('"2026-10-13T00:00:00Z"', "2026-10-13T00:00:00Z"))
    with pytest.raises(scope.ScopeError, match="quote timestamps"):
        scope.sign(lab, keys[0])
    with pytest.raises(scope.ScopeError, match="no readable signature"):
        scope.verify(lab, keys[1])  # signing refused, so there is nothing to verify


def test_duplicate_provided_material_is_refused(lab, keys):
    doc = yaml.safe_load(lab.read_text())
    doc["scope"]["knowledge"] = {"level": "white_box", "provided": ["source_code", "source_code"]}
    lab.write_text(yaml.safe_dump(doc))
    scope.sign(lab, keys[0])
    with pytest.raises(scope.ScopeError, match="unique"):
        scope.verify(lab, keys[1])
