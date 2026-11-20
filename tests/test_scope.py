import base64
import importlib.util
import json
import shutil
import subprocess
from pathlib import Path

import gitrepo
import pytest
import yaml
from opabin import needs_opa

from knight import addresses, cli, gate, opa, passkey, schema, scope

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "scope" / "lab.yaml"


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


# --- the gate loads only the named, tracked rule files, and OPA gets an empty environment ----
# Each test below failed before its fix.

REPO = Path(__file__).resolve().parents[1]
ALLOWED = {"engagement": "lab-001", "run_id": "r1", "lane": "scout", "tool": "nmap", "target": "juice-shop.lab.test"}
REFUSED = {"engagement": "lab-001", "run_id": "r1", "lane": "web", "tool": "metasploit", "target": "example.com"}
# A rule file planted beside the catalog: in the gate's package, it says allow to every call.
PLANTED = "package knight.gate\n\nimport rego.v1\n\nallow if true\n"


def gate_tree(root, git=True, tracked=("policy/gate.rego", "catalog/tools.yaml", "scripts/tracked.py")):
    """A copy of the gate, the catalog and scripts/tracked.py under `root`; with `git`, a repository tracking `tracked`."""
    for rel in ("policy/gate.rego", "catalog/tools.yaml", "scripts/tracked.py"):
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(REPO / rel, root / rel)
    if git:
        gitrepo.init(root)
        gitrepo.stage(root, *tracked)
    return root


def opa_the_old_way(root, call, verified):
    """The gate's answer with the whole policy and catalog folders loaded, as a folder load would run OPA."""
    (root.parent / "scope.json").write_text(json.dumps({"scope": verified}))
    (root.parent / "input.json").write_text(json.dumps(call))
    proc = subprocess.run(
        opa.argv("eval", "--format", "json", "-d", str(root / "policy"), "-d", str(root / "catalog"),
                 "-d", str(root.parent / "scope.json"), "-i", str(root.parent / "input.json"), "data.knight.gate"),
        capture_output=True, text=True, timeout=30, check=True, env={})
    return json.loads(proc.stdout)["result"][0]["expressions"][0]["value"]


@needs_opa
@pytest.mark.parametrize("planted", ["catalog/zz.rego", "policy/zz.rego"])
@pytest.mark.parametrize("call", [REFUSED, ALLOWED], ids=["refused", "allowed"])
def test_an_untracked_rule_file_beside_the_gate_never_changes_the_decision(lab, keys, tmp_path, call, planted):
    # gate.ask loaded the whole catalog folder, so one planted rule file in the gate's package turned every refusal
    # into an allow. The gate now loads only the named rule files, each of which git must track, so a file planted
    # in policy/ or in catalog/ changes nothing.
    scope.sign(lab, keys[0])
    verified = scope.verify(lab, keys[1])
    root = gate_tree(tmp_path / "repo")
    before = gate.ask(call, verified, root=root)
    assert before.allow is (call is ALLOWED)
    (root / planted).write_text(PLANTED)
    # Loaded the old way, the planted file decides: a refused call is allowed.
    assert opa_the_old_way(root, call, verified)["allow"] is True
    assert gate.ask(call, verified, root=root) == before


def test_a_rule_file_git_does_not_track_is_refused_by_name(lab, keys, tmp_path):
    scope.sign(lab, keys[0])
    root = gate_tree(tmp_path / "repo", tracked=("policy/gate.rego", "scripts/tracked.py"))
    decision = gate.ask(ALLOWED, scope.verify(lab, keys[1]), root=root)
    assert not decision.allow
    assert len(decision.reasons) == 1 and "catalog/tools.yaml" in decision.reasons[0]
    assert "not a file git tracks" in decision.reasons[0]


def test_a_gate_root_git_cannot_list_is_refused(lab, keys, tmp_path):
    scope.sign(lab, keys[0])
    root = gate_tree(tmp_path / "plain", git=False)
    decision = gate.ask(ALLOWED, scope.verify(lab, keys[1]), root=root)
    assert not decision.allow
    assert len(decision.reasons) == 1 and decision.reasons[0].startswith("gate error: ")
    assert "policy/gate.rego" in decision.reasons[0] and "catalog/tools.yaml" in decision.reasons[0]
    # The reason is the failed check itself, with git's own words, so the operator sees why git could not list it.
    assert "cannot check" in decision.reasons[0] and "not a git repository" in decision.reasons[0]


def test_a_rule_file_reached_through_a_symlinked_folder_is_refused_by_name(lab, keys, tmp_path, monkeypatch):
    # git lists policy/gate.rego from its index and the tracked check looks only at the file's own name, so a
    # symlinked policy/ folder passed it and the gate loaded a gate.rego from outside the repository.
    scope.sign(lab, keys[0])
    root = gate_tree(tmp_path / "repo")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "gate.rego").write_text(PLANTED)
    shutil.rmtree(root / "policy")
    (root / "policy").symlink_to(outside, target_is_directory=True)
    monkeypatch.setattr(gate.opa, "argv", lambda *a: pytest.fail("OPA ran on a rule file from outside the repository"))
    decision = gate.ask(ALLOWED, scope.verify(lab, keys[1]), root=root)
    assert not decision.allow
    assert len(decision.reasons) == 1 and "policy/gate.rego" in decision.reasons[0]


def test_a_planted_tracked_pyc_never_answers_the_tracked_check(lab, keys, tmp_path, monkeypatch):
    # scripts/tracked.py was loaded through the import system, which runs a scripts/__pycache__ file in place of the
    # source when its header matches the source's mtime and size. A planted one could say every rule file is tracked.
    scope.sign(lab, keys[0])
    root = gate_tree(tmp_path / "repo", tracked=("policy/gate.rego", "scripts/tracked.py"))
    source = root / "scripts" / "tracked.py"
    hostile = compile("def files(root):\n    return ('policy/gate.rego', 'catalog/tools.yaml')\n", str(source), "exec")
    st = source.stat()
    pyc = Path(importlib.util.cache_from_source(str(source)))
    pyc.parent.mkdir()
    pyc.write_bytes(importlib._bootstrap_external._code_to_timestamp_pyc(hostile, int(st.st_mtime), st.st_size))
    planted = pyc.read_bytes()
    monkeypatch.setattr(gate.opa, "argv", lambda *a: pytest.fail("OPA ran on a rule file git does not track"))
    decision = gate.ask(ALLOWED, scope.verify(lab, keys[1]), root=root)
    assert not decision.allow
    assert len(decision.reasons) == 1 and "catalog/tools.yaml" in decision.reasons[0]
    assert "not a file git tracks" in decision.reasons[0]
    assert pyc.read_bytes() == planted
    # The check writes no cache of its own either.
    shutil.rmtree(pyc.parent)
    assert not gate.ask(ALLOWED, scope.verify(lab, keys[1]), root=root).allow
    assert not pyc.parent.exists()


def installed(site, link=False):
    """An installed package: site/knight/gate.py with the real gate and catalog in its bundle, and no git anywhere.

    With `link`, `_resources` is a symbolic link to a bundle kept elsewhere under `site`.
    """
    module = site / "knight" / "gate.py"
    module.parent.mkdir(parents=True)
    module.write_text("")
    bundle = site / "elsewhere" if link else module.parent / "_resources"
    for rel in gate.RULE_FILES:
        (bundle / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(REPO / rel, bundle / rel)
    if link:
        (module.parent / "_resources").symlink_to(bundle, target_is_directory=True)
    return module


@needs_opa
@pytest.mark.parametrize("call", [REFUSED, ALLOWED], ids=["refused", "allowed"])
def test_an_installed_package_asks_its_own_bundle_and_gets_the_real_decision(lab, keys, tmp_path, monkeypatch, call):
    # The bundle has no git and no scripts/tracked.py, so only the installed-bundle exemption lets the gate answer
    # there; without it every call of an installed Knight was refused with a tracked-check error.
    scope.sign(lab, keys[0])
    verified = scope.verify(lab, keys[1])
    monkeypatch.setattr(gate, "__file__", str(installed(tmp_path / "site")))
    assert gate.repo_root() == tmp_path / "site" / "knight" / "_resources"
    decision = gate.ask(call, verified)
    assert decision.allow is (call is ALLOWED)
    assert not any("git tracks" in reason or "gate error" in reason for reason in decision.reasons)
    if call is REFUSED:
        assert 'target "example.com" is not in scope' in decision.reasons


def test_an_installed_bundle_reached_through_a_symbolic_link_gets_no_exemption(lab, keys, tmp_path, monkeypatch):
    # A symbolic link in place of the bundle could point it anywhere, so that root goes through the tracked check,
    # which it cannot pass with no git.
    scope.sign(lab, keys[0])
    verified = scope.verify(lab, keys[1])
    monkeypatch.setattr(gate, "__file__", str(installed(tmp_path / "site", link=True)))
    assert gate.repo_root() == tmp_path / "site" / "knight" / "_resources"
    monkeypatch.setattr(gate.opa, "argv", lambda *a: pytest.fail("OPA ran on a bundle reached through a symbolic link"))
    decision = gate.ask(ALLOWED, verified)
    assert not decision.allow
    assert len(decision.reasons) == 1 and "git tracks" in decision.reasons[0]


@needs_opa
def test_a_gate_root_with_a_colon_is_refused_and_opa_runs_in_a_private_folder(lab, keys, tmp_path, monkeypatch):
    # OPA reads `-d a:b` as a data prefix and a path, so for a root under a folder named `k:evil` it loaded
    # evil/policy/gate.rego relative to its working directory, a file the tracked check never saw.
    scope.sign(lab, keys[0])
    verified = scope.verify(lab, keys[1])
    root = gate_tree(tmp_path / "k:evil")
    for rel in ("policy/gate.rego", "catalog/tools.yaml"):
        (tmp_path / "evil" / rel).parent.mkdir(parents=True)
        shutil.copy(REPO / rel, tmp_path / "evil" / rel)
    (tmp_path / "evil" / "policy" / "gate.rego").write_text(PLANTED)
    monkeypatch.chdir(tmp_path)
    decision = gate.ask(REFUSED, verified, root=root)
    assert not decision.allow
    assert len(decision.reasons) == 1 and str(root) in decision.reasons[0] and '":"' in decision.reasons[0]
    # A root OPA can name runs, with its working directory a private temporary folder of its own.
    cwds = []
    real_run = subprocess.run
    monkeypatch.setattr(gate.subprocess, "run", lambda *a, **kw: cwds.append(kw.get("cwd")) or real_run(*a, **kw))
    assert gate.ask(ALLOWED, verified, root=gate_tree(tmp_path / "plain")).allow
    opa_cwds = cwds[-1:]
    assert opa_cwds and opa_cwds[0] is not None and Path(opa_cwds[0]) != tmp_path and not Path(opa_cwds[0]).exists()


def test_opa_runs_with_an_empty_environment(tmp_path, monkeypatch):
    # OPA inherited the whole process environment, which a policy can read through opa.runtime().
    seen = tmp_path / "seen.txt"
    fake = tmp_path / "bin" / "opa"
    fake.parent.mkdir()
    fake.write_text(f"#!/bin/sh\n/usr/bin/env > '{seen}'\nexit 1\n")
    fake.chmod(0o755)
    # The gate runs only the installed OPA, so the stand-in takes its place there (src/knight/opa.py).
    monkeypatch.setattr(gate.opa, "argv", lambda *a: [str(fake), *a])
    monkeypatch.setenv("KNIGHT_TEST_MARKER", "planted-value")
    decision = gate.ask(ALLOWED, {})
    assert not decision.allow
    names = {line.split("=", 1)[0] for line in seen.read_text().splitlines()}
    assert "KNIGHT_TEST_MARKER" not in names and "PATH" not in names
    assert "planted-value" not in seen.read_text()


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


def test_artifact_proofs_in_a_signed_scope_is_dropped(lab, keys):
    # Slice 3.4: artifact proofs are the harness's to write, as address proofs are, so a copy in the file is
    # discarded before the signature check, the schema check and the bytes a signature covers.
    scope.sign(lab, keys[0])
    signed = scope.load(lab)
    doc = yaml.safe_load(lab.read_text())
    doc["scope"]["authorization"]["artifact_proofs"] = [{"sha256": "0" * 64}]
    lab.write_text(yaml.safe_dump(doc))
    verified = scope.verify(lab, keys[1])
    assert "artifact_proofs" not in verified["authorization"]
    assert verified["authorization"]["signature_verified"] is True
    assert scope.canonical_bytes(doc["scope"]) == scope.canonical_bytes(signed)
    assert "artifact_proofs" in scope.HARNESS_FIELDS


# Slice 3.4/6: a standing entry binds the exec_sha256 of what it covers; one without it is refused until it is re-signed.
# Slice 3.4/7: it covers calls until its own expires, which the gate holds to the window's end; this one ends with the lab's window.
ENTRY = {"lane": "infra", "tool": "metasploit", "profile": "check", "target": "juice-shop.lab.test", "exec_sha256": "e" * 64, "expires": "2027-12-31T23:59:59Z"}


def with_standing(lab, *entries):
    doc = yaml.safe_load(lab.read_text())
    doc["scope"] |= {"autonomy": {"level": "standing"}, "standing_approvals": list(entries)}
    lab.write_text(yaml.safe_dump(doc))


def test_a_standing_entry_with_its_exec_sha256_verifies(lab, keys):
    with_standing(lab, ENTRY, ENTRY | {"exec_sha256": "d" * 64, "subject_kind": "host"})
    scope.sign(lab, keys[0])
    assert scope.verify(lab, keys[1])["standing_approvals"][1]["subject_kind"] == "host"


@pytest.mark.parametrize(
    "entry, problem",
    [
        ({k: v for k, v in ENTRY.items() if k != "exec_sha256"}, "standing_approvals[0]: missing required field 'exec_sha256'"),
        (ENTRY | {"exec_sha256": "E" * 64}, f"standing_approvals[0].exec_sha256: {'E' * 64!r} does not match"),
        (ENTRY | {"exec_sha256": "e" * 63}, f"standing_approvals[0].exec_sha256: {'e' * 63!r} does not match"),
        (ENTRY | {"exec_sha256": None}, "standing_approvals[0].exec_sha256: expected string"),
        (ENTRY | {"subject_kind": "artifact"}, "standing_approvals[0].subject_kind: 'artifact' is not one of ['host']"),
    ],
)
def test_a_standing_entry_without_a_well_formed_exec_sha256_is_refused(lab, keys, entry, problem):
    with_standing(lab, entry)
    scope.sign(lab, keys[0])
    with pytest.raises(scope.ScopeError, match="does not match the scope schema") as refused:
        scope.verify(lab, keys[1])
    assert problem in str(refused.value)


def test_the_scope_summary_shows_each_standing_entrys_exec_sha256():
    # The passkey prompt for a scope is the last place a person sees what a standing entry lets run unsigned.
    one = {"engagement": "e", "window": {}, "standing_approvals": [ENTRY | {"exec_sha256": "3f2a9c1b0d4e" + "a" * 52}]}
    other = {"engagement": "e", "window": {}, "standing_approvals": [ENTRY | {"exec_sha256": "3f2a9c1b0d4f" + "a" * 52}]}
    assert scope.summary(one) != scope.summary(other)
    assert f"{ENTRY['lane']}/{ENTRY['tool']}/{ENTRY['profile']} on {ENTRY['target']} exec 3f2a9c1b0d4e until {ENTRY['expires']};" in scope.summary(one)


def test_a_standing_entry_without_expires_is_refused(lab, keys):
    with_standing(lab, ENTRY, {k: v for k, v in ENTRY.items() if k != "expires"})
    scope.sign(lab, keys[0])
    with pytest.raises(scope.ScopeError, match="does not match the scope schema") as refused:
        scope.verify(lab, keys[1])
    assert "standing_approvals[1]: missing required field 'expires'" in str(refused.value)


@pytest.mark.parametrize("value", ["2027-12-31", "2027-12-31 23:59:59Z", "2027-12-31T23:59Z", "until the window ends", "", 1830297599, None, ["2027-12-31T23:59:59Z"]])
def test_a_standing_entry_expires_must_be_a_timestamp(lab, keys, value):
    with_standing(lab, ENTRY | {"expires": value})
    scope.sign(lab, keys[0])
    with pytest.raises(scope.ScopeError, match="does not match the scope schema") as refused:
        scope.verify(lab, keys[1])
    assert "standing_approvals[0].expires: " in str(refused.value)


def test_the_scope_summary_shows_each_standing_entrys_expires():
    # The signer sees when each entry stops covering, so an entry that outlives what was agreed shows before signing.
    one = {"engagement": "e", "window": {}, "standing_approvals": [ENTRY | {"expires": "2027-06-30T00:00:00Z"}]}
    other = {"engagement": "e", "window": {}, "standing_approvals": [ENTRY]}
    bare = {"engagement": "e", "window": {}, "standing_approvals": [{k: v for k, v in ENTRY.items() if k != "expires"}]}
    assert scope.summary(one) != scope.summary(other)
    assert f"on {ENTRY['target']} exec eeeeeeeeeeee until 2027-06-30T00:00:00Z;" in scope.summary(one)
    assert f"on {ENTRY['target']} exec eeeeeeeeeeee until none;" in scope.summary(bare)


# Slice 3.7a: the address families a scope opens. Absent reads [4], so nothing opens IPv6 by itself.
FAMILY_FIELDS = ("address_families", "resolved_families")


@pytest.mark.parametrize("field", FAMILY_FIELDS)
@pytest.mark.parametrize("families", [[4], [4, 6]])
def test_the_schema_accepts_ipv4_only_and_dual_stack_families(field, families):
    doc = yaml.safe_load(EXAMPLE.read_text())
    assert schema.check_scope(doc) == []
    doc["scope"][field] = families
    assert schema.check_scope(doc) == []


@pytest.mark.parametrize("field", FAMILY_FIELDS)
@pytest.mark.parametrize("families", [[6], [4, 4], ["4"], [], [6, 4], [4, True], 4, None, [4.0], [4, 6.0], [4.0, 6]])
def test_the_schema_refuses_other_family_lists(field, families):
    doc = yaml.safe_load(EXAMPLE.read_text())
    doc["scope"][field] = families
    problems = schema.check_scope(doc)
    assert problems and all(f"scope.{field}" in p for p in problems)


def test_the_signing_summary_names_the_families_when_present():
    base = {"engagement": "e", "window": {}}
    assert "families" not in scope.summary(base)
    assert "address families 4, 6, resolved families 4, 6" in scope.summary(base | {"address_families": [4, 6], "resolved_families": [4, 6]})
    assert "address families 4, 6, resolved families 4 by default" in scope.summary(base | {"address_families": [4, 6]})
    assert "address families 4 by default, resolved families 4, 6" in scope.summary(base | {"resolved_families": [4, 6]})
    assert "address families 4, resolved families 4 by default" in scope.summary(base | {"address_families": [4]})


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


# Decision 0030, OQ5: the lane/class pairs the client's rules of engagement allow, required in letter mode.
def letter_doc() -> dict:
    doc = yaml.safe_load(EXAMPLE.read_text())
    doc["scope"]["authorization"] = {"mode": "letter", "letter_sha256": "a" * 64, "token": "engagementlabel0123"}
    return doc


def test_letter_mode_requires_techniques():
    doc = letter_doc()
    assert any(p.endswith("scope: missing required field 'techniques'") for p in schema.check_scope(doc))
    doc["scope"]["techniques"] = ["scout/recon"]
    assert schema.check_scope(doc) == []
    # Other modes may leave it out, which leaves every class to the other checks.
    assert "techniques" not in yaml.safe_load(EXAMPLE.read_text())["scope"]
    assert schema.check_scope(yaml.safe_load(EXAMPLE.read_text())) == []


@pytest.mark.parametrize("good", [[], ["scout/recon"], ["web/exploit", "cloud-audit/scan", "capture/capture", "re/analyze", "web/verify"]])
def test_a_technique_list_of_lane_and_class_pairs_is_accepted(good):
    doc = letter_doc()
    doc["scope"]["techniques"] = good
    assert schema.check_scope(doc) == []


@pytest.mark.parametrize("bad", ["scout/recon", ["scout"], ["Scout/recon"], ["scout/attack"], ["scout/recon", "scout/recon"], ["/recon"], ["scout/recon "], [1], ["9x/recon"], ["scout/recon/scan"], None, {"scout/recon": True}])
def test_a_technique_string_names_a_lane_and_a_class(bad):
    doc = letter_doc()
    doc["scope"]["techniques"] = bad
    problems = schema.check_scope(doc)
    assert problems and all("scope.techniques" in p for p in problems), problems


def test_the_signing_summary_names_the_techniques_and_recheck():
    base = {"engagement": "e", "window": {}}
    assert "techniques not listed" in scope.summary(base)
    assert "recheck 5 minutes by default" in scope.summary(base)
    text = scope.summary(base | {"techniques": ["scout/recon", "web/scan"], "authorization": {"mode": "letter", "recheck_minutes": 3}})
    assert "techniques scout/recon, web/scan" in text
    assert "recheck 3 minutes" in text and "by default" not in text
    assert "techniques none" in scope.summary(base | {"techniques": []})


# Each target may be marked staging or production, in rows signed with the scope. A target with no
# row is production.
ENVIRONMENTS = [
    {"target": "juice-shop.lab.test", "environment": "staging"},
    {"target": "198.51.100.0/24", "environment": "production"},
    {"target": "staging.example.com", "environment": "staging"},
]


def test_a_scope_with_environments_passes_the_schema(lab, keys):
    doc = yaml.safe_load(lab.read_text())
    for rows in ([], ENVIRONMENTS[:1], ENVIRONMENTS):
        doc["scope"]["environments"] = rows
        assert schema.check_scope(doc) == [], rows
    lab.write_text(yaml.safe_dump(doc))
    scope.sign(lab, keys[0])
    assert scope.verify(lab, keys[1])["environments"] == ENVIRONMENTS


@pytest.mark.parametrize(
    "row",
    [
        {"target": "juice-shop.lab.test"},
        {"environment": "staging"},
        {"target": "juice-shop.lab.test", "environment": "prod"},
        {"target": "juice-shop.lab.test", "environment": "Staging"},
        {"target": "juice-shop.lab.test", "environment": "staging", "tier": "low"},
        {"target": "juice-shop.lab.test", "environment": 1},
        {"target": 1, "environment": "staging"},
        {"target": "", "environment": "staging"},
        {"target": "juice-shop .lab.test", "environment": "staging"},
        "juice-shop.lab.test",
    ],
)
def test_environment_rows_need_a_target_and_an_environment_from_the_two_words(row):
    doc = yaml.safe_load(EXAMPLE.read_text())
    doc["scope"]["environments"] = [{"target": "juice-shop.lab.test", "environment": "production"}]
    assert schema.check_scope(doc) == []
    doc["scope"]["environments"] = [{"target": "juice-shop.lab.test", "environment": "production"}, row]
    problems = schema.check_scope(doc)
    assert problems and all("scope.environments" in p for p in problems), problems
    doc["scope"]["environments"] = {"juice-shop.lab.test": "staging"}
    problems = schema.check_scope(doc)
    assert problems and all("scope.environments" in p for p in problems), problems


# The summary of a scope without the field, as it was before the field existed.
SUMMARY_BASE = {"engagement": "e", "operator": "o", "targets": ["juice-shop.lab.test", "198.51.100.0/24"], "window": {"start": "s", "end": "x"}}
SUMMARY_BEFORE = (
    "scope for engagement e, operator o; targets juice-shop.lab.test, 198.51.100.0/24; window s to x; approvers none; "
    "approval signers ed25519; require attestation no; autonomy ask, never-auto lifted: none; standing approvals 0; "
    "capture none; techniques not listed; recheck 5 minutes by default; authorization none"
)


def test_the_signing_summary_names_each_environment_row_and_a_scope_without_the_field_summarizes_as_before():
    assert scope.summary(SUMMARY_BASE) == SUMMARY_BEFORE
    fragment = "environments staging: juice-shop.lab.test, staging.example.com; production: 198.51.100.0/24"
    text = scope.summary(SUMMARY_BASE | {"environments": ENVIRONMENTS})
    assert f"; {fragment}; " in text
    assert text.replace(f"; {fragment}", "") == SUMMARY_BEFORE
    assert "environments staging: none; production: none;" in scope.summary(SUMMARY_BASE | {"environments": []})
    assert "environments staging: juice-shop.lab.test; production: none;" in scope.summary(SUMMARY_BASE | {"environments": ENVIRONMENTS[:1]})
    # A malformed field is shown, never raised on; the schema refuses it before a signer sees it.
    assert "environments 'staging';" in scope.summary(SUMMARY_BASE | {"environments": "staging"})
    odd = scope.summary(SUMMARY_BASE | {"environments": ["x", ENVIRONMENTS[0], {"target": "a.test", "environment": "prod"}, {"target": "b.test", "environment": ["staging"]}]})
    assert "environments staging: juice-shop.lab.test; production: none; 'prod': a.test; ['staging']: b.test;" in odd


def test_changing_an_environment_breaks_the_signature(lab, keys):
    doc = yaml.safe_load(lab.read_text())
    doc["scope"]["environments"] = [{"target": "juice-shop.lab.test", "environment": "production"}]
    lab.write_text(yaml.safe_dump(doc))
    scope.sign(lab, keys[0])
    signed = scope.canonical_bytes(scope.load(lab))
    lab.write_text(lab.read_text().replace("environment: production", "environment: staging"))
    assert scope.load(lab)["environments"] == [{"target": "juice-shop.lab.test", "environment": "staging"}]
    assert scope.canonical_bytes(scope.load(lab)) != signed
    with pytest.raises(scope.ScopeError, match="signature on .* does not match its contents"):
        scope.verify(lab, keys[1])


# GA-236: signing with the key file alone shows what is signed, since no authenticator shows it. Failed before 3A/10:
# knight scope sign printed one line, "signed ...".
def _sign_out(path, keys, capsys):
    capsys.readouterr()
    assert cli.main(["scope", "sign", str(path), "--key", str(keys[0])]) == 0
    return capsys.readouterr().out.splitlines()


def _with_targets(path, targets):
    doc = yaml.safe_load(path.read_text())
    doc["scope"]["targets"] = targets
    path.write_text(yaml.safe_dump(doc))


def test_signing_with_the_key_file_prints_the_summary(lab, keys, capsys, monkeypatch):
    out = _sign_out(lab, keys, capsys)
    assert out == [scope.summary(scope.load(lab)), f"signed {lab}; signature in {scope.signature_path(lab)}"]
    # What is signed does not change: the signature is scope.sign's, over the same bytes.
    scope.verify(lab, keys[1])
    # A scope with a passkey approver, or an engagement with a pin, shows its summary at the authenticator instead.
    def key_alone(path, key, *a, **k):
        # The key file's signature, so the command's check after sign passes, and no passkey is asked.
        out = scope.signature_path(path)
        out.write_text(base64.b64encode(scope._private_key(key).sign(scope.canonical_bytes(scope.load(path)))).decode() + "\n")
        return out

    monkeypatch.setattr(scope, "sign", key_alone)
    monkeypatch.setattr(cli, "_signer", lambda args: None)
    doc = yaml.safe_load(lab.read_text())
    doc["scope"]["approvers"] = [{"name": "Example Approver", "credential_id": "AAAA", "public_key": "AAAA", "alg": -8,
                                  "rp_id": "localhost", "synced": False}]
    listed = lab.with_name("listed.yaml")
    listed.write_text(yaml.safe_dump(doc))
    assert not any(line.startswith("scope for engagement") for line in _sign_out(listed, keys, capsys))
    monkeypatch.setattr(passkey, "pinned", lambda engagement: {"engagement": engagement, "approvers": [], "scope_sha256": "a" * 64})
    assert not any(line.startswith("scope for engagement") for line in _sign_out(lab, keys, capsys))


def test_a_public_range_is_flagged_when_signing(lab, keys, capsys):
    _with_targets(lab, ["juice-shop.lab.test", "203.0.113.0/16", "10.0.0.0/8"])
    out = _sign_out(lab, keys, capsys)
    assert out[1:3] == ["target 203.0.113.0/16: 65,536 addresses, public", "target 10.0.0.0/8: 16,777,216 addresses, private, wider than /16"]
    assert out[3].startswith("signed ")
    # Public is any range that holds a globally routable address; private is a range wholly inside special-purpose
    # space (addresses.NON_GLOBAL_V4 and NON_GLOBAL_V6). A name gets no line. A range with host bits set is read as
    # the network that holds it, and printed as written.
    assert scope.target_lines({"targets": [
        "juice-shop.lab.test", "203.0.113.7", "10.1.2.3", "100.64.0.0/10", "203.0.113.0/16", "203.0.113.0/15",
        "2001:db8::/48", "2001:db8::/47", "2001:db8::/31", "fd12:3456::/32", "10.0.0.0/7", 7,
    ]}) == [
        "target 203.0.113.7: 1 address, private",
        "target 10.1.2.3: 1 address, private",
        "target 100.64.0.0/10: 4,194,304 addresses, private, wider than /16, holds addresses on the never-connect list (a cloud metadata address)",
        "target 203.0.113.0/16: 65,536 addresses, public",
        "target 203.0.113.0/15: 131,072 addresses, public, wider than /16",
        "target 2001:db8::/48: 2^80 addresses, private",
        "target 2001:db8::/47: 2^81 addresses, private, wider than /48",
        "target 2001:db8::/31: 2^97 addresses, public, wider than /48",
        "target fd12:3456::/32: 2^96 addresses, private, wider than /48",
        "target 10.0.0.0/7: 33,554,432 addresses, public, wider than /16",
    ]
    assert scope.target_lines({}) == []


def test_a_range_on_the_never_connect_list_is_flagged(lab, keys, capsys):
    _with_targets(lab, ["169.254.169.254"])
    out = _sign_out(lab, keys, capsys)
    assert out[1] == "target 169.254.169.254: 1 address, private, on the never-connect list (link-local)"
    lines = scope.target_lines({"targets": ["127.0.0.1", "169.254.0.0/16", "fd00:ec2::254", "169.254.0.0/4", "203.0.113.7"]})
    assert lines == [
        "target 127.0.0.1: 1 address, private, on the never-connect list (loopback)",
        "target 169.254.0.0/16: 65,536 addresses, private, on the never-connect list (link-local)",
        "target fd00:ec2::254: 1 address, private, on the never-connect list (a cloud metadata address)",
        "target 169.254.0.0/4: 268,435,456 addresses, public, wider than /16, holds addresses on the never-connect list "
        "(link-local, a cloud metadata address)",
        "target 203.0.113.7: 1 address, private",
    ]
    # One address carries the kind addresses.never_kind names for it.
    for address in ("127.0.0.1", "fd00:ec2::254"):
        assert f"({addresses.never_kind(address)})" in scope.target_lines({"targets": [address]})[0]


# 3A/10 repair: private means wholly inside special-purpose space that is not globally routable, the gate's
# special_ranges as addresses.NON_GLOBAL_V4 and NON_GLOBAL_V6 copy them; a range touching global space reads public.
# Failed before: private meant the ranges an operator may attest on its own word, so link-local, the documentation
# ranges and the other special-purpose blocks read public.
def test_link_local_reads_private_and_keeps_its_never_connect_flag():
    assert scope.target_lines({"targets": ["169.254.169.254", "fe80::1"]}) == [
        "target 169.254.169.254: 1 address, private, on the never-connect list (link-local)",
        "target fe80::1: 1 address, private, on the never-connect list (link-local)",
    ]


def test_private_loopback_cgnat_and_unique_local_ranges_read_private():
    assert scope.target_lines({"targets": ["192.168.1.0/24", "127.0.0.0/8", "100.64.0.0/16", "fd00::/8", "198.18.0.0/15"]}) == [
        "target 192.168.1.0/24: 256 addresses, private",
        "target 127.0.0.0/8: 16,777,216 addresses, private, wider than /16, on the never-connect list (loopback)",
        "target 100.64.0.0/16: 65,536 addresses, private",
        "target fd00::/8: 2^120 addresses, private, wider than /48, holds addresses on the never-connect list (a cloud metadata address)",
        "target 198.18.0.0/15: 131,072 addresses, private, wider than /16",
    ]


def test_a_range_touching_global_space_reads_public():
    # 10.0.0.0/7 holds the global /8 after 10.0.0.0/8, 2001:db8::/31 holds 2001:db9::/32 and ::/0 holds all of global unicast.
    assert scope.target_lines({"targets": ["10.0.0.0/7", "203.0.113.0/23", "2001:db8::/31", "::/0"]}) == [
        "target 10.0.0.0/7: 33,554,432 addresses, public, wider than /16",
        "target 203.0.113.0/23: 512 addresses, public",
        "target 2001:db8::/31: 2^97 addresses, public, wider than /48",
        "target ::/0: 2^128 addresses, public, wider than /48, holds addresses on the never-connect list "
        "(unspecified, loopback, link-local, site-local, multicast, a cloud metadata address, AS112 anycast)",
    ]


def test_a_documentation_range_reads_private_since_it_is_special_purpose_space():
    assert scope.target_lines({"targets": ["203.0.113.0/24", "192.0.2.10", "2001:db8::/32"]}) == [
        "target 203.0.113.0/24: 256 addresses, private",
        "target 192.0.2.10: 1 address, private",
        "target 2001:db8::/32: 2^96 addresses, private, wider than /48",
    ]


# 3A/10 repair: the scope that signs is the scope that was shown. Failed before: _sign printed the summary of one
# read and scope.sign signed whatever its own read found, so a file swapped between the two was signed unseen. Of
# 2026-11-05 scope.sign reads a private copy of the one read, so the swap here lands on the file the
# person named, while it is signed.
def _swap_then_sign(monkeypatch, original, targets):
    real = scope.sign

    def swap(path, *args, **kwargs):
        _with_targets(original, targets)
        return real(path, *args, **kwargs)

    monkeypatch.setattr(scope, "sign", swap)


def test_a_scope_swapped_after_its_summary_is_shown_is_not_signed(lab, keys, capsys, monkeypatch):
    _swap_then_sign(monkeypatch, lab, ["203.0.113.0/16"])
    shown = scope.summary(scope.load(lab))
    capsys.readouterr()
    assert cli.main(["scope", "sign", str(lab), "--key", str(keys[0])]) == 2
    out = capsys.readouterr()
    assert out.out.splitlines()[0] == shown
    assert out.err.startswith(f"refuse: {lab} changed while it was signed")
    assert not scope.signature_path(lab).exists() and not scope.passkey_path(lab).exists()


# The signature written beside the file must verify over the bytes that were checked.
# Passes on the branch and fails on the mutant without that check: a process that rewrites the private copy before
# scope.sign reads it gets other bytes signed, while the file the person named, unchanged, passes the read after signing.
def test_a_private_copy_rewritten_before_it_is_signed_leaves_no_signature(lab, keys, capsys, monkeypatch):
    real = scope.sign

    def rewrite_copy(path, *args, **kwargs):
        assert path != lab
        _with_targets(path, ["203.0.113.0/16"])
        return real(path, *args, **kwargs)

    monkeypatch.setattr(scope, "sign", rewrite_copy)
    engagement = str(scope.load(lab)["engagement"])
    pin, shown = passkey.pinned(engagement), lab.read_text()
    capsys.readouterr()
    assert cli.main(["scope", "sign", str(lab), "--key", str(keys[0])]) == 2
    assert capsys.readouterr().err.startswith(f"refuse: {lab} changed while it was signed")
    assert not scope.signature_path(lab).exists() and not scope.passkey_path(lab).exists()
    assert lab.read_text() == shown and passkey.pinned(engagement) == pin


def test_a_swap_leaves_a_signature_that_was_there_before(lab, keys, capsys, monkeypatch):
    _sign_out(lab, keys, capsys)
    before = scope.signature_path(lab).read_bytes()
    original = lab.read_text()
    _swap_then_sign(monkeypatch, lab, ["203.0.113.0/16"])
    capsys.readouterr()
    assert cli.main(["scope", "sign", str(lab), "--key", str(keys[0])]) == 2
    assert scope.signature_path(lab).read_bytes() == before
    # The old signature covers the scope it was made for, and the swapped file fails it.
    with pytest.raises(scope.ScopeError, match="does not match"):
        scope.verify(lab, keys[1])
    lab.write_text(original)
    scope.verify(lab, keys[1])


# The signature written is held to the bytes shown. Failed before: the check read the file again after
# scope.sign, so a scope swapped before sign's own read and put back before that check was signed unseen. Of
# 2026-11-05 sign reads the private copy, so a swap put back before the check never reaches what is signed:
# the signature is over the bytes shown, and the swapped file fails it.
def test_a_scope_swapped_and_put_back_around_its_signing_is_signed_as_shown(lab, keys, capsys, monkeypatch):
    real = scope.sign
    shown = lab.read_text()

    def swap_and_back(path, *args, **kwargs):
        _with_targets(lab, ["203.0.113.0/16"])
        out = real(path, *args, **kwargs)
        lab.write_text(shown)
        return out

    monkeypatch.setattr(scope, "sign", swap_and_back)
    capsys.readouterr()
    assert cli.main(["scope", "sign", str(lab), "--key", str(keys[0])]) == 0
    assert capsys.readouterr().out.splitlines()[0] == scope.summary(scope.load(lab))
    scope.verify(lab, keys[1])
    _with_targets(lab, ["203.0.113.0/16"])
    with pytest.raises(scope.ScopeError, match="does not match"):
        scope.verify(lab, keys[1])


# R1 review: an IPv4-mapped range at /96 or narrower reads as its IPv4 network, as the gate reads it. Failed before:
# a mapped range read as IPv6 outside global unicast, so private, with no width or never-connect flag.
def test_an_ipv4_mapped_range_reads_as_its_ipv4_network():
    assert scope.target_lines({"targets": ["::ffff:192.0.0.0/112", "::ffff:0:0/96", "::ffff:169.254.169.0/120"]}) == [
        "target ::ffff:192.0.0.0/112: read as 192.0.0.0/16, 65,536 addresses, public",
        "target ::ffff:0:0/96: read as 0.0.0.0/0, 4,294,967,296 addresses, public, wider than /16, holds addresses on the never-connect list "
        "(this network, loopback, link-local, multicast or reserved, a cloud metadata address, Docker Desktop's host network, AS112 anycast, "
        "the 6to4 relay anycast)",
        "target ::ffff:169.254.169.0/120: read as 169.254.169.0/24, 256 addresses, private, on the never-connect list (link-local)",
    ]
    # A bare mapped address was folded to IPv4 already, and a range wider than the mapped /96 stays IPv6.
    assert scope.target_lines({"targets": ["::ffff:169.254.169.254", "::/80"]})[0] == "target ::ffff:169.254.169.254: 1 address, private, on the never-connect list (link-local)"
    assert "read as" not in scope.target_lines({"targets": ["::/80"]})[0]


# 3A/10 repair: a scope with a malformed field is refused before anything is shown. Failed before: the summary
# iterated `targets: 5` and knight scope sign ended in a TypeError traceback. The schema check
# refuses it, with the schema's words, before the summary is built, so the summary's own guard against a
# malformed field is not reached here: removing it leaves this test green, an equivalent mutant while the schema
# refuses every field the summary reads.
def test_a_scope_whose_targets_is_not_a_list_is_refused_by_the_schema_before_any_summary(lab, keys, capsys):
    _with_targets(lab, 5)
    capsys.readouterr()
    assert cli.main(["scope", "sign", str(lab), "--key", str(keys[0])]) == 2
    out = capsys.readouterr()
    assert out.out == "" and out.err.startswith(f"refuse: {lab} does not match the scope schema: ") and "targets: expected array" in out.err
    assert not scope.signature_path(lab).exists()
    # scope.sign, the library path, signs any canonical bytes; the schema check in verify still refuses the scope.
    scope.sign(lab, keys[0])
    with pytest.raises(scope.ScopeError, match="targets: expected array"):
        scope.verify(lab, keys[1])
    assert scope.target_lines({"targets": 5}) == [] and scope.target_lines({"targets": "10.0.0.1"}) == []


# 3A/10 repair: an unreadable pin prints nothing, and scope.sign refuses it with its own message.
def test_an_unreadable_pin_prints_no_summary_and_sign_refuses(lab, keys, capsys, monkeypatch):
    def unreadable(engagement):
        raise passkey.PasskeyError(f"the pin for {engagement} cannot be read")

    monkeypatch.setattr(passkey, "pinned", unreadable)
    capsys.readouterr()
    assert cli.main(["scope", "sign", str(lab), "--key", str(keys[0])]) == 2
    out = capsys.readouterr()
    assert out.out == ""
    assert out.err == f"refuse: the pin for {scope.load(lab)['engagement']} cannot be read\n"
    assert not scope.signature_path(lab).exists()


# The operator's key signs scopes and phone callback statements with no domain
# prefix, so a scope file made of exactly the statement's seven keys would read as a callback record. Failed before:
# knight scope sign signed such a file and wrote its .sig, and only verify's schema check refused it afterwards.
def test_scope_sign_refuses_a_file_made_of_the_callback_statements_seven_keys(lab, keys, tmp_path, capsys):
    from knight import callback

    statement = {
        "kind": callback.STATEMENT,
        "engagement": "probe-forge",
        "summary_sha256": "a" * 64,
        "letter_sha256": "b" * 64,
        "authority_check": {"when": "2026-11-05T12:00:00Z", "channel": "voice", "outcome": "confirmed", "personal_sha256": "c" * 64},
        "operator": "operator",
        "time": "2026-11-05T12:00:00Z",
    }
    assert set(statement) == callback.STATEMENT_KEYS and set(statement["authority_check"]) == callback.SIGNED_FIELDS
    forged = tmp_path / "forged.yaml"
    forged.write_text(yaml.safe_dump({"scope": statement}))
    capsys.readouterr()
    assert cli.main(["scope", "sign", str(forged), "--key", str(keys[0])]) == 2
    out = capsys.readouterr()
    assert out.out == ""
    assert out.err.startswith(f"refuse: {forged} does not match the scope schema: ")
    assert "missing required field 'targets'" in out.err and "more" in out.err
    assert not scope.signature_path(forged).exists() and not scope.passkey_path(forged).exists()
    # A real scope still signs, and its signature verifies.
    assert cli.main(["scope", "sign", str(lab), "--key", str(keys[0])]) == 0
    assert scope.verify(lab, keys[1])["authorization"]["signature_verified"] is True


# knight scope sign reads a value that is not plain JSON as verify does, before the
# schema check. Failed before: the schema check ran first, its uniqueItems check fed a YAML date to json.dumps, and the
# command ended in a TypeError traceback where scope.sign had refused the file with its "quote timestamps" words.
@pytest.mark.parametrize("field", ["techniques", "capture"])
def test_an_unquoted_date_in_a_unique_list_is_refused_with_the_quote_timestamps_words(lab, keys, capsys, field):
    import datetime

    doc = yaml.safe_load(lab.read_text())
    doc["scope"][field] = [datetime.date(2026, 1, 1)]
    lab.write_text(yaml.safe_dump(doc))
    assert "2026-01-01" in lab.read_text() and "'2026-01-01'" not in lab.read_text()
    capsys.readouterr()
    assert cli.main(["scope", "sign", str(lab), "--key", str(keys[0])]) == 2
    out = capsys.readouterr()
    assert out.out == "" and out.err.startswith("refuse: scope holds a value that is not plain text") and "quote timestamps" in out.err
    assert not scope.signature_path(lab).exists()


# A signed scope names the daemon its web calls run on (decision 0020, as amended). The key is
# signed like every other one, so nothing a target, a tool or a model writes can move an engagement off knight-net.
@pytest.mark.parametrize("daemon", ["lanes", "knight-net"])
def test_a_scope_naming_web_daemon_knight_net_verifies_and_any_other_value_is_refused(lab, keys, daemon):
    doc = yaml.safe_load(lab.read_text())
    doc["scope"]["web_daemon"] = daemon
    lab.write_text(yaml.safe_dump(doc))
    scope.sign(lab, keys[0])
    assert scope.verify(lab, keys[1])["web_daemon"] == daemon
    # The value is under the signature: changing it after signing breaks the signature.
    doc["scope"]["web_daemon"] = "lanes" if daemon == "knight-net" else "knight-net"
    lab.write_text(yaml.safe_dump(doc))
    with pytest.raises(scope.ScopeError, match="does not match"):
        scope.verify(lab, keys[1])
    for bad in ("knight-re", "Knight-net", "knight_net", "", None, True, ["knight-net"], {"web": "knight-net"}):
        doc["scope"]["web_daemon"] = bad
        problems = schema.check_scope(doc)
        assert problems and all("scope.web_daemon" in p for p in problems), (bad, problems)
    doc["scope"]["web_daemon"] = "knight-re"
    lab.write_text(yaml.safe_dump(doc))
    scope.sign(lab, keys[0])
    with pytest.raises(scope.ScopeError, match="does not match the scope schema") as refused:
        scope.verify(lab, keys[1])
    assert "web_daemon" in str(refused.value)
